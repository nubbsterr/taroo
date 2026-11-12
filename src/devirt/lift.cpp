#include "taroo/devirt/lift.hpp"
#include "native_region.hpp"

#include "taroo/analysis/mba.hpp"
#include "taroo/lift/optimize.hpp"
#include "taroo/lift/runtime.hpp"
#include "taroo/lift/translator.hpp"

#include <llvm/IR/Constants.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Attributes.h>
#include <llvm/Transforms/Utils/Cloning.h>

#include <format>
#include <algorithm>
#include <map>
#include <vector>
#include <iterator>

namespace taroo::devirt {

std::map<std::uint32_t, std::uint64_t> concrete_registers(
    const lift::StateLayout &layout, const std::map<std::string, std::uint64_t> &by_name) {
    std::map<std::uint32_t, std::uint64_t> out;
    for (const auto &[name, value] : by_name)
        if (auto reg = layout.registers().find(name)) out.emplace(*reg, value);
    return out;
}

namespace {

// Loads from non-writable image memory read what the image holds: the
// protector cannot write there, so the bytecode stream is a constant. The
// runtime read calls are rewritten in place, before anything else runs.
std::size_t fold_image_reads(llvm::Function &fn, const image::BinaryImage &image) {
    std::size_t folded = 0;
    std::vector<llvm::CallInst *> reads;
    for (llvm::BasicBlock &block : fn)
        for (llvm::Instruction &inst : block)
            if (auto *call = llvm::dyn_cast<llvm::CallInst>(&inst))
                if (const llvm::Function *callee = call->getCalledFunction();
                    callee && callee->getName().starts_with("__taroo_read_"))
                    reads.push_back(call);
    for (llvm::CallInst *call : reads) {
        if (call->arg_size() < 2) continue;
        auto *address = llvm::dyn_cast<llvm::ConstantInt>(call->getArgOperand(1));
        auto *type = llvm::dyn_cast<llvm::IntegerType>(call->getType());
        if (address == nullptr || type == nullptr) continue;
        const unsigned bits = type->getBitWidth();
        if (bits == 0 || bits % 8 != 0 || bits > 64) continue;
        const std::uint64_t at = address->getZExtValue();
        bool writable = true;
        for (const image::Segment &segment : image.segments())
            if (segment.contains(at)) writable = image::has(segment.perms, image::Perm::Write);
        if (writable) continue;
        std::uint8_t bytes[8] = {};
        const unsigned width = bits / 8;
        if (!image.read(at, {bytes, width})) continue;
        std::uint64_t value = 0;
        for (unsigned i = 0; i < width; ++i) value |= std::uint64_t{bytes[i]} << (8 * i);
        call->replaceAllUsesWith(llvm::ConstantInt::get(type, value));
        call->eraseFromParent();
        ++folded;
    }
    return folded;
}

// The runtime read/write calls at a constant address inside the stack
// window become loads and stores on `stack`, which stands for that window.
// Until they do, a store and the load that reads it back are two opaque
// calls and nothing connects them, so the VM's decode chain cannot fold.
// The window as an alloca in the entry block, created if it is not there.
// While nothing uses it the optimizer deletes it as dead, so it has to be
// looked up again after every run rather than held onto.
llvm::AllocaInst *stack_window(llvm::Function &fn, std::uint64_t bytes) {
    llvm::BasicBlock &entry = fn.getEntryBlock();
    for (llvm::Instruction &inst : entry)
        if (auto *alloca = llvm::dyn_cast<llvm::AllocaInst>(&inst))
            if (alloca->getName().starts_with("vm.stack")) return alloca;
    llvm::IRBuilder<> b(&entry, entry.getFirstInsertionPt());
    return b.CreateAlloca(llvm::ArrayType::get(b.getInt8Ty(), bytes), nullptr, "vm.stack");
}

std::size_t lower_stack_memory(llvm::Function &fn, llvm::Value *stack, std::uint64_t low,
                               std::uint64_t high) {
    llvm::LLVMContext &ctx = fn.getContext();
    std::vector<llvm::CallInst *> calls;
    for (llvm::BasicBlock &block : fn)
        for (llvm::Instruction &inst : block)
            if (auto *call = llvm::dyn_cast<llvm::CallInst>(&inst))
                if (const llvm::Function *callee = call->getCalledFunction())
                    if (callee->getName().starts_with("__taroo_read_") ||
                        callee->getName().starts_with("__taroo_write_") ||
                        callee->getName() == "__taroo_read" || callee->getName() == "__taroo_write")
                        calls.push_back(call);

    std::size_t lowered = 0;
    for (llvm::CallInst *call : calls) {
        const llvm::Function *callee = call->getCalledFunction();
        const bool buffer = callee->getName() == "__taroo_read" || callee->getName() == "__taroo_write";
        if (buffer) {
            if (call->arg_size() != 4 || !call->getArgOperand(2)->getType()->isPointerTy()) continue;
            auto *address = llvm::dyn_cast<llvm::ConstantInt>(call->getArgOperand(1));
            auto *length = llvm::dyn_cast<llvm::ConstantInt>(call->getArgOperand(3));
            if (!address || !length || length->getValue().getActiveBits() > 64) continue;
            const auto at = address->getZExtValue(), size = length->getZExtValue();
            if (!size || at < low || at >= high || high - at < size) continue;
            llvm::IRBuilder<> b(call);
            auto *slot = b.CreateConstGEP1_64(llvm::Type::getInt8Ty(ctx), stack, at - low);
            auto *data = call->getArgOperand(2);
            if (callee->getName() == "__taroo_write")
                b.CreateMemMove(slot, llvm::MaybeAlign(1), data, llvm::MaybeAlign(1), size);
            else b.CreateMemMove(data, llvm::MaybeAlign(1), slot, llvm::MaybeAlign(1), size);
            call->eraseFromParent();
            ++lowered;
            continue;
        }
        const bool writing = callee->getName().starts_with("__taroo_write_");
        llvm::StringRef width = callee->getName().drop_front(writing ? 14 : 13);
        unsigned bits = 0;
        if (width.getAsInteger(10, bits) || bits == 0 || bits % 8 != 0) continue;
        if (call->arg_size() < (writing ? 3u : 2u)) continue;
        auto *address = llvm::dyn_cast<llvm::ConstantInt>(call->getArgOperand(1));
        if (address == nullptr) continue;
        const std::uint64_t at = address->getZExtValue();
        if (at < low || at >= high || high - at < bits / 8) continue;

        llvm::IRBuilder<> b(call);
        llvm::Value *slot = b.CreateConstGEP1_64(llvm::Type::getInt8Ty(ctx), stack, at - low);
        llvm::Type *type = llvm::IntegerType::get(ctx, bits);
        if (writing) {
            // The value is the third argument; it may be narrower or an FP
            // type, so take it as it is and let the store width follow.
            llvm::Value *value = call->getArgOperand(2);
            b.CreateAlignedStore(value, slot, llvm::MaybeAlign(1));
        } else {
            llvm::Value *value = b.CreateAlignedLoad(type, slot, llvm::MaybeAlign(1));
            if (value->getType() != call->getType()) {
                if (!call->getType()->isIntegerTy()) continue;
                value = b.CreateZExtOrTrunc(value, call->getType());
            }
            call->replaceAllUsesWith(value);
        }
        call->eraseFromParent();
        ++lowered;
    }
    return lowered;
}

// Shared emission code: default lifting still emits every instruction in the
// same order. The cache path supplies only new native blocks and uses the
// region's own membership to retain exactly its original static fault edges.
template<class FindBlock, class ShouldEmit>
Result<std::size_t> emit_native_steps(
    llvm::Module &module, const lift::StateLayout &layout,
    const sem::Lifter &lifter, const image::BinaryImage &image,
    const Region &region, llvm::Function &function, llvm::BasicBlock *unreached,
    const RegionLiftOptions &options, FindBlock &&find_block, ShouldEmit &&should_emit,
    const std::map<std::uint64_t, llvm::Function *> *helpers = nullptr) {
    auto *state = function.getArg(0);
    auto *mem = function.getArg(1);
    auto *i64 = llvm::Type::getInt64Ty(module.getContext());
    std::size_t emitted = 0;
    std::map<std::uint64_t, llvm::BasicBlock *> frontiers;
    lift::FragmentTranslator translator(module, layout);
    // A fault inside the region ends it: there is no answer on that path.
    translator.set_exit_hook([&](lift::Builder &) { return state; });
    translator.set_leave_hook([&](lift::Builder &b) {
        b.CreateRet(llvm::ConstantInt::get(i64, kRegionFault));
    });

    std::uint8_t bytes[16] = {};
    for (const auto &[address, step] : region.steps) {
        if (!should_emit(address)) continue;
        ++emitted;
        lift::Builder b(find_block(address));
        std::size_t have = sizeof(bytes);
        if (!image.read(address, bytes)) {
            // The region may end beside an unmapped byte. Re-read its available
            // prefix so retained-fragment validation and decoding stay exact.
            for (have = 0; have < sizeof(bytes); ++have)
                if (!image.read(address + have, {&bytes[have], 1})) break;
        }
        const sem::FragmentRef *fragment = nullptr;
        std::optional<sem::Fragment> fresh_fragment;
        if (const auto &saved = step.retained; saved && saved->fragment &&
            saved->arch == lifter.arch() && saved->arch == image.arch() &&
            saved->optimized == lifter.optimizes_fragments() &&
            saved->fragment->address() == address && saved->fragment->length() == step.length &&
            step.length && saved->encoding.size() == step.length && step.length <= have &&
            std::equal(saved->encoding.begin(), saved->encoding.end(), bytes)) {
            fragment = saved->fragment.get();
            if (options.fragment_diagnostics) ++options.fragment_diagnostics->reused_fragments;
        } else {
            if (options.fragment_diagnostics) ++options.fragment_diagnostics->fresh_fragment_lifts;
            auto lifted = lifter.lift_instruction({bytes, have}, address);
            if (!lifted) {
                // Reached only through junk the protector guards (see Region).
                b.CreateBr(unreached);
                continue;
            }
            fresh_fragment.emplace(std::move(*lifted));
            fragment = &*fresh_fragment;
        }
        if (auto ok = translator.emit(b, state, mem, *fragment); !ok) return std::unexpected(ok.error());

        const sem::Control control = fragment->control();
        if (helpers && step.synthetic_flow && control.kind() == archsem::ControlKind::Call) {
            auto call_target = control.successor(archsem::SuccessorRole::CallTarget);
            auto address = call_target ? call_target->address() : std::nullopt;
            auto helper = address ? helpers->find(*address) : helpers->end();
            auto *continuation = find_block(step.address + step.length);
            if (helper != helpers->end() && continuation) {
                // The original CALL was already emitted, including its stack
                // write. The helper's RET loads and pops that exact address.
                auto *target = b.CreateCall(helper->second, {state, mem});
                auto *outside = llvm::BasicBlock::Create(module.getContext(), "helper.unexpected", &function);
                llvm::IRBuilder<>(outside).CreateRet(target);
                b.CreateCondBr(b.CreateICmpEQ(target, b.getInt64(step.address + step.length)), continuation, outside);
                continue;
            }
        }
        auto exit = region.exits.find(address);
        const bool dispatches = exit != region.exits.end() && exit->second == RegionExit::Dispatch;
        if (dispatches) {
            // The one number this region exists to produce: where the VM
            // decided to go. The fragment names it: a computed jump or call
            // carries the target as a value, and so does a `ret`, whose
            // lifted form reads it off the stack. (Only the block-function
            // wrapper stores it to the program counter, and there is no
            // wrapper here.)
            llvm::Value *target = nullptr;
            for (archsem::Successor successor : control.successors())
                if (auto value = successor.target_value()) {
                    target = translator.value(*value);
                    if (target != nullptr) break;
                }
            if (target == nullptr) {
                b.CreateBr(unreached);
                continue;
            }
            target = b.CreateZExtOrTrunc(target, i64);
            if (options.internal_dispatch_targets.empty()) b.CreateRet(target);
            else {
                auto *outside = llvm::BasicBlock::Create(module.getContext(), "dispatch.outside", &function);
                llvm::IRBuilder<>(outside).CreateRet(target);
                std::set<std::uint64_t> added;
                for (auto at : options.internal_dispatch_targets)
                    if (auto *destination = find_block(at); destination && added.insert(at).second) {
                        auto *next = llvm::BasicBlock::Create(module.getContext(), "dispatch.next", &function);
                        b.CreateCondBr(b.CreateICmpEQ(target, llvm::ConstantInt::get(i64, at)), destination, next);
                        b.SetInsertPoint(next);
                    }
                b.CreateBr(outside);
            }
            continue;
        }
        if (step.successors.empty()) {
            b.CreateBr(unreached);
            continue;
        }
        auto block_for = [&](std::uint64_t to) -> llvm::BasicBlock * {
            auto *block = find_block(to);
            if (block) return block;
            if (!options.preserve_static_frontiers) return unreached;
            auto [it, inserted] = frontiers.try_emplace(to, nullptr);
            if (inserted) {
                it->second = llvm::BasicBlock::Create(module.getContext(),
                    std::format("frontier_{:x}", to), &function);
                llvm::IRBuilder<>(it->second).CreateRet(llvm::ConstantInt::get(i64, to));
            }
            return it->second;
        };
        if (step.successors.size() == 1) {
            b.CreateBr(block_for(step.successors.front()));
            continue;
        }
        // A conditional branch: both arms are in the region, and the opaque
        // predicate among them folds once the bookkeeping is concrete. Which
        // arm the condition selects comes from the successor roles, not from
        // the addresses: either arm may be the lower one.
        // The condition is on the edges: a successor is guarded When a value
        // holds or Unless it does. Taking it from there (rather than from the
        // control node, which x86 leaves unset) also says which arm is which.
        llvm::Value *cond = nullptr;
        std::optional<std::uint64_t> taken, fallthrough;
        for (archsem::Successor successor : control.successors()) {
            auto to = successor.address();
            if (!to) continue;
            const archsem::Guard guard = successor.guard();
            if (guard != archsem::Guard::When && guard != archsem::Guard::Unless) {
                fallthrough = *to; // unguarded: where it goes otherwise
                continue;
            }
            if (successor.guard_value() == archsem::kNoValue) continue;
            llvm::Value *value = translator.value(successor.guard_value());
            if (value == nullptr) continue;
            if (!value->getType()->isIntegerTy(1))
                value = b.CreateICmpNE(value, llvm::ConstantInt::get(value->getType(), 0));
            if (guard == archsem::Guard::Unless) value = b.CreateNot(value);
            if (cond == nullptr) {
                cond = value;
                taken = *to;
            } else if (!taken) {
                taken = *to;
            } else {
                fallthrough = *to;
            }
        }
        if (cond == nullptr || !taken || !fallthrough) {
            // More than two ways out, or a condition or arm the fragment did
            // not name: take neither rather than guess.
            b.CreateBr(unreached);
            continue;
        }
        b.CreateCondBr(cond, block_for(*taken), block_for(*fallthrough));
    }

    return emitted;
}

} // namespace

namespace {
// Translator helper blocks, setup allocas, runtime declarations, and diagnostic
// strings are appended during emission. Roll back all of them on rejection;
// no existing native instruction or synthetic entry branch is rewritten.
class NativeAppendTransaction {
    llvm::Module &module_;
    llvm::Function *last_function_;
    llvm::GlobalVariable *last_global_;
    llvm::Function *function_;
    llvm::BasicBlock *last_block_;
    llvm::Instruction *entry_branch_;
    std::vector<std::pair<llvm::Function *, llvm::AttributeList>> attributes_;
    bool committed_ = false;
public:
    NativeAppendTransaction(llvm::Module &module, llvm::Function *function)
        : module_(module),
          last_function_(module.empty() ? nullptr : &*module.rbegin()),
          last_global_(module.global_empty() ? nullptr : &*std::prev(module.global_end())),
          function_(function), last_block_(function ? &function->back() : nullptr),
          entry_branch_(function ? function->getEntryBlock().getTerminator() : nullptr) {
        for (auto &fn : module) attributes_.emplace_back(&fn, fn.getAttributes());
    }
    ~NativeAppendTransaction() {
        if (committed_) return;
        if (function_) {
            // First sever every edge/SSA use in new blocks, then remove any
            // entry setup instructions their emission introduced.
            auto *first = last_block_->getNextNode();
            for (auto *block = first; block; block = block->getNextNode()) block->dropAllReferences();
            auto &entry = function_->getEntryBlock();
            for (auto it = entry.begin(); it != entry.end();) {
                auto &inst = *it++;
                if (&inst != entry_branch_) inst.dropAllReferences();
            }
            for (auto it = entry.begin(); it != entry.end();) {
                auto &inst = *it++;
                if (&inst != entry_branch_) inst.eraseFromParent();
            }
            while (first) {
                auto *next = first->getNextNode();
                first->eraseFromParent();
                first = next;
            }
        }
        auto new_function = last_function_ ? std::next(last_function_->getIterator()) : module_.begin();
        auto new_global = last_global_ ? std::next(last_global_->getIterator()) : module_.global_begin();
        for (auto it = new_function; it != module_.end(); ++it) it->dropAllReferences();
        for (auto it = new_global; it != module_.global_end(); ++it) it->dropAllReferences();
        while (new_function != module_.end()) {
            auto &function = *new_function++;
            function.eraseFromParent();
        }
        while (new_global != module_.global_end()) {
            auto &global = *new_global++;
            global.eraseFromParent();
        }
        for (const auto &[fn, attributes] : attributes_) fn->setAttributes(attributes);
    }
    void commit() noexcept { committed_ = true; }
};
}

Result<detail::NativeRegionAppend> detail::append_native_region(
    llvm::Module &module, const lift::StateLayout &layout,
    const sem::Lifter &lifter, const image::BinaryImage &image,
    const Region &region, std::string_view name, NativeRegionStorage &storage) {
    if (&layout.type()->getContext() != &module.getContext() || lifter.arch() != image.arch() ||
        layout.registers().arch() != image.arch())
        return make_error(ErrorCode::InvalidArgument, "shared native region context or architecture mismatch");
    if (!region.steps.contains(region.entry))
        return make_error(ErrorCode::InvalidArgument, "shared native region has no entry instruction");
    if (std::ranges::any_of(region.exits, [](const auto &exit) { return exit.second == RegionExit::Budget; }))
        return make_error(ErrorCode::Incomplete, "shared native region has a recovery budget exit");
    if (storage.function && (storage.module != &module || storage.layout != &layout ||
        storage.lifter != &lifter || storage.image != &image || storage.function->getParent() != &module))
        return make_error(ErrorCode::InvalidArgument, "shared native region binding mismatch");
    if (!storage.function && (!storage.blocks.empty() || !storage.shapes.empty() || module.getFunction(name)))
        return make_error(ErrorCode::InvalidArgument, "shared native region storage is not empty");
    if (storage.function) {
        const auto &entry = storage.function->getEntryBlock();
        const auto *branch = llvm::dyn_cast<llvm::BranchInst>(entry.getTerminator());
        if (entry.size() != 1 || !branch || !branch->isUnconditional() ||
            !storage.unreached || storage.unreached->getParent() != storage.function)
            return make_error(ErrorCode::InvalidArgument, "shared native region has entry setup");
    }

    // Only new shapes are retained locally. Existing records are validated in
    // place; no append copies the whole accumulated graph or its map indexes.
    std::map<std::uint64_t, NativeRegionStorage::Shape> new_shapes;
    for (const auto &[at, step] : region.steps) {
        if (step.address != at || !step.length || step.length > 16)
            return make_error(ErrorCode::InvalidArgument, "malformed shared native instruction");
        std::vector<std::uint8_t> encoding(step.length);
        if (!image.read(at, encoding))
            return make_error(ErrorCode::InvalidArgument, "shared native instruction bytes unavailable");
        std::optional<RegionExit> exit;
        if (const auto found = region.exits.find(at); found != region.exits.end()) exit = found->second;
        std::vector<bool> successor_present;
        for (auto target : step.successors) successor_present.push_back(region.steps.contains(target));
        if (const auto found = storage.shapes.find(at); found != storage.shapes.end()) {
            const auto &shape = found->second;
            if (!storage.blocks.contains(at) || shape.length != step.length ||
                shape.successors != step.successors || shape.synthetic_flow != step.synthetic_flow ||
                shape.exit != exit || shape.encoding != encoding || shape.successor_present != successor_present)
                return make_error(ErrorCode::InvalidArgument, "shared native instruction shape or bytes changed");
        } else {
            if (storage.blocks.contains(at))
                return make_error(ErrorCode::InvalidArgument, "shared native instruction missing shape");
            new_shapes.emplace(at, NativeRegionStorage::Shape{
                step.length, step.successors, step.synthetic_flow, exit, std::move(encoding), std::move(successor_present)});
        }
    }

    NativeAppendTransaction transaction(module, storage.function);
    auto *fn = storage.function;
    const bool first = !fn;
    auto *unreached = storage.unreached;
    auto *last_old_block = fn ? &fn->back() : nullptr;
    if (first) {
        auto &context = module.getContext();
        auto *ptr = llvm::PointerType::getUnqual(context);
        fn = llvm::Function::Create(llvm::FunctionType::get(llvm::Type::getInt64Ty(context), {ptr, ptr}, false),
            llvm::Function::ExternalLinkage, name, module);
        fn->getArg(0)->setName("state");
        fn->getArg(1)->setName("mem");
        fn->addParamAttr(0, llvm::Attribute::NoAlias);
        llvm::BasicBlock::Create(context, "entry", fn);
    }
    std::map<std::uint64_t, llvm::BasicBlock *> new_blocks;
    for (const auto &[at, shape] : new_shapes)
        new_blocks.emplace(at, llvm::BasicBlock::Create(module.getContext(), std::format("i_{:x}", at), fn));
    auto find_block = [&](std::uint64_t at) -> llvm::BasicBlock * {
        if (!region.steps.contains(at)) return nullptr;
        if (const auto found = new_blocks.find(at); found != new_blocks.end()) return found->second;
        return storage.blocks.at(at);
    };
    if (first) {
        unreached = llvm::BasicBlock::Create(module.getContext(), "unreached", fn);
        llvm::IRBuilder<>(unreached).CreateRet(llvm::ConstantInt::get(llvm::Type::getInt64Ty(module.getContext()), kRegionFault));
        lift::Builder(&fn->getEntryBlock()).CreateBr(find_block(region.entry));
    }
    RegionLiftOptions options;
    options.optimize = options.deobfuscate = options.fold_image_reads = options.stack_memory = false;
    auto emitted = emit_native_steps(module, layout, lifter, image, region, *fn, unreached,
        options, find_block, [&](std::uint64_t at) { return new_blocks.contains(at); });
    if (!emitted) return std::unexpected(emitted.error());
    if (fn->getEntryBlock().size() != 1)
        return make_error(ErrorCode::Unsupported, "shared native emission introduced entry setup");
    for (const auto &[at, block] : new_blocks)
        if (!block->phis().empty())
            return make_error(ErrorCode::Unsupported, "shared native entry requires incoming SSA values");
    auto *first_new_block = first ? fn->getEntryBlock().getNextNode() : last_old_block->getNextNode();
    for (auto *block = first_new_block; block; block = block->getNextNode()) {
        if (!block->getTerminator())
            return make_error(ErrorCode::Unsupported, "shared native emission left an unterminated block");
        for (const auto &inst : *block) for (const auto &operand : inst.operands())
            if (const auto *definition = llvm::dyn_cast<llvm::Instruction>(operand.get());
                definition && (!lift::guest_pc(inst) || lift::guest_pc(*definition) != lift::guest_pc(inst)))
                return make_error(ErrorCode::Unsupported, "shared native emission has a cross-native SSA dependency");
    }
    auto *selected_entry = find_block(region.entry);
    storage.blocks.merge(new_blocks);
    storage.shapes.merge(new_shapes);
    storage.function = fn;
    storage.unreached = unreached;
    storage.module = &module;
    storage.layout = &layout;
    storage.lifter = &lifter;
    storage.image = &image;
    transaction.commit();
    return NativeRegionAppend{fn, selected_entry, *emitted};
}

Result<llvm::Function *> lift_region(llvm::Module &module, const lift::StateLayout &layout,
                                     const sem::Lifter &lifter, const image::BinaryImage &image,
                                     const Region &region, std::string_view name,
                                     const RegionLiftOptions &options) {
    llvm::LLVMContext &ctx = module.getContext();
    llvm::Type *ptr = llvm::PointerType::getUnqual(ctx);
    llvm::Type *i64 = llvm::Type::getInt64Ty(ctx);
    std::string fn_name(name);
    if (llvm::Function *existing = module.getFunction(fn_name); existing && !existing->isDeclaration())
        return make_error(ErrorCode::InvalidArgument, std::format("{} is already defined", fn_name));
    auto *fn = llvm::Function::Create(llvm::FunctionType::get(i64, {ptr, ptr}, false),
                                      llvm::Function::ExternalLinkage, fn_name, module);
    llvm::Value *state = fn->getArg(0);
    llvm::Value *mem = fn->getArg(1);
    state->setName("state");
    mem->setName("mem");
    fn->addParamAttr(0, llvm::Attribute::NoAlias);

    auto fail = [&](Error error) -> Result<llvm::Function *> {
        fn->eraseFromParent();
        return std::unexpected(std::move(error));
    };

    // One block per guest instruction, so the region's own edges wire them.
    auto *entry = llvm::BasicBlock::Create(ctx, "entry", fn);
    std::map<std::uint64_t, llvm::BasicBlock *> blocks;
    for (const auto &[address, step] : region.steps)
        blocks[address] = llvm::BasicBlock::Create(ctx, std::format("i_{:x}", address), fn);
    if (!blocks.contains(region.entry))
        return fail(Error{ErrorCode::InvalidArgument, "the region has no entry instruction"});

    // A path that leaves the region without reaching a dispatch: a fault, or
    // an instruction nothing decoded. Both are "no answer", not a target.
    auto *unreached = llvm::BasicBlock::Create(ctx, "unreached", fn);
    llvm::IRBuilder<>(unreached).CreateRet(llvm::ConstantInt::get(i64, kRegionFault));

    // The stack window, when the stack pointer is one of the concrete
    // registers: real memory for the slots the handler works on. The alloca
    // itself is made when the first access is rewritten onto it.
    bool windowed = false;
    std::uint64_t stack_low = 0, stack_high = 0;
    if (options.stack_memory) {
        const std::uint32_t sp = layout.registers().stack_pointer();
        if (auto it = options.concrete.find(sp); it != options.concrete.end()) {
            stack_low = it->second - options.stack_below;
            stack_high = it->second + options.stack_above;
            windowed = true;
        }
    }

    {
        lift::Builder b(entry);
        for (const auto &[reg, value] : options.concrete) {
            llvm::Type *type = layout.field_type(reg);
            if (!type->isIntegerTy()) continue;
            b.CreateStore(llvm::ConstantInt::get(type, value), layout.pointer(b, state, reg));
        }
        b.CreateBr(blocks.at(region.entry));
    }

    std::map<std::uint64_t, llvm::Function *> helpers;
    if (options.inline_small_calls) {
        std::set<std::uint64_t> inspected;
        for (const auto &[site, step] : region.steps) {
            if (!step.synthetic_flow || !step.retained) continue;
            const auto control = step.retained->fragment->control();
            if (control.kind() != archsem::ControlKind::Call) continue;
            const auto successor = control.successor(archsem::SuccessorRole::CallTarget);
            const auto target = successor ? successor->address() : std::nullopt;
            if (!target || !inspected.insert(*target).second) continue;
            RegionOptions limits;
            limits.max_instructions = limits.max_states = 64;
            limits.retain_fragments = true;
            auto helper = recover_region(lifter, image, *target, limits);
            if (!helper || !helper->complete()) continue;
            bool leaf = !helper->exits.empty();
            for (const auto &[at, body] : helper->steps) {
                auto kind = body.retained->fragment->control().kind();
                if (kind == archsem::ControlKind::Call) leaf = false;
                if (auto exit = helper->exits.find(at); exit != helper->exits.end())
                    if (exit->second != RegionExit::Dispatch || kind != archsem::ControlKind::Return) leaf = false;
            }
            if (!leaf) continue;
            RegionLiftOptions raw;
            raw.optimize = raw.deobfuscate = raw.stack_memory = raw.fold_image_reads = false;
            auto lifted = lift_region(module, layout, lifter, image, *helper,
                std::format("{}.helper_{:x}", fn_name, *target), raw);
            if (!lifted) return fail(lifted.error());
            (*lifted)->setLinkage(llvm::GlobalValue::InternalLinkage);
            (*lifted)->addFnAttr(llvm::Attribute::AlwaysInline);
            helpers.emplace(*target, *lifted);
        }
    }
    if (auto emitted = emit_native_steps(module, layout, lifter, image, region, *fn, unreached,
            options, [&](std::uint64_t at) -> llvm::BasicBlock * {
                const auto found = blocks.find(at);
                return found == blocks.end() ? nullptr : found->second;
            },
            [](std::uint64_t) { return true; }, &helpers); !emitted)
        return fail(emitted.error());
    // Inline only the native helpers we just created. A module-wide inliner
    // would also expand typed hardware operations (CPUID, etc.) into generic
    // opaque wrappers and hide their semantics from the raw evaluator.
    if (!helpers.empty()) {
        std::vector<llvm::CallInst *> calls;
        for (auto &block : *fn) for (auto &inst : block)
            if (auto *call = llvm::dyn_cast<llvm::CallInst>(&inst))
                for (const auto &[target, helper] : helpers)
                    if (call->getCalledFunction() == helper) calls.push_back(call);
        for (auto *call : calls) {
            llvm::InlineFunctionInfo info;
            auto result = llvm::InlineFunction(*call, info);
            if (!result.isSuccess())
                return fail(Error{ErrorCode::InvalidArgument,
                    std::format("native helper inlining failed: {}", result.getFailureReason())});
        }
        for (const auto &[target, helper] : helpers)
            if (helper->use_empty()) helper->eraseFromParent();
    }
    if (!options.optimize) {
        if (options.fold_image_reads) fold_image_reads(*fn, image);
        return fn;
    }
    if (options.inline_small_calls) {
        // Give SROA ownership of the working register file. Direct loads and
        // stores through the external State pointer do not become loop PHIs,
        // so a helper's balanced stack updates otherwise remain memory-backed.
        // Runtime operations receive the working state whenever their native
        // descriptor says they access registers. Copy every field back on each
        // ordinary/fault region exit, including unexpected return targets.
        llvm::IRBuilder<> setup(&fn->getEntryBlock(), fn->getEntryBlock().getFirstInsertionPt());
        auto *local = setup.CreateAlloca(layout.type(), nullptr, "native.state");
        state->replaceAllUsesWith(local);
        for (std::uint32_t reg = 0; reg < layout.registers().registers().size(); ++reg)
            setup.CreateStore(setup.CreateLoad(layout.field_type(reg), layout.pointer(setup, state, reg)),
                              layout.pointer(setup, local, reg));
        for (auto &block : *fn)
            if (auto *ret = llvm::dyn_cast<llvm::ReturnInst>(block.getTerminator())) {
                llvm::IRBuilder<> finish(ret);
                for (std::uint32_t reg = 0; reg < layout.registers().registers().size(); ++reg)
                    finish.CreateStore(finish.CreateLoad(layout.field_type(reg), layout.pointer(finish, local, reg)),
                                       layout.pointer(finish, state, reg));
            }
    }
    // An address is a constant only once the arithmetic that built it has
    // folded, and a rewritten access only forwards once the optimizer runs
    // again -- and each round of forwarding exposes further constants (the
    // decode chain reads back what an earlier instruction pushed). So
    // optimize, rewrite, and go round until nothing new turns up.
    for (int round = 0; round < 8; ++round) {
        lift::optimize(module);
        llvm::Function *live = module.getFunction(fn_name);
        if (live == nullptr) break;
        std::size_t changed = 0;
        if (options.fold_image_reads) changed += fold_image_reads(*live, image);
        if (windowed) {
            llvm::AllocaInst *stack = stack_window(*live, stack_high - stack_low);
            const std::size_t lowered = lower_stack_memory(*live, stack, stack_low, stack_high);
            changed += lowered;
            if (lowered == 0 && stack->use_empty()) stack->eraseFromParent();
        }
        if (changed == 0) break;
    }
    if (options.deobfuscate)
        if (llvm::Function *live = module.getFunction(fn_name); live != nullptr) {
            analysis::MbaOptions mba;
            if (options.inline_small_calls) mba.max_bits = 512;
            if (auto folded = analysis::simplify_mba(*live, mba); !folded)
                return std::unexpected(folded.error());
            lift::optimize(module);
        }
    if (options.fold_carry_loops)
        while (auto *live = module.getFunction(fn_name)) {
            if (analysis::simplify_carry_loops(*live) == 0) break;
            lift::optimize(module);
        }
    return module.getFunction(fn_name);
}

} // namespace taroo::devirt
