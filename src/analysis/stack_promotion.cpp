#include "taroo/analysis/stack_promotion.hpp"

#include "taroo/analysis/stack_pointer.hpp"
#include "taroo/lift/function.hpp"
#include "taroo/lift/runtime.hpp"
#include "taroo/lift/state.hpp"

#include <llvm/IR/Constants.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Module.h>

#include <algorithm>
#include <functional>
#include <map>
#include <cstdio>
#include <cstdlib>

#include <llvm/Support/raw_ostream.h>
#include <format>
#include <optional>
#include <vector>

namespace taroo::analysis {
namespace {

enum class Access { Read, Write, ReadBytes, WriteBytes };

struct StackAccess {
    llvm::CallInst *call;
    Access kind;
    std::int64_t offset; // from the entry stack pointer
    std::uint64_t size;  // bytes
};

std::optional<Access> access_kind(const llvm::CallInst &call, std::uint64_t *size) {
    const llvm::Function *fn = call.getCalledFunction();
    if (fn == nullptr) return std::nullopt;
    llvm::StringRef name = fn->getName();
    for (unsigned bits : {8u, 16u, 32u, 64u}) {
        if (name == lift::runtime::read_name(bits)) return *size = bits / 8, Access::Read;
        if (name == lift::runtime::write_name(bits)) return *size = bits / 8, Access::Write;
    }
    auto bytes = [&](Access kind) -> std::optional<Access> {
        auto *n = llvm::dyn_cast<llvm::ConstantInt>(call.getArgOperand(3));
        if (n == nullptr) return std::nullopt;
        *size = n->getZExtValue();
        return kind;
    };
    if (name == llvm::StringRef(lift::runtime::kReadBytes.data(), lift::runtime::kReadBytes.size()))
        return bytes(Access::ReadBytes);
    if (name == llvm::StringRef(lift::runtime::kWriteBytes.data(), lift::runtime::kWriteBytes.size()))
        return bytes(Access::WriteBytes);
    return std::nullopt;
}

class Promoter {
public:
    Promoter(llvm::Function &fn, std::uint64_t entry, std::uint64_t sp_field,
             std::vector<std::uint64_t> frame_fields, std::int64_t callee_adjust,
             std::int64_t outgoing_area, std::function<bool(const llvm::CallInst &)> stack_args)
        : fn_(fn), sp_(fn, entry, sp_field, callee_adjust, std::move(frame_fields)),
          outgoing_area_(outgoing_area), stack_args_(std::move(stack_args)) {}

    void trace(std::string_view why) const {
        if (std::getenv("TAROO_DEBUG_PROMOTE"))
            std::fputs((fn_.getName().str() + ": " + std::string(why) + '\n').c_str(), stderr);
    }

    // Returns the number of accesses rewritten.
    std::size_t run() {
        if (!collect()) return trace("escape"), 0;

        // Promotable window: below the entry SP, and with calls above the
        // lowest call-site SP plus the outgoing area (home space and stack
        // arguments the callees read and write through guest memory).
        std::optional<std::int64_t> floor;
        for (const auto &[call, sp] : sp_.at_calls()) {
            if (!sp.is_const()) return trace("unknown SP at a call"), 0;
            // Above the call's SP: the return-address slot (x86-64) and home
            // space, plus stack arguments when the callee reads them.
            std::int64_t limit = sp.value + outgoing_area_ + (stack_args_(*call) ? 128 : 0);
            floor = floor ? std::min(*floor, limit) : limit;
        }
        const std::int64_t boundary = 0;
        std::vector<StackAccess> promoted;
        std::int64_t low = boundary;
        for (const StackAccess &a : accesses_) {
            std::int64_t end = a.offset + static_cast<std::int64_t>(a.size);
            bool below_entry = end <= boundary;
            bool above_floor = !floor || a.offset >= *floor;
            bool inside = below_entry && above_floor;
            bool straddles = (a.offset < boundary && end > boundary) ||
                             (floor && a.offset < *floor && end > *floor);
            if (straddles) return trace("access straddles the window"), 0;
            if (inside) {
                promoted.push_back(a);
                low = std::min(low, a.offset);
            }
        }
        if (promoted.empty()) return trace(std::format("no accesses in window ({} total)", accesses_.size())), 0;

        std::uint64_t frame_size = static_cast<std::uint64_t>(boundary - low);
        llvm::LLVMContext &ctx = fn_.getContext();
        llvm::IRBuilder<> entry(&fn_.getEntryBlock(), fn_.getEntryBlock().getFirstInsertionPt());
        llvm::AllocaInst *frame =
            entry.CreateAlloca(llvm::ArrayType::get(llvm::Type::getInt8Ty(ctx), frame_size), nullptr, "frame");
        frame->setAlignment(llvm::Align(16));

        for (const StackAccess &a : promoted) {
            llvm::IRBuilder<> b(a.call);
            llvm::Value *slot = b.CreateConstInBoundsGEP1_64(b.getInt8Ty(), frame,
                                                             static_cast<std::uint64_t>(a.offset - low));
            switch (a.kind) {
            case Access::Read: {
                auto *load = b.CreateAlignedLoad(a.call->getType(), slot, llvm::Align(1));
                a.call->replaceAllUsesWith(load);
                break;
            }
            case Access::Write:
                b.CreateAlignedStore(a.call->getArgOperand(2), slot, llvm::Align(1));
                break;
            case Access::ReadBytes:
                b.CreateMemCpy(a.call->getArgOperand(2), llvm::Align(1), slot, llvm::Align(1), a.size);
                break;
            case Access::WriteBytes:
                b.CreateMemCpy(slot, llvm::Align(1), a.call->getArgOperand(2), llvm::Align(1), a.size);
                break;
            }
            a.call->eraseFromParent();
        }
        return promoted.size();
    }

private:
    // Finds the stack accesses and checks that the stack pointer does not
    // escape. False: leave the function alone.
    bool collect() {
        for (llvm::BasicBlock &block : fn_) {
            for (llvm::Instruction &inst : block) {
                SpValue value = sp_.offset(&inst);
                if (value.kind == SpValue::Bottom) {
                    // May hold a stack address at an unknown offset: allowed
                    // only as more such arithmetic or a register write-back.
                    for (llvm::User *user : inst.users()) {
                        if (llvm::isa<llvm::BinaryOperator>(user) || llvm::isa<llvm::PHINode>(user)) continue;
                        auto *store = llvm::dyn_cast<llvm::StoreInst>(user);
                        if (store != nullptr && store->getValueOperand() == &inst &&
                            sp_.tracked_field(store->getPointerOperand()))
                            continue;
                        trace("stack address at an unknown offset is used");
                        return false;
                    }
                    continue;
                }
                if (!value.is_const()) continue;
                for (llvm::User *user : inst.users())
                    if (!allowed_use(inst, *user)) return false;
            }
        }
        return true;
    }

    bool only_written_back(const llvm::Value *v) const {
        for (const llvm::User *user : v->users()) {
            auto *store = llvm::dyn_cast<llvm::StoreInst>(user);
            if (store == nullptr || store->getValueOperand() != v ||
                sp_.tracked_field(store->getPointerOperand()) !=
                    sp_.tracked_field(llvm::cast<llvm::LoadInst>(v)->getPointerOperand()))
                return false;
        }
        return true;
    }

    // A use of the SP-derived `value` that keeps the frame private.
    bool allowed_use(llvm::Instruction &value, llvm::User &user) {
        bool ok = allowed_use_impl(value, user);
        if (!ok && std::getenv("TAROO_DEBUG_PROMOTE")) {
            std::string text;
            llvm::raw_string_ostream stream(text);
            stream << fn_.getName() << ": escape via ";
            user.print(stream);
            std::fputs((text + "\n").c_str(), stderr);
        }
        return ok;
    }

    bool allowed_use_impl(llvm::Instruction &value, llvm::User &user) {
        // More stack arithmetic: checked on its own (a known offset, or the
        // unknown-offset rule in collect()).
        if (llvm::isa<llvm::BinaryOperator>(user) || llvm::isa<llvm::PHINode>(user)) {
            SpValue result = sp_.offset(&user);
            return result.is_const() || result.kind == SpValue::Bottom || result.kind == SpValue::Top;
        }
        if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&user))
            return store->getValueOperand() == &value && sp_.tracked_field(store->getPointerOperand());
        if (auto *call = llvm::dyn_cast<llvm::CallInst>(&user)) {
            std::uint64_t size = 0;
            auto kind = access_kind(*call, &size);
            if (!kind || call->getArgOperand(1) != &value) return false; // escapes as a value
            for (unsigned i = 2; i < call->arg_size(); ++i)
                if (call->getArgOperand(i) == &value) return false; // stored as data
            accesses_.push_back({call, *kind, sp_.offset(&value).value, size});
            return true;
        }
        return false;
    }

    llvm::Function &fn_;
    StackPointerAnalysis sp_;
    std::int64_t outgoing_area_;
    std::function<bool(const llvm::CallInst &)> stack_args_;
    std::vector<StackAccess> accesses_;
};

} // namespace

StackPromotionStats promote_stack(llvm::Module &module, const discover::Program &program,
                                  CallingConv cc) {
    const image::BinaryImage &image = program.image();
    const arch::RegisterFile &file = arch::RegisterFile::get(image.arch());
    lift::StateLayout layout(module.getContext(), file);
    std::int64_t adjust = image.arch() == Arch::X86_64 ? 8 : 0;
    // Return-address slot (x86-64) and home space (Win64).
    std::int64_t outgoing = adjust + (cc == CallingConv::Win64 ? 32 : 0);

    // Frame pointers, tracked as callee-saved holders of stack addresses.
    std::vector<std::uint64_t> frame_fields{
        layout.offset_of(*file.find(image.arch() == Arch::X86_64 ? "rbp" : "x29"))};
    // Stack arguments start above the return address (x86-64) and home space.
    const std::int64_t incoming_start = adjust + (cc == CallingConv::Win64 ? 32 : 0);
    std::map<const llvm::Function *, bool> reads_incoming;
    auto callee_reads_stack_args = [&](const llvm::CallInst &call) {
        const llvm::Function *callee = call.getCalledFunction();
        if (callee == nullptr || callee->isDeclaration()) return true; // unknown: assume it does
        auto [it, inserted] = reads_incoming.try_emplace(callee, false);
        if (!inserted) return it->second;
        std::uint64_t callee_entry = 0;
        if (!callee->getName().starts_with("sub_") ||
            callee->getName().drop_front(4).getAsInteger(16, callee_entry))
            return it->second = true;
        StackPointerAnalysis callee_sp(*callee, callee_entry, layout.offset_of(file.stack_pointer()),
                                       adjust, frame_fields);
        for (const llvm::BasicBlock &block : *callee)
            for (const llvm::Instruction &inst : block)
                if (const auto *access = llvm::dyn_cast<llvm::CallInst>(&inst)) {
                    std::uint64_t size = 0;
                    if (!access_kind(*access, &size)) continue;
                    SpValue at = callee_sp.offset(access->getArgOperand(1));
                    if (at.is_const() && at.value >= incoming_start) return it->second = true;
                }
        return it->second;
    };

    StackPromotionStats stats;
    for (const auto &[entry, info] : program.functions()) {
        llvm::Function *fn = module.getFunction(lift::function_name(entry));
        if (fn == nullptr || fn->isDeclaration()) continue;
        ++stats.functions;
        std::size_t rewritten = Promoter(*fn, entry, layout.offset_of(file.stack_pointer()),
                                         frame_fields, adjust, outgoing, callee_reads_stack_args)
                                    .run();
        if (rewritten != 0) {
            ++stats.promoted;
            stats.accesses += rewritten;
        }
    }
    return stats;
}

} // namespace taroo::analysis
