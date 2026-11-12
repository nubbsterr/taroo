#include "taroo/devirt/explore.hpp"
#include "taroo/devirt/lift.hpp"
#include "taroo/image/loader.hpp"
#include "taroo/lift/module.hpp"
#include <llvm/Bitcode/BitcodeReader.h>
#include <llvm/Bitcode/BitcodeWriter.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/MemoryBuffer.h>
#include <llvm/Support/SHA256.h>
#include <llvm/ADT/StringExtras.h>
#include <gtest/gtest.h>
#include <chrono>
#include <fstream>

using namespace taroo;
namespace {
constexpr std::uint64_t entry = 0x1000;
constexpr std::string_view producer = "test-executable-build-1";
class DevirtPreparedCache : public ::testing::Test {
protected:
    std::filesystem::path root;
    void SetUp() override {
        root = std::filesystem::temp_directory_path() /
            std::format("taroo-prepared-{}", std::chrono::steady_clock::now().time_since_epoch().count());
        ASSERT_TRUE(std::filesystem::create_directory(root));
    }
    void TearDown() override { std::filesystem::remove_all(root); }
    image::BinaryImage sample() {
        // push rbx; mov rbx,rcx; add rbx,3; write/read stack; pop rbx; ret
        return image::load_raw({0x53, 0x48, 0x89, 0xcb, 0x48, 0x83, 0xc3, 0x03,
            0x48, 0x89, 0x5c, 0x24, 0xf8, 0x48, 0x8b, 0x44, 0x24, 0xf8, 0x5b, 0xc3}, Arch::X86_64, entry);
    }
    void seed(devirt::NativeHandlerCache &cache, const image::BinaryImage &image, std::uint64_t at = entry) {
        devirt::ByteStore memory(&image);
        auto result = cache.evaluate(at, memory);
        ASSERT_TRUE(result) << result.error().message;
    }
    // Deliberately rehash malformed but parseable modules to exercise structural
    // checks independently of the outer corruption detector.
    void rewrite(const std::filesystem::path &directory, const std::function<void(llvm::Module &)> &change) {
        auto path = directory / "0000000000001000.bc";
        llvm::LLVMContext context;
        auto input = llvm::MemoryBuffer::getFile(path.string()); ASSERT_TRUE(input);
        auto module = llvm::parseBitcodeFile((*input)->getMemBufferRef(), context); ASSERT_TRUE(bool(module));
        change(**module);
        llvm::SmallVector<char, 0> data;
        llvm::raw_svector_ostream stream(data); llvm::WriteBitcodeToFile(**module, stream);
        std::ofstream file(path, std::ios::binary); file.write(data.data(), data.size()); file.close(); ASSERT_TRUE(file);
        auto manifest = llvm::MemoryBuffer::getFile((directory / "manifest.json").string()); ASSERT_TRUE(manifest);
        auto parsed = llvm::json::parse((*manifest)->getBuffer()); ASSERT_TRUE(bool(parsed));
        auto *record = parsed->getAsObject()->getArray("handlers")->front().getAsObject();
        llvm::SHA256 hash; hash.update(llvm::StringRef(data.data(), data.size()));
        (*record)["sha256"] = llvm::toHex(hash.final(), true); (*record)["bytes"] = data.size();
        std::string text; llvm::raw_string_ostream out(text); out << *parsed;
        std::ofstream manifest_file(directory / "manifest.json"); manifest_file << text;
    }
};
}

TEST_F(DevirtPreparedCache, WarmHandlersPreserveInputIndependenceAndOrderedEffects) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto image = sample(); auto lifter = sem::Lifter::create(image.arch()); ASSERT_TRUE(lifter);
    devirt::NativeHandlerCache cold(*lifter, image); seed(cold, image);
    ASSERT_TRUE(cold.save_prepared(root / "snapshot", producer));
    devirt::NativeHandlerCache warm(*lifter, image);
    std::string digest;
    auto loaded = warm.load_prepared(root / "snapshot", producer, &digest); ASSERT_TRUE(loaded) << loaded.error().message;
    EXPECT_EQ(*loaded, 1u);
    auto manifest = llvm::MemoryBuffer::getFile((root / "snapshot" / "manifest.json").string()); ASSERT_TRUE(manifest);
    llvm::SHA256 hash; hash.update((*manifest)->getBuffer()); EXPECT_EQ(digest, llvm::toHex(hash.final(), true));
    llvm::LLVMContext context; lift::StateLayout layout(context, arch::RegisterFile::get(image.arch()));
    for (auto value : {0ull, 1ull, ~0ull, 0x8000000000000000ull, 0x0123456789abcdefull}) {
        devirt::EvalOptions eval;
        eval.registers = devirt::concrete_registers(layout, {{"rcx", value}, {"rbx", value ^ 123}, {"rsp", 0x9008}});
        eval.capture_semantics = eval.capture_memory_effects = true;
        devirt::ByteStore a(&image), b(&image);
        auto left = cold.evaluate(entry, a, eval), right = warm.evaluate(entry, b, eval);
        ASSERT_TRUE(left); ASSERT_TRUE(right);
        EXPECT_EQ(right->stop, left->stop); EXPECT_EQ(right->next, left->next);
        EXPECT_EQ(right->registers, left->registers);
        EXPECT_EQ(right->registers.at(*layout.registers().find("rax")), value + 3);
        ASSERT_TRUE(right->memory_trace_complete); ASSERT_TRUE(left->memory_trace_complete);
        ASSERT_EQ(left->memory_accesses.size(), 5u); ASSERT_EQ(right->memory_accesses.size(), 5u);
        for (unsigned i = 0; i < 5; ++i) {
            const auto &x = left->memory_accesses[i], &y = right->memory_accesses[i];
            EXPECT_EQ(x.write, y.write); EXPECT_EQ(x.address, y.address); EXPECT_EQ(x.bytes, y.bytes);
            EXPECT_EQ(x.instruction, y.instruction); EXPECT_EQ(x.step, y.step);
            auto xv = x.value.evaluate({}), yv = y.value.evaluate({});
            ASSERT_TRUE(xv); ASSERT_TRUE(yv); EXPECT_EQ(*xv, *yv);
        }
        EXPECT_EQ(a.read(0x8ff8, 16), b.read(0x8ff8, 16));
    }
    EXPECT_FALSE(warm.load_prepared(root / "snapshot", producer));
    EXPECT_FALSE(cold.save_prepared(root / "snapshot", producer)); // no overwrite
}

TEST_F(DevirtPreparedCache, SharedEntriesAreSerializedAsIndependentValidatedHandlers) {
    auto image = image::load_raw({0x48,0x89,0xc8, 0x48,0x01,0xd0, 0xc3}, Arch::X86_64, entry);
    auto lifter = sem::Lifter::create(image.arch());
    ASSERT_TRUE(lifter);
    devirt::NativeHandlerCache cold(*lifter, image);
    seed(cold, image);
    seed(cold, image, entry + 3);
    ASSERT_EQ(cold.size(), 2u);
    ASSERT_EQ(cold.statistics().lifted_instruction_instances, 3u);
    ASSERT_TRUE(cold.save_prepared(root / "shared", producer));
    devirt::NativeHandlerCache loaded(*lifter, image);
    auto count = loaded.load_prepared(root / "shared", producer);
    ASSERT_TRUE(count) << count.error().message;
    EXPECT_EQ(*count, 2u);
    llvm::LLVMContext context;
    lift::StateLayout layout(context, arch::RegisterFile::get(image.arch()));
    devirt::EvalOptions options;
    options.registers = devirt::concrete_registers(layout, {{"rax",42}, {"rcx",7}, {"rdx",5}, {"rsp",0x9008}});
    options.capture_semantics = options.capture_memory_effects = true;
    devirt::ByteStore a(&image), b(&image);
    auto original = cold.evaluate(entry + 3, a, options);
    auto restored = loaded.evaluate(entry + 3, b, options);
    ASSERT_TRUE(original);
    ASSERT_TRUE(restored);
    EXPECT_EQ(restored->stop, devirt::EvalStop::Returned);
    EXPECT_EQ(restored->registers.at(*layout.registers().find("rax")), 47u);
    EXPECT_EQ(restored->registers, original->registers);
    EXPECT_EQ(restored->steps, original->steps);
    EXPECT_EQ(a.written(), b.written());
    EXPECT_EQ(restored->memory_trace_complete, original->memory_trace_complete);
    ASSERT_EQ(restored->memory_accesses.size(), original->memory_accesses.size());
    for (std::size_t i = 0; i < original->memory_accesses.size(); ++i) {
        EXPECT_EQ(restored->memory_accesses[i].step, original->memory_accesses[i].step);
        EXPECT_EQ(restored->memory_accesses[i].instruction, original->memory_accesses[i].instruction);
        EXPECT_EQ(restored->memory_accesses[i].address, original->memory_accesses[i].address);
    }
}

TEST_F(DevirtPreparedCache, RejectsDifferentImageProducerOptionsAndCapacity) {
    auto image = sample(); auto lifter = sem::Lifter::create(image.arch()); ASSERT_TRUE(lifter);
    devirt::NativeHandlerCache cold(*lifter, image); seed(cold, image);
    ASSERT_TRUE(cold.save_prepared(root / "snapshot", producer));
    devirt::NativeHandlerCache same(*lifter, image);
    EXPECT_FALSE(same.load_prepared(root / "snapshot", "different-build")); EXPECT_EQ(same.size(), 0u);
    auto other = image::load_raw({0x90, 0xc3}, image.arch(), entry);
    devirt::NativeHandlerCache changed(*lifter, other); EXPECT_FALSE(changed.load_prepared(root / "snapshot", producer));
    devirt::RegionOptions options; --options.max_instructions;
    devirt::NativeHandlerCache limited(*lifter, image, options); EXPECT_FALSE(limited.load_prepared(root / "snapshot", producer));
    auto plain = sem::Lifter::create(image.arch(), sem::LiftOptions{false}); ASSERT_TRUE(plain);
    devirt::NativeHandlerCache unoptimized(*plain, image); EXPECT_FALSE(unoptimized.load_prepared(root / "snapshot", producer));
    devirt::NativeHandlerCache full(*lifter, image, {}, 0); EXPECT_FALSE(full.load_prepared(root / "snapshot", producer));
    auto aarch64 = sem::Lifter::create(Arch::AArch64); ASSERT_TRUE(aarch64);
    devirt::NativeHandlerCache mismatched_lifter(*aarch64, image);
    EXPECT_FALSE(mismatched_lifter.load_prepared(root / "snapshot", producer));
    EXPECT_FALSE(same.load_prepared(root / "absent", producer));
    // Failed loads do not poison later compatible loads.
    ASSERT_TRUE(same.load_prepared(root / "snapshot", producer));
}

TEST_F(DevirtPreparedCache, CorruptionRejectsWholeSnapshotWithoutPartialInstallation) {
    auto image = sample(); auto lifter = sem::Lifter::create(image.arch()); ASSERT_TRUE(lifter);
    devirt::NativeHandlerCache cold(*lifter, image); seed(cold, image); seed(cold, image, entry + 1);
    ASSERT_EQ(cold.size(), 2u); ASSERT_TRUE(cold.save_prepared(root / "snapshot", producer));
    std::ofstream corrupt(root / "snapshot" / "0000000000001001.bc", std::ios::binary | std::ios::app);
    corrupt << "corrupt"; corrupt.close();
    devirt::NativeHandlerCache warm(*lifter, image);
    EXPECT_FALSE(warm.load_prepared(root / "snapshot", producer)); EXPECT_EQ(warm.size(), 0u);
    seed(warm, image); EXPECT_EQ(warm.size(), 1u);
}

TEST_F(DevirtPreparedCache, RejectsRehashedWrongSignatureTargetStateAndRuntime) {
    auto image = sample(); auto lifter = sem::Lifter::create(image.arch()); ASSERT_TRUE(lifter);
    devirt::NativeHandlerCache cold(*lifter, image); seed(cold, image);
    const std::vector<std::function<void(llvm::Module &)>> changes{
        [](auto &m) { m.getFunction("region_1000")->setName("wrong_entry"); },
        [](auto &m) { m.setDataLayout("e-p:32:32"); },
        [](auto &m) {
            auto *fn = m.getFunction("region_1000"); fn->eraseFromParent();
            llvm::IRBuilder<> b(m.getContext());
            auto *replacement = llvm::Function::Create(llvm::FunctionType::get(b.getInt32Ty(), {b.getPtrTy(), b.getPtrTy()}, false),
                llvm::Function::ExternalLinkage, "region_1000", m);
            b.SetInsertPoint(llvm::BasicBlock::Create(m.getContext(), "entry", replacement)); b.CreateRet(b.getInt32(0));
        },
        [](auto &m) {
            for (auto *type : m.getIdentifiedStructTypes()) if (type->getName().starts_with("taroo.state.")) {
                std::vector<llvm::Type *> fields(type->elements().begin(), type->elements().end());
                fields[0] = llvm::Type::getInt32Ty(m.getContext()); type->setBody(fields);
            }
        },
        [](auto &m) { for (auto &fn : m) if (fn.getName().starts_with("__taroo_read_")) { fn.setName("unknown_runtime"); break; } }
    };
    for (unsigned i = 0; i < changes.size(); ++i) {
        SCOPED_TRACE(i); auto path = root / std::to_string(i);
        ASSERT_TRUE(cold.save_prepared(path, producer)); rewrite(path, changes[i]);
        devirt::NativeHandlerCache warm(*lifter, image);
        EXPECT_FALSE(warm.load_prepared(path, producer)); EXPECT_EQ(warm.size(), 0u);
    }
}

TEST_F(DevirtPreparedCache, IncompleteNativeRegionsAreNotPublished) {
    auto image = sample(); auto lifter = sem::Lifter::create(image.arch()); ASSERT_TRUE(lifter);
    devirt::RegionOptions options; options.max_instructions = 1;
    devirt::NativeHandlerCache cold(*lifter, image, options); seed(cold, image);
    ASSERT_EQ(cold.size(), 1u); ASSERT_TRUE(cold.save_prepared(root / "snapshot", producer));
    devirt::NativeHandlerCache warm(*lifter, image, options);
    auto loaded = warm.load_prepared(root / "snapshot", producer); ASSERT_TRUE(loaded);
    EXPECT_EQ(*loaded, 0u); EXPECT_EQ(warm.size(), 0u);
}

TEST_F(DevirtPreparedCache, SharedDecodeFaultEntriesAreNotPublishedAsComplete) {
    auto image = image::load_raw({0x48,0x89,0xc8, 0x48,0x01,0xd0, 0x0f}, Arch::X86_64, entry);
    auto lifter = sem::Lifter::create(image.arch()); ASSERT_TRUE(lifter);
    devirt::NativeHandlerCache cold(*lifter, image);
    seed(cold, image);
    seed(cold, image, entry + 3);
    ASSERT_EQ(cold.size(), 2u);
    ASSERT_EQ(cold.statistics().shared_native_entries, 1u);
    ASSERT_TRUE(cold.save_prepared(root / "incomplete-shared", producer));
    devirt::NativeHandlerCache warm(*lifter, image);
    auto loaded = warm.load_prepared(root / "incomplete-shared", producer);
    ASSERT_TRUE(loaded);
    EXPECT_EQ(*loaded, 0u);
}

TEST_F(DevirtPreparedCache, AppendedNativePrefixesRoundTripAsIndependentHandlers) {
    auto image = image::load_raw({0x48,0x89,0xc8, 0xeb,0x07,
        0x48,0x89,0xd0, 0xeb,0x02, 0x90,0x90,
        0x4c,0x01,0xc0, 0x49,0x89,0x01, 0xc3}, Arch::X86_64, entry);
    auto lifter = sem::Lifter::create(image.arch()); ASSERT_TRUE(lifter);
    devirt::NativeHandlerCache cold(*lifter, image);
    seed(cold, image); seed(cold, image, entry + 5);
    EXPECT_EQ(cold.statistics().lifted_instruction_instances, 7u);
    ASSERT_TRUE(cold.save_prepared(root / "appended", producer));
    devirt::NativeHandlerCache warm(*lifter, image);
    auto loaded = warm.load_prepared(root / "appended", producer);
    ASSERT_TRUE(loaded); EXPECT_EQ(*loaded, 2u);
    llvm::LLVMContext context;
    lift::StateLayout layout(context, arch::RegisterFile::get(image.arch()));
    devirt::EvalOptions options;
    options.registers = devirt::concrete_registers(layout,
        {{"rcx",17}, {"rdx",9}, {"rsp",0x9008}, {"r8",5}, {"r9",0xa000}});
    options.capture_semantics = options.capture_memory_effects = true;
    for (auto at : {entry, entry + 5}) {
        devirt::ByteStore a(&image), b(&image);
        auto x = cold.evaluate(at, a, options), y = warm.evaluate(at, b, options);
        ASSERT_TRUE(x); ASSERT_TRUE(y);
        EXPECT_EQ(x->stop, y->stop); EXPECT_EQ(x->steps, y->steps);
        EXPECT_EQ(x->registers, y->registers); EXPECT_EQ(a.written(), b.written());
        EXPECT_EQ(b.read(0xa000, 8), at == entry ? 22u : 14u);
        ASSERT_EQ(x->memory_accesses.size(), y->memory_accesses.size());
        for (std::size_t i = 0; i < x->memory_accesses.size(); ++i) {
            EXPECT_EQ(x->memory_accesses[i].step, y->memory_accesses[i].step);
            EXPECT_EQ(x->memory_accesses[i].instruction, y->memory_accesses[i].instruction);
            EXPECT_EQ(x->memory_accesses[i].address, y->memory_accesses[i].address);
        }
    }
}
