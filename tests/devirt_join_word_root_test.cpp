#include "taroo/devirt/eval.hpp"
#include <gtest/gtest.h>
#include <llvm/AsmParser/Parser.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Support/SourceMgr.h>
#include <format>
#include <iostream>
#include <set>
#if TAROO_HAS_BITWRIGHT
#include <bitwright.hpp>
#endif

using namespace taroo;
using RootAllocation = devirt::ByteStoreAllocationDiagnostic;

namespace {
constexpr std::uint64_t word = 0x9000;
std::vector<std::uint64_t> sparse_values(std::uint64_t prefix = 0x13579bdf00000000ull) {
    return {prefix, prefix + 0x10001, prefix + 0x20002, prefix + 0x30003};
}

devirt::ByteStore sparse_store(const std::vector<std::uint64_t> &values,
                               RootAllocation *last = nullptr) {
    devirt::ByteStore memory;
    (void)memory.semantic_value(0xa000, 8);
    // Warm leaf constants outside measured joins; no new leaf allocation is
    // then confused with word reconstruction's intermediate slices/concats.
    for (auto value : values) {
        memory.write(0xb000, 8, value);
        (void)memory.semantic_value(0xb000, 8);
    }
    memory.write(word, 8, values.front());
    for (unsigned i = 1; i < values.size(); ++i) {
        auto right = memory;
        right.write(word, 8, values[i]);
        RootAllocation allocation;
        EXPECT_TRUE(memory.widen_with(right, nullptr, &allocation));
        if (last) *last = allocation;
    }
    return memory;
}

std::set<std::uint64_t> selector_image(const devirt::SemanticExpression &expression) {
    const auto inputs = expression.inputs();
    EXPECT_LE(inputs.size(), 8u);
    std::set<std::uint64_t> image;
    if (inputs.size() > 8) return image;
    for (unsigned bits = 0; bits < (1u << inputs.size()); ++bits) {
        std::map<std::uint64_t, llvm::APInt> values;
        for (unsigned i = 0; i < inputs.size(); ++i) {
            EXPECT_EQ(inputs[i].width, 1u);
            values.emplace(inputs[i].id, llvm::APInt(inputs[i].width, (bits >> i) & 1));
        }
        auto value = expression.evaluate(values);
        EXPECT_TRUE(value);
        if (value) image.insert(value->getZExtValue());
    }
    return image;
}

Result<devirt::EvalResult> store_mixed_roots(devirt::ByteStore &memory) {
    llvm::LLVMContext context;
    lift::StateLayout layout(context, arch::RegisterFile::get(Arch::X86_64));
    llvm::SMDiagnostic diagnostic;
    auto module = llvm::parseAssemblyString(R"(
        declare i64 @__taroo_read_64(ptr, i64)
        declare void @__taroo_write_32(ptr, i64, i32)
        define i64 @region(ptr %state, ptr %mem) {
          %a = call i64 @__taroo_read_64(ptr %mem, i64 40960)
          %b = call i64 @__taroo_read_64(ptr %mem, i64 40968)
          %lo = trunc i64 %a to i32
          %hi = trunc i64 %b to i32
          call void @__taroo_write_32(ptr %mem, i64 36864, i32 %lo)
          call void @__taroo_write_32(ptr %mem, i64 36868, i32 %hi)
          ret i64 123
        })", diagnostic, context);
    if (!module || llvm::verifyModule(*module))
        return make_error(ErrorCode::Internal, "invalid mixed word root fixture");
    devirt::EvalOptions options;
    options.seed_return_address = false;
    return devirt::evaluate(*module->getFunction("region"), layout, memory, options);
}
}

TEST(DevirtJoinWordRoot, SparseWholeWordOwnershipPreservesExactRangeWithoutReconstructionNodes) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    const auto values = sparse_values();
    RootAllocation allocation;
    auto memory = sparse_store(values, &allocation);
    EXPECT_EQ(allocation.stages[RootAllocation::Reconstruct].nodes, 0u);
    const auto root = memory.semantic_value(word, 8);
    EXPECT_EQ(selector_image(root), (std::set<std::uint64_t>(values.begin(), values.end())));
    // An already included predecessor still performs root inspection but must
    // not reconstruct any intermediate slices, or replace the current root.
    auto included = memory;
    included.write(word, 8, values[1]);
    EXPECT_FALSE(memory.widen_with(included, nullptr, &allocation));
    EXPECT_GT(allocation.stages[RootAllocation::Reconstruct].calls, 0u);
    EXPECT_EQ(allocation.stages[RootAllocation::Reconstruct].nodes, 0u);
    EXPECT_EQ(memory.semantic_value(word, 8).text(), root.text());
#if TAROO_HAS_BITWRIGHT
    bitwright::Context old(10000);
    auto input = old.fresh_symbol(1);
    auto old_root = input.select(old.constant(64, values[1]), old.constant(64, values[0]));
    const auto before = old.size();
    bitwright::Expr reconstructed;
    for (unsigned i = 0; i < 8; ++i) {
        const auto a = (values[0] >> (i * 8)) & 255, b = (values[1] >> (i * 8)) & 255;
        auto byte = a == b ? old.constant(8, a) : old_root.extract(i * 8, 8);
        reconstructed = reconstructed ? byte.concat(reconstructed) : byte;
    }
    const auto old_nodes = old.size() - before;
    EXPECT_GT(old_nodes, 0u);
    for (unsigned bit = 0; bit < 2; ++bit) {
        const std::vector<std::pair<bitwright::Expr, bitwright::Value>> assignment{
            {input, bitwright::Value(1, bit)}};
        EXPECT_EQ(old.eval(reconstructed, assignment).limb(0), values[bit]);
    }
    std::cout << "JOIN_WORD_ROOT {\"actual_reconstruct_nodes\":0,\"old_byte_builder_nodes\":"
              << old_nodes << "}\n";
#endif
}

TEST(DevirtJoinWordRoot, PartialConcreteWriteAndForgetInvalidateWholeRootOwnership) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    const auto values = sparse_values();
    auto memory = sparse_store(values);
    memory.write(word + 1, 1, 0x99);
    auto right = memory;
    right.write(word, 8, values.front());
    std::optional<devirt::ByteStoreJoinObservation> observed;
    devirt::ByteStoreJoinWatch watch;
    watch.address = word;
    watch.observe = [&](const auto &event) { observed = event; };
    EXPECT_TRUE(memory.widen_with(right, &watch));
    ASSERT_TRUE(observed); ASSERT_TRUE(observed->left_raw);
    std::set<std::uint64_t> overwritten;
    for (auto value : values) overwritten.insert((value & ~0xff00ull) | 0x9900);
    EXPECT_EQ(selector_image(observed->left_raw), overwritten);
    EXPECT_FALSE(observed->left_stored_values.has_value());

    memory = sparse_store(values);
    memory.forget(word + 1, 1, "overlapping unknown overwrite");
    right = memory;
    right.write(word, 8, values.front());
    observed.reset();
    EXPECT_TRUE(memory.widen_with(right, &watch));
    ASSERT_TRUE(observed);
    EXPECT_FALSE(observed->left_raw);
    EXPECT_FALSE(observed->left_stored_values.has_value());
    EXPECT_TRUE(observed->result_values.empty());
}

TEST(DevirtJoinWordRoot, MixedRootsAndNonzeroWideOffsetsUseExactFallbackSlices) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    auto stored = store_mixed_roots(memory);
    ASSERT_TRUE(stored); ASSERT_EQ(stored->stop, devirt::EvalStop::Dispatch) << stored->detail;
    auto right = memory;
    right.write(word, 8, 0);
    std::optional<devirt::ByteStoreJoinObservation> observed;
    devirt::ByteStoreJoinWatch watch;
    watch.address = word;
    watch.observe = [&](const auto &event) { observed = event; };
    EXPECT_TRUE(memory.widen_with(right, &watch));
    ASSERT_TRUE(observed); ASSERT_TRUE(observed->left_raw);
    ASSERT_EQ(observed->left_raw.inputs().size(), 2u);
    for (auto a : {0ull, 0x1122334455667788ull, ~0ull})
        for (auto b : {0ull, 0x8877665544332211ull, ~0ull}) {
            std::map<std::uint64_t, llvm::APInt> inputs;
            for (const auto &input : observed->left_raw.inputs()) {
                ASSERT_TRUE(input.address);
                ASSERT_TRUE(*input.address == 0xa000 || *input.address == 0xa008);
                inputs.emplace(input.id, llvm::APInt(input.width, *input.address == 0xa000 ? a : b));
            }
            auto actual = observed->left_raw.evaluate(inputs);
            ASSERT_TRUE(actual);
            EXPECT_EQ(actual->getZExtValue(), (a & 0xffffffffull) | (b << 32));
        }

    memory = devirt::ByteStore{};
    (void)memory.semantic_value(word - 8, 16); // One width128 root, offset64 at the watched word.
    right = memory;
    right.write(word, 8, 0);
    observed.reset();
    EXPECT_TRUE(memory.widen_with(right, &watch));
    ASSERT_TRUE(observed); ASSERT_TRUE(observed->left_raw);
    ASSERT_EQ(observed->left_raw.inputs().size(), 1u);
    const auto input = observed->left_raw.inputs().front();
    ASSERT_EQ(input.width, 128u);
    for (auto high : {0ull, 0xdeadbeef12345678ull, ~0ull}) {
        auto bits = llvm::APInt(128, 0xabcdef);
        bits.insertBits(llvm::APInt(64, high), 64);
        auto actual = observed->left_raw.evaluate({{input.id, bits}});
        ASSERT_TRUE(actual); EXPECT_EQ(actual->getZExtValue(), high);
    }
}

TEST(DevirtJoinWordRoot, SeparateArenaHistoriesWithIdenticalOriginsKeepDistinctCertificates) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    const auto a = sparse_values(), b = sparse_values(0x2468ace000000000ull);
    auto left = sparse_store(a), right = sparse_store(b);
    // Identical origin addresses in separate arenas are not shared identities.
    ASSERT_EQ(left.semantic_value(0xa000, 8).inputs().front().address, 0xa000u);
    ASSERT_EQ(right.semantic_value(0xa000, 8).inputs().front().address, 0xa000u);
    std::optional<devirt::ByteStoreJoinObservation> observed;
    devirt::ByteStoreJoinWatch watch;
    watch.address = word;
    watch.observe = [&](const auto &event) { observed = event; };
    EXPECT_TRUE(left.widen_with(right, &watch));
    ASSERT_TRUE(observed);
    EXPECT_FALSE(observed->right_raw); // Never wrap another arena's numeric node ID.
    ASSERT_TRUE(observed->right_stored_values);
    EXPECT_EQ(*observed->right_stored_values, b);
    std::set<std::uint64_t> expected(a.begin(), a.end());
    expected.insert(b.begin(), b.end());
    EXPECT_EQ(selector_image(observed->result), expected);
}
