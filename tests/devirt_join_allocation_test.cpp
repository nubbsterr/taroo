// Isolated allocation/identity diagnostic for widening word reconstruction.
// The grouped builder is a proposed implementation, not production behavior.
#include <gtest/gtest.h>

#if TAROO_HAS_BITWRIGHT
#include <bitwright.hpp>
#include <array>
#include <cstdint>
#include <iostream>
#include <optional>
#include <random>

namespace {
namespace bw = bitwright;
struct JoinAllocationByte {
    bw::Expr expression;
    unsigned offset = 0;
    std::optional<std::uint8_t> concrete;
};
using JoinAllocationWord = std::array<JoinAllocationByte, 8>;

JoinAllocationWord slices(bw::Expr root, unsigned offset = 0) {
    JoinAllocationWord bytes;
    for (unsigned i = 0; i < 8; ++i) bytes[i] = {root, offset + 8 * i, std::nullopt};
    return bytes;
}

// Current ByteStore::widen_with word_expr builds one slice per byte.
bw::Expr byte_word(bw::Context &context, const JoinAllocationWord &bytes) {
    bw::Expr result;
    for (const auto &part : bytes) {
        auto byte = part.concrete ? context.constant(8, *part.concrete)
                                  : part.expression.extract(static_cast<std::uint16_t>(part.offset), 8);
        result = result ? byte.concat(result) : byte;
    }
    return result;
}

// Proposed exact reconstruction: group only adjacent byte slices from the
// identical expression and contiguous offsets. Concrete bytes take priority.
bw::Expr grouped_word(bw::Context &context, const JoinAllocationWord &bytes) {
    bw::Expr result;
    for (unsigned i = 0; i < bytes.size();) {
        const auto &part = bytes[i];
        unsigned size = 1;
        bw::Expr piece;
        if (part.concrete) piece = context.constant(8, *part.concrete);
        else {
            while (i + size < bytes.size()) {
                const auto &next = bytes[i + size];
                if (next.concrete || next.expression != part.expression ||
                    next.offset != part.offset + 8 * size) break;
                ++size;
            }
            piece = part.expression.extract(static_cast<std::uint16_t>(part.offset),
                                            static_cast<std::uint16_t>(size * 8));
        }
        result = result ? piece.concat(result) : piece;
        i += size;
    }
    return result;
}

std::uint64_t value(bw::Context &context, bw::Expr root,
                    const std::vector<std::pair<bw::Expr, bw::Value>> &inputs) {
    return context.eval(root, inputs).limb(0);
}

void counts(const char *name, std::size_t grouped, std::size_t byte) {
    std::cout << "ARENA_ALLOCATION {\"case\":\"" << name
              << "\",\"grouped_nodes\":" << grouped << ",\"byte_nodes\":" << byte << "}\n";
}
}
#endif

TEST(DevirtJoinAllocation, ContiguousFullWordAvoidsTransientSlices) {
#if !TAROO_HAS_BITWRIGHT
    GTEST_SKIP();
#else
    bw::Context context(10000);
    auto input = context.fresh_symbol(64);
    const auto bytes = slices(input);
    const auto before = context.size();
    auto grouped = grouped_word(context, bytes);
    const auto grouped_nodes = context.size() - before;
    const auto before_byte = context.size();
    auto byte = byte_word(context, bytes);
    const auto byte_nodes = context.size() - before_byte;
    counts("full_word", grouped_nodes, byte_nodes);
    EXPECT_EQ(grouped, input);
    EXPECT_EQ(byte, input); // Constructors eventually recover it, after allocating slices.
    EXPECT_EQ(grouped_nodes, 0u);
    EXPECT_GT(byte_nodes, grouped_nodes);
    const auto after = context.size();
    for (unsigned i = 0; i < 64; ++i) {
        EXPECT_EQ(grouped_word(context, bytes), input);
        EXPECT_EQ(byte_word(context, bytes), input);
    }
    EXPECT_EQ(context.size(), after); // Immutable identical nodes are already interned.
#endif
}

TEST(DevirtJoinAllocation, NonzeroOffsetWideSliceRemainsExact) {
#if !TAROO_HAS_BITWRIGHT
    GTEST_SKIP();
#else
    bw::Context context(10000);
    auto input = context.fresh_symbol(128);
    const auto bytes = slices(input, 16);
    const auto before = context.size();
    auto grouped = grouped_word(context, bytes);
    const auto grouped_nodes = context.size() - before;
    const auto before_byte = context.size();
    auto byte = byte_word(context, bytes);
    const auto byte_nodes = context.size() - before_byte;
    counts("wide_slice", grouped_nodes, byte_nodes);
    EXPECT_EQ(grouped, input.extract(16, 64));
    EXPECT_EQ(byte, grouped);
    EXPECT_LE(grouped_nodes, 1u);
    EXPECT_GT(byte_nodes, grouped_nodes);
    std::mt19937_64 random(0x51ce);
    for (unsigned i = 0; i < 512; ++i) {
        const auto lo = random(), hi = random();
        const auto inputs = std::vector<std::pair<bw::Expr, bw::Value>>{
            {input, bw::Value::from_limbs(128, {lo, hi})}};
        const auto expected = (lo >> 16) | (hi << 48);
        EXPECT_EQ(value(context, grouped, inputs), expected);
        EXPECT_EQ(value(context, byte, inputs), expected);
    }
#endif
}

TEST(DevirtJoinAllocation, ConcreteOverwriteCannotReuseStaleWholeWord) {
#if !TAROO_HAS_BITWRIGHT
    GTEST_SKIP();
#else
    bw::Context context(10000);
    auto input = context.fresh_symbol(64);
    auto bytes = slices(input);
    bytes[2].concrete = 0x99; // Even a retained stale byte handle must lose to the real byte.
    auto grouped = grouped_word(context, bytes), byte = byte_word(context, bytes);
    EXPECT_NE(grouped, input);
    std::mt19937_64 random(0xc0ffee);
    for (unsigned i = 0; i < 512; ++i) {
        const auto x = random();
        const auto inputs = std::vector<std::pair<bw::Expr, bw::Value>>{{input, bw::Value(64, x)}};
        const auto expected = (x & ~(0xffull << 16)) | (0x99ull << 16);
        EXPECT_EQ(value(context, grouped, inputs), expected);
        EXPECT_EQ(value(context, byte, inputs), expected);
    }
#endif
}

TEST(DevirtJoinAllocation, DifferentInputsAndReorderedOffsetsStayIndependent) {
#if !TAROO_HAS_BITWRIGHT
    GTEST_SKIP();
#else
    bw::Context context(10000);
    auto x = context.fresh_symbol(64), y = context.fresh_symbol(64);
    auto mixed = slices(x);
    for (unsigned i = 4; i < 8; ++i) mixed[i].expression = y;
    auto reordered = slices(x);
    std::swap(reordered[0], reordered[1]);
    auto grouped_mix = grouped_word(context, mixed), byte_mix = byte_word(context, mixed);
    auto grouped_order = grouped_word(context, reordered), byte_order = byte_word(context, reordered);
    EXPECT_NE(grouped_mix, x);
    EXPECT_NE(grouped_mix, y);
    EXPECT_NE(grouped_order, x);
    std::mt19937_64 random(0x1de17);
    for (unsigned i = 0; i < 512; ++i) {
        const auto a = random(), b = random();
        const auto inputs = std::vector<std::pair<bw::Expr, bw::Value>>{
            {x, bw::Value(64, a)}, {y, bw::Value(64, b)}};
        const auto mix = (a & 0xffffffff) | (b & 0xffffffff00000000ull);
        const auto order = (a & ~0xffffull) | ((a & 255) << 8) | ((a >> 8) & 255);
        EXPECT_EQ(value(context, grouped_mix, inputs), mix);
        EXPECT_EQ(value(context, byte_mix, inputs), mix);
        EXPECT_EQ(value(context, grouped_order, inputs), order);
        EXPECT_EQ(value(context, byte_order, inputs), order);
    }
#endif
}

TEST(DevirtJoinAllocation, DistinctWholeWordsAccumulateUnusedByteNodes) {
#if !TAROO_HAS_BITWRIGHT
    GTEST_SKIP();
#else
    bw::Context context(65536);
    std::size_t grouped_nodes = 0, byte_nodes = 0;
    for (unsigned i = 0; i < 1000; ++i) {
        const auto input = context.fresh_symbol(64);
        const auto bytes = slices(input);
        auto before = context.size();
        EXPECT_EQ(grouped_word(context, bytes), input);
        grouped_nodes += context.size() - before;
        before = context.size();
        EXPECT_EQ(byte_word(context, bytes), input);
        byte_nodes += context.size() - before;
    }
    counts("1000_distinct_full_words", grouped_nodes, byte_nodes);
    EXPECT_EQ(grouped_nodes, 0u);
    EXPECT_GT(byte_nodes, 0u);
#endif
}
