#include "taroo/devirt/block_semantics.hpp"
#include <llvm/Support/JSON.h>
#include <llvm/Support/raw_ostream.h>
#include <gtest/gtest.h>
#include <chrono>
#include <format>

using namespace taroo;

namespace {
std::string render(std::span<const devirt::SemanticExpression> values,
                   devirt::SemanticExpressionJsonWriter *writer = nullptr) {
    std::string text;
    llvm::raw_string_ostream stream(text);
    llvm::json::OStream json(stream);
    json.object([&] {
        json.attribute("before", 1);
        json.attributeArray("values", [&] {
            for (const auto &value : values) {
                if (writer) writer->write(value, json);
                else value.write_json(json);
            }
        });
        json.attribute("after", 2);
    });
    return text;
}
std::uint64_t root(const devirt::SemanticExpression &value) {
    auto document = llvm::json::parse(value.json());
    EXPECT_TRUE(static_cast<bool>(document));
    return document ? document->getAsObject()->getInteger("root").value_or(0) : 0;
}
}

TEST(DevirtJsonMemo, RepeatedExactOpaqueAndAbsentValuesAreByteIdentical) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    memory.write_bits(4096, llvm::KnownBits::makeConstant(llvm::APInt(64, 42)));
    auto constant = memory.semantic_value(4096, 8);
    llvm::KnownBits bits(64);
    bits.Zero = llvm::APInt(64, 0xf0);
    bits.One = llvm::APInt(64, 3);
    memory.write_bits(4104, bits);
    auto input = memory.semantic_value(4104, 8);
    auto sibling = memory;
    memory.write(8192, 8, 1);
    sibling.write(8192, 8, 3);
    ASSERT_TRUE(memory.widen_with(sibling));
    auto opaque = memory.semantic_value(8192, 8);
    ASSERT_TRUE(input.exact());
    ASSERT_FALSE(opaque.exact());
    std::vector<devirt::SemanticExpression> values;
    for (unsigned i = 0; i != 32; ++i)
        values.insert(values.end(), {input, constant, opaque, {}});
    const auto expected = render(values);
    devirt::SemanticExpressionJsonWriter writer;
    const auto observed = render(values, &writer);
    EXPECT_EQ(observed, expected);
    EXPECT_EQ(writer.entries(), 3u);
    EXPECT_EQ(writer.hits(), 93u);
    EXPECT_LE(writer.bytes(), 16u << 20);
    auto parsed = llvm::json::parse(observed);
    ASSERT_TRUE(static_cast<bool>(parsed));
    ASSERT_EQ(parsed->getAsObject()->getArray("values")->size(), values.size());
}

TEST(DevirtJsonMemo, ArenaOriginsAndLifetimesStayIndependent) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::SemanticExpressionJsonWriter writer;
    std::string original;
    std::uint64_t first_root = 0;
    {
        devirt::ByteStore first;
        auto expression = first.semantic_value(4096, 8);
        first_root = root(expression);
        original = render(std::span(&expression, 1));
        EXPECT_EQ(render(std::span(&expression, 1), &writer), original);
    }
    devirt::ByteStore second;
    auto other = second.semantic_value(8192, 8);
    // Bitwright's raw handle includes a context prefix. Equal local allocation
    // indices still refer to different leaves with different located origins.
    EXPECT_EQ(static_cast<std::uint32_t>(root(other)), static_cast<std::uint32_t>(first_root));
    const auto expected = render(std::span(&other, 1));
    EXPECT_NE(expected, original);
    EXPECT_EQ(render(std::span(&other, 1), &writer), expected);
    EXPECT_EQ(render(std::span(&other, 1), &writer), expected);
    EXPECT_EQ(writer.entries(), 2u);
    EXPECT_EQ(writer.hits(), 1u);
}

TEST(DevirtJsonMemo, SmallBudgetsFallbackWithoutChangingJson) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    auto a = memory.semantic_value(4096, 8);
    auto b = memory.semantic_value(4104, 8);
    const std::vector values{a, b, a, b};
    const auto expected = render(values);
    devirt::SemanticExpressionJsonWriter disabled(0, 0), tiny(8, 10), one(1u << 20, 1);
    EXPECT_EQ(render(values, &disabled), expected);
    EXPECT_EQ(render(values, &tiny), expected);
    EXPECT_EQ(render(values, &one), expected);
    EXPECT_EQ(disabled.entries(), 0u);
    EXPECT_EQ(tiny.entries(), 0u);
    EXPECT_LE(tiny.bytes(), 8u);
    EXPECT_EQ(one.entries(), 1u);
    EXPECT_EQ(one.hits(), 1u);
}

TEST(DevirtJsonMemo, BlockTraceKeepsEveryOrderedSelfContainedValue) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    auto a = memory.semantic_value(4096, 8);
    auto b = memory.semantic_value(4104, 8);
    devirt::BlockSemantics semantics;
    semantics.complete = true;
    semantics.evaluations = 17;
    devirt::BlockOutcome outcome;
    outcome.stop = devirt::EvalStop::Returned;
    outcome.exact = true;
    outcome.memory_trace_complete = true;
    outcome.guards = {a};
    outcome.effects = {{8192, 8, b}};
    for (unsigned i = 0; i != 100; ++i)
        outcome.memory_accesses.push_back({bool(i & 1), 4096 + 8 * (i & 1), 8,
            i & 1 ? b : a, 0x1234, i + 1, 0x5678});
    semantics.outcomes.push_back(outcome);
    const auto text = devirt::block_semantics_json(semantics);
    auto document = llvm::json::parse(text);
    ASSERT_TRUE(static_cast<bool>(document));
    const auto *result = (*document->getAsObject()->getArray("outcomes"))[0].getAsObject();
    const auto *trace = result->getArray("memory_accesses");
    ASSERT_EQ(trace->size(), 100u);
    auto parsed_a = llvm::json::parse(a.json());
    auto parsed_b = llvm::json::parse(b.json());
    ASSERT_TRUE(static_cast<bool>(parsed_a));
    ASSERT_TRUE(static_cast<bool>(parsed_b));
    for (unsigned i = 0; i != 100; ++i) {
        const auto *event = (*trace)[i].getAsObject();
        EXPECT_EQ(event->getString("kind"), i & 1 ? "write" : "read");
        EXPECT_EQ(event->getInteger("step"), i + 1);
        EXPECT_EQ(event->getString("address"), std::format("{:#x}", 4096 + 8 * (i & 1)));
        ASSERT_NE(event->get("value"), nullptr);
        EXPECT_EQ(*event->get("value"), i & 1 ? *parsed_b : *parsed_a);
    }
    EXPECT_EQ(*(*result->getArray("effects"))[0].getAsObject()->get("value"), *parsed_b);
}

TEST(DevirtJsonMemo, LargeGraphsStreamWithoutCacheOrExtraArenaAllocation) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    for (unsigned i = 0; i != 64; ++i) (void)memory.semantic_value(4096 + i, 1);
    auto wide = memory.semantic_value(4096, 64);
    const std::vector values{wide, wide};
    const auto expected = render(values);
    const auto allocated = memory.symbolic_node_count();
    devirt::SemanticExpressionJsonWriter writer;
    EXPECT_EQ(render(values, &writer), expected);
    EXPECT_EQ(memory.symbolic_node_count(), allocated);
    EXPECT_EQ(writer.entries(), 0u);
    EXPECT_EQ(writer.bytes(), 0u);
    EXPECT_EQ(writer.hits(), 0u);
}

TEST(DevirtJsonMemo, RepeatedSmallTraceSerializationMicrofixture) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    std::vector<devirt::SemanticExpression> values;
    for (unsigned i = 0; i != 64; ++i) values.push_back(memory.semantic_value(4096 + 8 * i, 8));
    const auto unique = values;
    for (unsigned i = 1; i != 128; ++i) values.insert(values.end(), unique.begin(), unique.end());
    using Clock = std::chrono::steady_clock;
    const auto before = Clock::now();
    const auto expected = render(values);
    const auto middle = Clock::now();
    devirt::SemanticExpressionJsonWriter writer;
    const auto observed = render(values, &writer);
    const auto after = Clock::now();
    EXPECT_EQ(observed, expected);
    EXPECT_EQ(writer.entries(), unique.size());
    EXPECT_EQ(writer.hits(), values.size() - unique.size());
    RecordProperty("uncached_ms", std::chrono::duration<double, std::milli>(middle - before).count());
    RecordProperty("cached_ms", std::chrono::duration<double, std::milli>(after - middle).count());
    RecordProperty("output_bytes", std::to_string(observed.size()));
    RecordProperty("retained_bytes", std::to_string(writer.bytes()));
}
