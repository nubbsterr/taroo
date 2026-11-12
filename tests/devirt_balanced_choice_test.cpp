#include "taroo/devirt/eval.hpp"
#include <gtest/gtest.h>
#include <llvm/Support/JSON.h>
#include <algorithm>
#include <iostream>
#include <set>
#if TAROO_HAS_BITWRIGHT
#include <bitwright.hpp>
#endif

using namespace taroo;

namespace {
unsigned selector_count(unsigned count) {
    unsigned bits = 0;
    for (unsigned size = 1; size < count; size *= 2) ++bits;
    return bits;
}

std::vector<std::uint64_t> leaves(unsigned count) {
    std::vector<std::uint64_t> values;
    // All variation fits one contiguous byte. Separate varying bytes with a
    // concrete gap exercise reconstruction's independent-slice finite bound,
    // rather than the decoder whose exact domain this fixture tests.
    for (unsigned i = 0; i < count; ++i) values.push_back(0x13579bdf00000000ull + i * 3ull);
    return values;
}

struct ObservedChoice {
    devirt::SemanticExpression value;
    std::vector<std::uint64_t> domain;
    devirt::ByteStoreAllocationDiagnostic allocation;
};

// Observe the actual final ByteStore join, not a duplicate choice builder.
ObservedChoice join_domain(devirt::ByteStore &memory, std::uint64_t address, unsigned count) {
    ObservedChoice result;
    const auto values = leaves(count);
    memory.write(address, 8, values.front());
    devirt::ByteStoreJoinWatch watch;
    watch.address = address;
    watch.observe = [&](const auto &event) {
        result.value = event.result;
        result.domain = event.result_values;
        EXPECT_FALSE(event.finite_domain_dropped);
    };
    for (unsigned i = 1; i < count; ++i) {
        auto right = memory;
        right.write(address, 8, values[i]);
        EXPECT_TRUE(memory.widen_with(right, &watch, &result.allocation, 64));
    }
    if (count == 1) {
        result.value = memory.semantic_value(address, 8);
        result.domain = values;
    }
    EXPECT_EQ(result.domain, values);
    return result;
}

std::map<std::uint64_t, llvm::APInt> assignment(
    const std::vector<devirt::ExpressionInput> &inputs, unsigned bits) {
    std::map<std::uint64_t, llvm::APInt> result;
    for (unsigned i = 0; i < inputs.size(); ++i) {
        EXPECT_EQ(inputs[i].width, 1u);
        EXPECT_TRUE(inputs[i].opaque); // These are analysis choices, not guest input origins.
        EXPECT_FALSE(inputs[i].address.has_value());
        result.emplace(inputs[i].id, llvm::APInt(1, (bits >> i) & 1));
    }
    return result;
}

void check_range_and_structure(const ObservedChoice &choice, unsigned count) {
    ASSERT_TRUE(choice.value);
    const auto inputs = choice.value.inputs();
    ASSERT_EQ(inputs.size(), selector_count(count));
    EXPECT_EQ(choice.value.exact(), count == 1);
    std::set<std::uint64_t> image;
    for (unsigned bits = 0; bits < (1u << inputs.size()); ++bits) {
        auto value = choice.value.evaluate(assignment(inputs, bits));
        ASSERT_TRUE(value);
        image.insert(value->getZExtValue());
    }
    const auto expected = leaves(count);
    EXPECT_EQ(image, (std::set<std::uint64_t>(expected.begin(), expected.end())));
    auto json = llvm::json::parse(choice.value.json());
    ASSERT_TRUE(static_cast<bool>(json));
    const auto *nodes = json->getAsObject()->getArray("nodes");
    ASSERT_NE(nodes, nullptr);
    unsigned selects = 0;
    for (const auto &node : *nodes)
        selects += node.getAsObject()->getString("op") == "select";
    EXPECT_EQ(selects, count - 1);
    EXPECT_EQ(nodes->size(), count + count - 1 + selector_count(count));
}
}

TEST(DevirtBalancedChoice, EverySelectorAssignmentPreservesExactDomainsOneThroughSixteen) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    for (unsigned count = 1; count <= 16; ++count) {
        SCOPED_TRACE(count);
        devirt::ByteStore memory;
        const auto choice = join_domain(memory, 0x9000, count);
        check_range_and_structure(choice, count);
        const auto stored = memory.semantic_value(0x9000, 8);
        EXPECT_EQ(stored.text(), choice.value.text());
    }
}

TEST(DevirtBalancedChoice, LargeAndOddDomainsHaveLogarithmicFreshInputsAndFewerAllocations) {
#if !TAROO_HAS_BITWRIGHT
    GTEST_SKIP();
#else
    for (unsigned count : {16u, 32u, 63u, 64u}) {
        SCOPED_TRACE(count);
        devirt::ByteStore memory;
        const auto choice = join_domain(memory, 0x9000, count);
        check_range_and_structure(choice, count);
        const auto &counter = choice.allocation.stages[devirt::ByteStoreAllocationDiagnostic::Choice];
        EXPECT_EQ(counter.calls, 1u);
        EXPECT_EQ(counter.nodes, count - 1 + selector_count(count));

        // Isolate the old chain's construction cost with the same constants
        // already interned, as they are at the actual final word join.
        bitwright::Context legacy(10000);
        const auto values = leaves(count);
        for (auto value : values) (void)legacy.constant(64, value);
        const auto before = legacy.size();
        auto root = legacy.constant(64, values.front());
        for (unsigned i = 1; i < count; ++i)
            root = legacy.fresh_symbol(1).select(legacy.constant(64, values[i]), root);
        const auto legacy_nodes = legacy.size() - before;
        EXPECT_EQ(legacy_nodes, 2 * (count - 1));
        EXPECT_LT(counter.nodes, legacy_nodes);
        std::cout << "BALANCED_CHOICE {\"members\":" << count
                  << ",\"actual_join_nodes\":" << counter.nodes
                  << ",\"legacy_nodes\":" << legacy_nodes << "}\n";
    }
#endif
}

TEST(DevirtBalancedChoice, SeparateWordsHaveIndependentSelectorsAndEveryPairIsReachable) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    for (const auto [left_count, right_count] : {std::pair{5u, 5u}, std::pair{7u, 11u}}) {
        devirt::ByteStore memory;
        (void)memory.semantic_value(0xa000, 8); // Both words share one arena.
        const auto left = join_domain(memory, 0x9000, left_count);
        const auto right = join_domain(memory, 0x9008, right_count);
        auto inputs = left.value.inputs();
        std::set<std::uint64_t> ids;
        for (const auto &input : inputs) ids.insert(input.id);
        for (const auto &input : right.value.inputs()) {
            EXPECT_TRUE(ids.insert(input.id).second);
            inputs.push_back(input);
        }
        ASSERT_EQ(inputs.size(), selector_count(left_count) + selector_count(right_count));
        std::set<std::pair<std::uint64_t, std::uint64_t>> image, expected;
        for (auto a : leaves(left_count)) for (auto b : leaves(right_count)) expected.emplace(a, b);
        for (unsigned bits = 0; bits < (1u << inputs.size()); ++bits) {
            const auto values = assignment(inputs, bits);
            auto a = left.value.evaluate(values), b = right.value.evaluate(values);
            ASSERT_TRUE(a); ASSERT_TRUE(b);
            image.emplace(a->getZExtValue(), b->getZExtValue());
        }
        EXPECT_EQ(image, expected);
        EXPECT_EQ(memory.semantic_value(0x9000, 8).text(), left.value.text());
    }
}

TEST(DevirtBalancedChoice, ConstantAndCommonBitFactsArePreserved) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    const auto constant = join_domain(memory, 0x9000, 1);
    ASSERT_TRUE(memory.read(0x9000, 8));
    EXPECT_EQ(*memory.read(0x9000, 8), leaves(1).front());
    EXPECT_TRUE(constant.value.inputs().empty());
    devirt::ByteStoreAllocationDiagnostic allocation;
    EXPECT_FALSE(memory.widen_with(memory, nullptr, &allocation, 64));
    EXPECT_EQ(allocation.stages[devirt::ByteStoreAllocationDiagnostic::Choice].calls, 0u);
    EXPECT_EQ(allocation.nodes_after, allocation.nodes_before);
    const auto choice = join_domain(memory, 0x9008, 11);
    const auto known = memory.read_bits(0x9008, 8);
    std::uint64_t all_one = ~0ull, any_one = 0;
    for (auto value : choice.domain) { all_one &= value; any_one |= value; }
    EXPECT_EQ(known.One.getZExtValue(), all_one);
    EXPECT_EQ(known.Zero.getZExtValue(), ~any_one);
}
