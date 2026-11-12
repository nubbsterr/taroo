#include "taroo/devirt/block_semantics.hpp"
#include <llvm/Support/JSON.h>
#include <llvm/Support/raw_ostream.h>
#include <gtest/gtest.h>

using namespace taroo;

namespace {
llvm::json::Value parse(const std::string &text) {
    auto value = llvm::json::parse(text);
    EXPECT_TRUE(static_cast<bool>(value));
    return value ? std::move(*value) : llvm::json::Value(nullptr);
}

// Resolve only the documented ref schema; the table entries remain complete
// legacy values. Comparing the entire expanded row catches lost trace metadata
// and altered outcome ordering as well as incorrect expression deduplication.
void expand(llvm::json::Value &value, const llvm::json::Array &table) {
    if (auto *object = value.getAsObject()) {
        if (object->getString("schema") == "taroo.bitvector.ref.v1") {
            const auto index = object->getInteger("index");
            ASSERT_TRUE(index.has_value());
            ASSERT_GE(*index, 0);
            ASSERT_LT(static_cast<std::uint64_t>(*index), table.size());
            ASSERT_EQ(object->size(), 2u);
            value = table[static_cast<std::size_t>(*index)];
            return;
        }
        for (auto &field : *object) expand(field.second, table);
    } else if (auto *array = value.getAsArray()) {
        for (auto &element : *array) expand(element, table);
    }
}

void expect_legacy_expansion(llvm::json::Value shared, const llvm::json::Value &legacy) {
    auto *object = shared.getAsObject();
    ASSERT_NE(object, nullptr);
    EXPECT_EQ(object->getString("schema"), "taroo.block_semantics.v2");
    const auto *entries = object->getArray("expression_table");
    ASSERT_NE(entries, nullptr);
    const auto table = *entries;
    for (const auto &entry : table) {
        ASSERT_NE(entry.getAsObject(), nullptr);
        EXPECT_EQ(entry.getAsObject()->getString("schema"), "taroo.bitvector.v1");
    }
    object->erase("expression_table");
    (*object)["schema"] = "taroo.block_semantics.v1";
    expand(shared, table);
    EXPECT_EQ(shared, legacy);
}

std::int64_t index(const llvm::json::Value &value) {
    const auto *object = value.getAsObject();
    EXPECT_NE(object, nullptr);
    if (!object) return -1;
    EXPECT_EQ(object->getString("schema"), "taroo.bitvector.ref.v1");
    return object->getInteger("index").value_or(-1);
}

std::string reference(devirt::SemanticExpressionJsonTable &table,
                      const devirt::SemanticExpression &value) {
    std::string text;
    llvm::raw_string_ostream stream(text);
    llvm::json::OStream json(stream);
    table.write_reference(value, json);
    return text;
}

std::string entries(const devirt::SemanticExpressionJsonTable &table) {
    std::string text;
    llvm::raw_string_ostream stream(text);
    llvm::json::OStream json(stream);
    table.write_table(json);
    return text;
}
}

TEST(DevirtExpressionTable, ExpandsToEntireLegacyRowIncludingOrderedEffects) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    auto a = memory.semantic_value(4096, 8);
    auto b = memory.semantic_value(4104, 8);
    memory.write(4112, 8, 42);
    auto constant = memory.semantic_value(4112, 8);
    devirt::BlockSemantics semantics;
    semantics.complete = true;
    semantics.evaluations = 17;
    semantics.entry_constants = {{0x100, 0xaa}, {0x101, 0x55}};
    devirt::BlockOutcome outcome;
    outcome.stop = devirt::EvalStop::Dispatch;
    outcome.exact = true;
    outcome.memory_trace_complete = true;
    outcome.next = 0x1234;
    outcome.target_block = 9;
    outcome.dispatch = devirt::BytecodeDispatch{0x5678, 0x8000, 0x1234, 7};
    outcome.guards = {a, b, a};
    outcome.effects = {{8192, 8, b}, {8200, 8, constant}};
    for (unsigned i = 0; i != 24; ++i)
        outcome.memory_accesses.push_back({bool(i & 1), 8192, 8,
            i & 1 ? constant : a, i & 1 ? std::optional<std::uint64_t>(0x9876) : std::nullopt,
            i + 1, 0x1234});
    semantics.outcomes.push_back(outcome);
    outcome.stop = devirt::EvalStop::Returned;
    outcome.next.reset();
    outcome.dispatch.reset();
    outcome.target_block.reset();
    outcome.guards = {b};
    semantics.outcomes.push_back(outcome);
    const auto legacy_text = devirt::block_semantics_json(semantics);
    EXPECT_EQ(legacy_text, devirt::block_semantics_json(semantics, false));
    // Legacy fact formatting may intern a mask constant on its first use.
    // Compare shared serialization against that established legacy baseline.
    const auto allocated = memory.symbolic_node_count();
    const auto shared_text = devirt::block_semantics_json(semantics, true);
    EXPECT_EQ(shared_text, devirt::block_semantics_json(semantics, true));
    EXPECT_EQ(memory.symbolic_node_count(), allocated);
    auto shared = parse(shared_text);
    ASSERT_NE(shared.getAsObject(), nullptr);
    ASSERT_EQ(shared.getAsObject()->getArray("expression_table")->size(), 3u);
    expect_legacy_expansion(std::move(shared), parse(legacy_text));
    EXPECT_LT(shared_text.size(), legacy_text.size());
    // The table is emitted after all references, including the final outcome.
    EXPECT_LT(shared_text.find("\"outcomes\""), shared_text.find("\"expression_table\""));
}

TEST(DevirtExpressionTable, FirstEncounterOrderAndCopiedRootsAreDeterministic) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    auto a = memory.semantic_value(4096, 8);
    auto b = memory.semantic_value(4104, 8);
    auto c = memory.semantic_value(4112, 8);
    devirt::BlockSemantics semantics;
    devirt::BlockOutcome outcome;
    outcome.guards = {b, b};
    outcome.effects = {{8192, 8, a}};
    outcome.memory_accesses = {{false, 9000, 8, c, std::nullopt, 0, 0},
                               {true, 9000, 8, a, std::nullopt, 0, 0}};
    semantics.outcomes.push_back(outcome);
    outcome.guards = {c, a};
    semantics.outcomes.push_back(outcome);
    const auto document = parse(devirt::block_semantics_json(semantics, true));
    const auto *object = document.getAsObject();
    ASSERT_NE(object, nullptr);
    const auto *table = object->getArray("expression_table");
    ASSERT_NE(table, nullptr);
    ASSERT_EQ(table->size(), 3u);
    EXPECT_EQ((*table)[0], parse(b.json()));
    EXPECT_EQ((*table)[1], parse(a.json()));
    EXPECT_EQ((*table)[2], parse(c.json()));
    const auto *outcomes = object->getArray("outcomes");
    ASSERT_NE(outcomes, nullptr);
    const auto *first = (*outcomes)[0].getAsObject();
    EXPECT_EQ(index((*first->getArray("guards"))[0]), 0);
    EXPECT_EQ(index((*first->getArray("guards"))[1]), 0);
    EXPECT_EQ(index(*(*first->getArray("effects"))[0].getAsObject()->get("value")), 1);
    EXPECT_EQ(index(*(*first->getArray("memory_accesses"))[0].getAsObject()->get("value")), 2);
    EXPECT_EQ(index(*(*first->getArray("memory_accesses"))[1].getAsObject()->get("value")), 1);
    expect_legacy_expansion(document, parse(devirt::block_semantics_json(semantics)));
}

TEST(DevirtExpressionTable, DistinctArenaOwnersAndOriginFactsNeverMerge) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore first, second, third;
    const auto a = first.semantic_value(4096, 8);
    const auto b = second.semantic_value(4096, 8);
    llvm::KnownBits bits(64);
    bits.Zero = llvm::APInt(64, 0xf0);
    bits.One = llvm::APInt(64, 3);
    third.write_bits(4096, bits);
    const auto c = third.semantic_value(4096, 8);
    const auto a_json = parse(a.json()), b_json = parse(b.json());
    ASSERT_NE(a_json.getAsObject(), nullptr);
    ASSERT_NE(b_json.getAsObject(), nullptr);
    // Equal local Bitwright allocation indices do not identify equal owners.
    EXPECT_EQ(static_cast<std::uint32_t>(*a_json.getAsObject()->getInteger("root")),
              static_cast<std::uint32_t>(*b_json.getAsObject()->getInteger("root")));
    devirt::BlockSemantics semantics;
    devirt::BlockOutcome outcome;
    outcome.effects = {{4096, 8, a}, {4096, 8, b}, {4096, 8, c}, {4096, 8, a}};
    semantics.outcomes.push_back(outcome);
    const auto document = parse(devirt::block_semantics_json(semantics, true));
    ASSERT_EQ(document.getAsObject()->getArray("expression_table")->size(), 3u);
    expect_legacy_expansion(document, parse(devirt::block_semantics_json(semantics)));
}

TEST(DevirtExpressionTable, AbsentOpaqueAndLargeGraphsStayCompleteAndUnchanged) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    for (unsigned i = 0; i != 64; ++i) (void)memory.semantic_value(4096 + i, 1);
    auto wide = memory.semantic_value(4096, 64);
    auto sibling = memory;
    memory.write(8192, 8, 1);
    sibling.write(8192, 8, 3);
    ASSERT_TRUE(memory.widen_with(sibling));
    auto opaque = memory.semantic_value(8192, 8);
    ASSERT_FALSE(opaque.exact());
    const auto wide_json = parse(wide.json());
    ASSERT_GT(wide_json.getAsObject()->getArray("nodes")->size(), 64u);
    devirt::BlockSemantics semantics;
    semantics.evaluations = 23;
    devirt::BlockOutcome outcome;
    outcome.stop = devirt::EvalStop::Unsupported;
    outcome.guards = {{}, opaque};
    outcome.effects = {{4096, 64, wide}, {8192, 8, {}}, {8200, 8, opaque}};
    outcome.memory_accesses = {{false, 4096, 64, wide, std::nullopt, 0, 0},
                               {true, 8192, 8, {}, std::nullopt, 0, 0},
                               {false, 8200, 8, opaque, std::nullopt, 0, 0},
                               {false, 4096, 64, wide, std::nullopt, 0, 0}};
    outcome.gaps = {"opaque expression retained", "missing access value retained"};
    semantics.outcomes.push_back(outcome);
    const auto legacy = parse(devirt::block_semantics_json(semantics));
    const auto allocated = memory.symbolic_node_count();
    const auto document = parse(devirt::block_semantics_json(semantics, true));
    EXPECT_EQ(memory.symbolic_node_count(), allocated);
    const auto *table = document.getAsObject()->getArray("expression_table");
    ASSERT_NE(table, nullptr);
    ASSERT_EQ(table->size(), 2u);
    EXPECT_EQ((*table)[0], parse(opaque.json()));
    EXPECT_EQ((*table)[1], wide_json);
    const auto *result = (*document.getAsObject()->getArray("outcomes"))[0].getAsObject();
    EXPECT_EQ((*result->getArray("guards"))[0], llvm::json::Value(nullptr));
    EXPECT_EQ(*(*result->getArray("effects"))[1].getAsObject()->get("value"), llvm::json::Value(nullptr));
    EXPECT_EQ(*(*result->getArray("memory_accesses"))[1].getAsObject()->get("value"), llvm::json::Value(nullptr));
    expect_legacy_expansion(document, legacy);
}

TEST(DevirtExpressionTable, RetainsArenaOwnershipUntilDeferredTableEmission) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::SemanticExpressionJsonTable table;
    std::string expected;
    {
        devirt::ByteStore memory;
        auto expression = memory.semantic_value(4096, 8);
        expected = expression.json();
        EXPECT_EQ(index(parse(reference(table, expression))), 0);
        auto copy = expression;
        EXPECT_EQ(index(parse(reference(table, copy))), 0);
    }
    // The original store and all caller-owned expression handles are gone.
    auto document = parse(entries(table));
    ASSERT_NE(document.getAsArray(), nullptr);
    ASSERT_EQ(document.getAsArray()->size(), 1u);
    EXPECT_EQ((*document.getAsArray())[0], parse(expected));
    devirt::ByteStore another;
    auto other = another.semantic_value(4096, 8);
    EXPECT_EQ(index(parse(reference(table, other))), 1);
    EXPECT_EQ(reference(table, {}), "null");
    EXPECT_EQ(table.size(), 2u);
    EXPECT_EQ(entries(table), entries(table));
    document = parse(entries(table));
    EXPECT_EQ((*document.getAsArray())[0], parse(expected));
    EXPECT_EQ((*document.getAsArray())[1], parse(other.json()));
}

TEST(DevirtExpressionTable, EmptyRowsHaveEmptyTablesAndDefaultStaysLegacy) {
    devirt::BlockSemantics semantics;
    const auto legacy = parse(devirt::block_semantics_json(semantics));
    const auto shared = parse(devirt::block_semantics_json(semantics, true));
    ASSERT_NE(shared.getAsObject(), nullptr);
    EXPECT_TRUE(shared.getAsObject()->getArray("expression_table")->empty());
    EXPECT_EQ(devirt::block_semantics_json(semantics), devirt::block_semantics_json(semantics, false));
    expect_legacy_expansion(shared, legacy);
}
