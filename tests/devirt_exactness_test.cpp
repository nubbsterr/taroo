#include "taroo/devirt/eval.hpp"
#include "taroo/devirt/block_semantics.hpp"
#include "taroo/image/loader.hpp"
#include "taroo/lift/state.hpp"

#include <llvm/AsmParser/Parser.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/raw_ostream.h>
#include <gtest/gtest.h>

#include <format>
#include <algorithm>
#include <set>

using namespace taroo;

namespace {
Result<devirt::EvalResult> evaluate_exactness_ir(std::string_view ir, devirt::ByteStore &memory,
    const devirt::EvalOptions &options = {}) {
    llvm::LLVMContext context;
    llvm::SMDiagnostic diagnostic;
    auto module = llvm::parseAssemblyString(llvm::StringRef(ir.data(), ir.size()), diagnostic, context);
    if (!module) return make_error(ErrorCode::InvalidArgument, diagnostic.getMessage().str());
    if (llvm::verifyModule(*module, &llvm::errs()))
        return make_error(ErrorCode::InvalidArgument, "invalid exactness test IR");
    lift::StateLayout layout(context, arch::RegisterFile::get(Arch::X86_64));
    return devirt::evaluate(*module->getFunction("region"), layout, memory, options);
}
}

TEST(DevirtExactness, SharedDeepArithmeticRetainsInputsAndAllBitVectorValues) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    constexpr unsigned rounds = 256;
    for (unsigned width : {8u, 64u, 128u}) {
        SCOPED_TRACE(width);
        std::string ir = std::format(R"(
            declare void @__taroo_read(ptr, i64, ptr, i64)
            declare void @__taroo_write(ptr, i64, ptr, i64)
            define i64 @region(ptr %state, ptr %mem) {{
              %buffer = alloca i{0}
              call void @__taroo_read(ptr %mem, i64 4096, ptr %buffer, i64 {1})
              %x0 = load i{0}, ptr %buffer
        )", width, width / 8);
        for (unsigned step = 1; step <= rounds; ++step)
            ir += std::format(R"(
              %product{0} = mul i{1} %x{2}, 45
              %sum{0} = add i{1} %product{0}, 79
              %shift{0} = lshr i{1} %x{2}, 3
              %x{0} = xor i{1} %sum{0}, %shift{0}
            )", step, width, step - 1);
        ir += std::format("store i{0} %x{1}, ptr %buffer\ncall void @__taroo_write(ptr %mem, i64 8192, ptr %buffer, i64 {2})\nret i64 100\n}}", width, rounds, width / 8);
        devirt::ByteStore memory;
        auto result = evaluate_exactness_ir(ir, memory);
        ASSERT_TRUE(result) << result.error().message;
        ASSERT_EQ(result->stop, devirt::EvalStop::Dispatch) << result->detail;
        auto value = memory.semantic_value(8192, width / 8);
        for (unsigned repeat = 0; repeat != 256; ++repeat) EXPECT_TRUE(value.exact());
        const auto inputs = value.inputs();
        ASSERT_EQ(inputs.size(), 1u);
        EXPECT_EQ(inputs[0].address, 4096u);
        EXPECT_EQ(inputs[0].width, width);
        const unsigned seeds = width == 8 ? 256 : 8;
        for (unsigned seed = 0; seed != seeds; ++seed) {
            auto input = llvm::APInt(width, seed);
            if (width > 8 && seed >= 4) input = ~input;
            auto expected = input;
            for (unsigned step = 0; step != rounds; ++step)
                expected = (expected * 45 + 79) ^ expected.lshr(3);
            auto actual = value.evaluate({{inputs[0].id, input}});
            ASSERT_TRUE(actual) << actual.error().message;
            EXPECT_EQ(*actual, expected);
        }
        auto json = llvm::json::parse(value.json());
        ASSERT_TRUE(static_cast<bool>(json)) << llvm::toString(json.takeError());
        EXPECT_EQ(json->getAsObject()->getBoolean("exact"), true);
        EXPECT_EQ(json->getAsObject()->getArray("inputs")->size(), 1u);
    }
}

TEST(DevirtExactness, OpaqueAncestorsDoNotContaminateMappedInputsOrNewEpochs) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    const auto ir = R"(
        declare i64 @__taroo_read_64(ptr, i64)
        declare void @__taroo_write_64(ptr, i64, i64)
        declare i64 @opaque_value()
        define i64 @region(ptr %state, ptr %mem) {
          %input = call i64 @__taroo_read_64(ptr %mem, i64 4096)
          %mapped = mul i64 %input, 17
          %opaque = call i64 @opaque_value()
          %sum = add i64 %mapped, %opaque
          call void @__taroo_write_64(ptr %mem, i64 8192, i64 %sum)
          call void @__taroo_write_64(ptr %mem, i64 8200, i64 %mapped)
          call void @__taroo_write_64(ptr %mem, i64 8208, i64 42)
          ret i64 100
        })";
    devirt::ByteStore memory;
    auto result = evaluate_exactness_ir(ir, memory);
    ASSERT_TRUE(result) << result.error().message;
    ASSERT_EQ(result->stop, devirt::EvalStop::Dispatch) << result->detail;
    auto opaque = memory.semantic_value(8192, 8);
    auto mapped = memory.semantic_value(8200, 8);
    auto constant = memory.semantic_value(8208, 8);
    for (unsigned repeat = 0; repeat != 32; ++repeat) {
        EXPECT_FALSE(opaque.exact());
        EXPECT_TRUE(mapped.exact());
        EXPECT_TRUE(constant.exact());
    }
    ASSERT_EQ(opaque.inputs().size(), 2u);
    EXPECT_EQ(std::ranges::count_if(opaque.inputs(), [](const auto &input) { return input.opaque; }), 1);
    auto json = llvm::json::parse(opaque.json());
    ASSERT_TRUE(static_cast<bool>(json)) << llvm::toString(json.takeError());
    EXPECT_EQ(json->getAsObject()->getBoolean("exact"), false);
    EXPECT_FALSE(devirt::SemanticExpression{}.exact());
    auto restarted = memory;
    restarted.begin_semantic_block();
    auto independent = restarted.semantic_value(8192, 8);
    EXPECT_TRUE(independent.exact()); // new block-entry bytes, not the old opaque operation
    EXPECT_FALSE(opaque.exact());
    EXPECT_TRUE(mapped.exact());
}

TEST(DevirtJsonStreaming, NestedExpressionsMatchStandaloneTypedDags) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    const auto ir = R"(
        declare i64 @__taroo_read_64(ptr, i64)
        declare void @__taroo_write_64(ptr, i64, i64)
        declare i64 @opaque_value()
        define i64 @region(ptr %state, ptr %mem) {
          %input = call i64 @__taroo_read_64(ptr %mem, i64 4096)
          %low = trunc i64 %input to i16
          %wide = sext i16 %low to i64
          %mapped = mul i64 %wide, 17
          %opaque = call i64 @opaque_value()
          %sum = xor i64 %mapped, %opaque
          %guard = icmp ult i64 %input, 100
          %guard64 = zext i1 %guard to i64
          call void @__taroo_write_64(ptr %mem, i64 8192, i64 %sum)
          call void @__taroo_write_64(ptr %mem, i64 8200, i64 %mapped)
          call void @__taroo_write_64(ptr %mem, i64 8208, i64 42)
          call void @__taroo_write_64(ptr %mem, i64 8216, i64 %guard64)
          ret i64 100
        })";
    auto result = evaluate_exactness_ir(ir, memory);
    ASSERT_TRUE(result) << result.error().message;
    ASSERT_EQ(result->stop, devirt::EvalStop::Dispatch) << result->detail;
    for (const auto &value : {memory.semantic_value(8192, 8), memory.semantic_value(8200, 8),
                             memory.semantic_value(8208, 8), memory.semantic_value(8216, 8),
                             devirt::SemanticExpression{}}) {
        std::string text;
        llvm::raw_string_ostream stream(text);
        llvm::json::OStream json(stream);
        json.object([&] {
            json.attribute("before", 1);
            json.attributeBegin("expression"); value.write_json(json); json.attributeEnd();
            json.attribute("after", 2);
        });
        auto nested = llvm::json::parse(text);
        auto standalone = llvm::json::parse(value.json());
        ASSERT_TRUE(static_cast<bool>(nested)) << llvm::toString(nested.takeError());
        ASSERT_TRUE(static_cast<bool>(standalone)) << llvm::toString(standalone.takeError());
        ASSERT_NE(nested->getAsObject()->get("expression"), nullptr);
        EXPECT_EQ(*nested->getAsObject()->get("expression"), *standalone);
        EXPECT_EQ(nested->getAsObject()->getInteger("before"), 1);
        EXPECT_EQ(nested->getAsObject()->getInteger("after"), 2);
    }
}

TEST(DevirtJsonStreaming, NestedBlockPreservesOutcomesAndOrderedMemoryTrace) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore memory;
    auto input = memory.semantic_value(4096, 8);
    auto second = memory.semantic_value(4104, 8);
    devirt::BlockSemantics semantics;
    semantics.evaluations = 7;
    semantics.complete = false;
    semantics.entry_constants = {{0x10, 0xff}, {0x2, 0x80}};
    devirt::BlockOutcome transfer;
    transfer.stop = devirt::EvalStop::Dispatch;
    transfer.next = 0x5678;
    transfer.dispatch = devirt::BytecodeDispatch{0x1234, 0x9000, 0x5678, 42};
    transfer.target_block = 3;
    transfer.guards = {second, input};
    transfer.effects = {{0x3000, 8, input}, {0x3008, 8, second}};
    transfer.memory_accesses = {
        {false, 0x1000, 8, input, 0x2000, 1, 0x2100},
        {true, 0x3008, 8, second, std::nullopt, 2, 0x2100}};
    transfer.memory_trace_complete = true;
    transfer.exact = true;
    semantics.outcomes.push_back(transfer);
    devirt::BlockOutcome incomplete;
    incomplete.stop = devirt::EvalStop::Budget;
    incomplete.gaps = {"path budget", "opaque value"};
    incomplete.guards = {devirt::SemanticExpression{}};
    incomplete.effects = {{0x4000, 8, devirt::SemanticExpression{}}};
    semantics.outcomes.push_back(incomplete);
    std::string text;
    llvm::raw_string_ostream stream(text);
    llvm::json::OStream json(stream);
    json.object([&] {
        json.attribute("block", 9);
        json.attribute("variant", 2);
        json.attributeBegin("semantics");
        devirt::write_block_semantics_json(semantics, json);
        json.attributeEnd();
    });
    auto nested = llvm::json::parse(text);
    auto standalone = llvm::json::parse(devirt::block_semantics_json(semantics));
    ASSERT_TRUE(static_cast<bool>(nested)) << llvm::toString(nested.takeError());
    ASSERT_TRUE(static_cast<bool>(standalone)) << llvm::toString(standalone.takeError());
    auto *body = nested->getAsObject()->get("semantics");
    ASSERT_NE(body, nullptr);
    EXPECT_EQ(*body, *standalone);
    const auto *outcomes = body->getAsObject()->getArray("outcomes");
    ASSERT_EQ(outcomes->size(), 2u);
    const auto *first = (*outcomes)[0].getAsObject();
    EXPECT_EQ(first->getString("stop"), "dispatch");
    EXPECT_EQ(first->getString("bytecode"), "0x1234");
    EXPECT_EQ(first->getInteger("target_block"), 3);
    EXPECT_EQ(first->getArray("guards")->size(), 2u);
    const auto *accesses = first->getArray("memory_accesses");
    ASSERT_EQ(accesses->size(), 2u);
    EXPECT_EQ((*accesses)[0].getAsObject()->getString("kind"), "read");
    EXPECT_EQ((*accesses)[0].getAsObject()->getString("instruction"), "0x2000");
    EXPECT_EQ((*accesses)[1].getAsObject()->getString("kind"), "write");
    EXPECT_EQ((*accesses)[1].getAsObject()->get("instruction"), nullptr);
    EXPECT_EQ((*outcomes)[1].getAsObject()->getArray("effects")->front()
        .getAsObject()->get("value")->kind(), llvm::json::Value::Null);
}

TEST(DevirtConjunction, ExhaustiveBooleanInputsAndIncompatibleOperands) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    const auto ir = R"(
        declare i8 @__taroo_read_8(ptr, i64)
        declare void @__taroo_write_8(ptr, i64, i8)
        define i64 @region(ptr %state, ptr %mem) {
          %x = call i8 @__taroo_read_8(ptr %mem, i64 4096)
          %a = and i8 %x, 1
          %ga = icmp ne i8 %a, 0
          br i1 %ga, label %b, label %fail
        b:
          %bbit = and i8 %x, 2
          %gb = icmp ne i8 %bbit, 0
          br i1 %gb, label %c, label %fail
        c:
          %cbit = and i8 %x, 4
          %gc = icmp ne i8 %cbit, 0
          br i1 %gc, label %success, label %fail
        success:
          %sum = add i8 %x, 9
          call void @__taroo_write_8(ptr %mem, i64 8192, i8 %sum)
          ret i64 100
        fail:
          ret i64 200
        })";
    devirt::EvalOptions options;
    options.capture_semantics = true;
    options.branch_choices = {true, true, true};
    devirt::ByteStore memory;
    auto result = evaluate_exactness_ir(ir, memory, options);
    ASSERT_TRUE(result) << result.error().message;
    ASSERT_EQ(result->stop, devirt::EvalStop::Dispatch) << result->detail;
    ASSERT_EQ(result->guards.size(), 3u);
    const auto effect = memory.semantic_value(8192, 1);
    const auto effect_before = effect.json();
    auto combined = devirt::SemanticExpression::conjunction(result->guards);
    ASSERT_TRUE(combined);
    EXPECT_EQ(combined->width(), 1u);
    EXPECT_TRUE(combined->exact());
    for (unsigned bits = 0; bits != 8; ++bits) {
        std::map<std::uint64_t, llvm::APInt> inputs;
        for (const auto &input : combined->inputs()) inputs.emplace(input.id, llvm::APInt(input.width, bits));
        bool expected = true;
        for (const auto &guard : result->guards) {
            auto predicate = guard.evaluate(inputs);
            ASSERT_TRUE(predicate);
            expected &= !predicate->isZero();
        }
        auto predicate = combined->evaluate(inputs);
        ASSERT_TRUE(predicate);
        EXPECT_EQ(!predicate->isZero(), expected);
        EXPECT_EQ(expected, bits == 7);
        auto value = effect.evaluate(inputs);
        ASSERT_TRUE(value);
        EXPECT_EQ(*value, llvm::APInt(8, bits + 9));
    }
    EXPECT_EQ(effect.json(), effect_before);
    EXPECT_FALSE(devirt::SemanticExpression::conjunction({}));
    auto singleton = devirt::SemanticExpression::conjunction(std::span(result->guards).first(1));
    ASSERT_TRUE(singleton);
    EXPECT_EQ(singleton->json(), result->guards.front().json());
    std::vector<devirt::SemanticExpression> invalid{result->guards.front(), {}};
    EXPECT_FALSE(devirt::SemanticExpression::conjunction(invalid));
    invalid.back() = effect; // width eight, not a Boolean predicate
    EXPECT_FALSE(devirt::SemanticExpression::conjunction(invalid));
    devirt::ByteStore independent;
    auto other = evaluate_exactness_ir(ir, independent, options);
    ASSERT_TRUE(other);
    ASSERT_EQ(other->guards.size(), 3u);
    invalid.back() = other->guards.front(); // same numeric input address, independent arena
    EXPECT_FALSE(devirt::SemanticExpression::conjunction(invalid));
}

TEST(DevirtConjunction, SharedDeepPrefixesExportOnceAndPreserveEffects) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    constexpr unsigned rounds = 64;
    std::string ir = R"(
        declare i64 @__taroo_read_64(ptr, i64)
        declare void @__taroo_write_64(ptr, i64, i64)
        define i64 @region(ptr %state, ptr %mem) {
          %x0 = call i64 @__taroo_read_64(ptr %mem, i64 4096)
          br label %step1
    )";
    for (unsigned step = 1; step <= rounds; ++step) {
        ir += std::format(R"(
        step{0}:
          %product{0} = mul i64 %x{1}, 45
          %sum{0} = add i64 %product{0}, 79
          %shift{0} = lshr i64 %x{1}, 3
          %x{0} = xor i64 %sum{0}, %shift{0}
          %guard{0} = icmp ult i64 %x{0}, 50000
          br i1 %guard{0}, label %{2}, label %fail
        )", step, step - 1, step == rounds ? "success" : std::format("step{}", step + 1));
    }
    ir += std::format(R"(
        success:
          call void @__taroo_write_64(ptr %mem, i64 8192, i64 %x{})
          ret i64 100
        fail:
          ret i64 200
        }})", rounds);
    devirt::EvalOptions options;
    options.capture_semantics = true;
    options.branch_choices.assign(rounds, true);
    devirt::ByteStore memory;
    auto result = evaluate_exactness_ir(ir, memory, options);
    ASSERT_TRUE(result) << result.error().message;
    ASSERT_EQ(result->stop, devirt::EvalStop::Dispatch) << result->detail;
    ASSERT_EQ(result->guards.size(), rounds);
    const auto effect = memory.semantic_value(8192, 8);
    const auto effect_before = effect.json();
    std::set<std::uint64_t> unique;
    std::size_t repeated_nodes = 0;
    for (const auto &guard : result->guards) {
        auto document = llvm::json::parse(guard.json());
        ASSERT_TRUE(static_cast<bool>(document)) << llvm::toString(document.takeError());
        const auto *nodes = document->getAsObject()->getArray("nodes");
        repeated_nodes += nodes->size();
        for (const auto &node : *nodes) unique.insert(*node.getAsObject()->getInteger("id"));
    }
    auto combined = devirt::SemanticExpression::conjunction(result->guards);
    ASSERT_TRUE(combined);
    auto document = llvm::json::parse(combined->json());
    ASSERT_TRUE(static_cast<bool>(document)) << llvm::toString(document.takeError());
    const auto combined_nodes = document->getAsObject()->getArray("nodes")->size();
    EXPECT_LE(combined_nodes, unique.size() + rounds - 1);
    EXPECT_LT(combined_nodes * 8, repeated_nodes);
    for (auto seed : {0ull, 1ull, 17ull, 50000ull, 0xffffffffffffffffull}) {
        std::map<std::uint64_t, llvm::APInt> inputs;
        for (const auto &input : combined->inputs()) inputs.emplace(input.id, llvm::APInt(input.width, seed));
        bool expected = true;
        for (const auto &guard : result->guards) {
            auto predicate = guard.evaluate(inputs);
            ASSERT_TRUE(predicate);
            expected &= !predicate->isZero();
        }
        auto predicate = combined->evaluate(inputs);
        ASSERT_TRUE(predicate);
        EXPECT_EQ(!predicate->isZero(), expected);
        auto expected_effect = llvm::APInt(64, seed);
        for (unsigned step = 0; step != rounds; ++step)
            expected_effect = (expected_effect * 45 + 79) ^ expected_effect.lshr(3);
        auto value = effect.evaluate(inputs);
        ASSERT_TRUE(value);
        EXPECT_EQ(*value, expected_effect);
    }
    EXPECT_EQ(effect.json(), effect_before);
}

TEST(DevirtConjunction, BlockRecoveryKeepsEveryPathAndItsMemoryEffects) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    const auto ir = R"(
        declare i8 @__taroo_read_8(ptr, i64)
        declare void @__taroo_write_8(ptr, i64, i8)
        define i64 @region(ptr %state, ptr %mem) {
          %x = call i8 @__taroo_read_8(ptr %mem, i64 4096)
          %a = and i8 %x, 1
          %ga = icmp ne i8 %a, 0
          br i1 %ga, label %b, label %fail
        b:
          %bbit = and i8 %x, 2
          %gb = icmp ne i8 %bbit, 0
          br i1 %gb, label %c, label %fail
        c:
          %cbit = and i8 %x, 4
          %gc = icmp ne i8 %cbit, 0
          br i1 %gc, label %success, label %fail
        success:
          %sum = add i8 %x, 9
          call void @__taroo_write_8(ptr %mem, i64 8192, i8 %sum)
          ret i64 100
        fail:
          ret i64 200
        })";
    auto image = image::load_raw(std::vector<std::uint8_t>(0x100), Arch::X86_64, 0x1000);
    const std::vector<std::uint64_t> handlers{0x2000};
    devirt::BlockSemanticOptions options;
    options.capture_memory_effects = true;
    options.max_paths = 8;
    options.max_evaluations = 20;
    auto semantics = devirt::recover_block_semantics(
        [&](auto, auto &memory, const auto &eval) { return evaluate_exactness_ir(ir, memory, eval); },
        image, handlers, devirt::ByteStore{}, options);
    ASSERT_TRUE(semantics) << semantics.error().message;
    ASSERT_TRUE(semantics->complete);
    ASSERT_EQ(semantics->outcomes.size(), 4u);
    for (unsigned bits = 0; bits != 8; ++bits) {
        unsigned selected = 0;
        for (const auto &outcome : semantics->outcomes) {
            ASSERT_EQ(outcome.guards.size(), 1u);
            EXPECT_TRUE(outcome.exact);
            EXPECT_TRUE(outcome.memory_trace_complete);
            auto bind = [&](const auto &expression) {
                std::map<std::uint64_t, llvm::APInt> inputs;
                for (const auto &input : expression.inputs()) {
                    EXPECT_EQ(input.address, 4096u);
                    inputs.emplace(input.id, llvm::APInt(input.width, bits));
                }
                return expression.evaluate(inputs);
            };
            auto predicate = bind(outcome.guards.front());
            ASSERT_TRUE(predicate);
            if (predicate->isZero()) continue;
            ++selected;
            EXPECT_EQ(outcome.next, bits == 7 ? 100u : 200u);
            if (bits == 7) {
                ASSERT_EQ(outcome.effects.size(), 1u);
                EXPECT_EQ(outcome.effects.front().address, 8192u);
                EXPECT_EQ(outcome.effects.front().bytes, 1u);
                auto value = bind(outcome.effects.front().value);
                ASSERT_TRUE(value);
                EXPECT_EQ(*value, llvm::APInt(8, bits + 9));
                ASSERT_EQ(outcome.memory_accesses.size(), 2u);
                EXPECT_FALSE(outcome.memory_accesses.front().write);
                EXPECT_TRUE(outcome.memory_accesses.back().write);
            } else {
                EXPECT_TRUE(outcome.effects.empty());
                ASSERT_EQ(outcome.memory_accesses.size(), 1u);
                EXPECT_FALSE(outcome.memory_accesses.front().write);
            }
        }
        EXPECT_EQ(selected, 1u);
    }
}
