#include "taroo/devirt/guest_cfg.hpp"
#include "taroo/devirt/lift.hpp"
#include "taroo/image/loader.hpp"
#include "taroo/lift/state.hpp"
#include "taroo/sem/lifter.hpp"
#include <llvm/AsmParser/Parser.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/SourceMgr.h>
#include <gtest/gtest.h>
#include <algorithm>
#include <numeric>
#if TAROO_HAS_BITWRIGHT
#include <bitwright.hpp>
#endif

using namespace taroo;
namespace {
using Profile = devirt::EvalAllocationDiagnostic;

Result<devirt::EvalResult> arithmetic_ir(devirt::ByteStore &memory, const devirt::EvalOptions &options) {
    llvm::LLVMContext context;
    llvm::SMDiagnostic diagnostic;
    std::string ir = "declare i64 @__taroo_read_64(ptr, i64)\n"
        "define i64 @region(ptr %state, ptr %mem) {\n"
        "%v0 = call i64 @__taroo_read_64(ptr %mem, i64 4096), !taroo.pc !0\n";
    for (unsigned i = 1; i <= 40; ++i)
        ir += "%v" + std::to_string(i) + " = add i64 %v" + std::to_string(i - 1) + ", " + std::to_string(i) + ", !taroo.pc !1\n";
    ir += "store i64 %v40, ptr %state\nret i64 100\n}\n!0 = !{i64 8192}\n!1 = !{i64 8200}\n";
    auto module = llvm::parseAssemblyString(ir, diagnostic, context);
    if (!module) return make_error(ErrorCode::Internal, "invalid handler allocation fixture IR");
    lift::StateLayout layout(context, arch::RegisterFile::get(Arch::X86_64));
    return devirt::evaluate(*module->getFunction("region"), layout, memory, options);
}

std::uint64_t stage_nodes(const Profile &profile) {
    return std::accumulate(profile.stages.begin(), profile.stages.end(), std::uint64_t{0},
        [](auto sum, const auto &stage) { return sum + stage.nodes; });
}
std::uint32_t root_index(const devirt::SemanticExpression &expression) {
    auto value = llvm::json::parse(expression.json());
    EXPECT_TRUE(static_cast<bool>(value));
    return value ? static_cast<std::uint32_t>(value->getAsObject()->getInteger("root").value()) : 0;
}
}

TEST(DevirtHandlerAllocationProfile, EvaluatorPreservesResultsNodeCountAndAllocationIdentity) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore plain, observed;
    EXPECT_EQ(plain.symbolic_node_count(), 0u);
    EXPECT_EQ(plain.symbolic_node_count(), 0u); // access never creates an arena
    Profile profile;
    devirt::EvalOptions options;
    options.capture_semantics = true;
    options.seed_return_address = false;
    auto baseline = arithmetic_ir(plain, options);
    options.allocation_profile = &profile;
    auto profiled = arithmetic_ir(observed, options);
    ASSERT_TRUE(baseline); ASSERT_TRUE(profiled);
    EXPECT_EQ(baseline->stop, profiled->stop);
    EXPECT_EQ(baseline->next, profiled->next);
    EXPECT_EQ(baseline->reads, profiled->reads);
    EXPECT_EQ(baseline->detail, profiled->detail);
    EXPECT_EQ(baseline->registers, profiled->registers);
    EXPECT_EQ(plain.written(), observed.written());
    EXPECT_EQ(plain.symbolic_node_count(), observed.symbolic_node_count());
    ASSERT_EQ(baseline->semantic_writes.size(), 1u);
    ASSERT_EQ(profiled->semantic_writes.size(), 1u);
    EXPECT_EQ(stage_nodes(profile), profile.nodes_after - profile.nodes_before);
    EXPECT_EQ(profile.nodes_after, observed.symbolic_node_count());
    EXPECT_EQ(profile.stages[Profile::Initialize].calls, 1u);
    EXPECT_EQ(profile.stages[Profile::Finalize].calls, 1u);
    EXPECT_EQ(profile.instructions_observed, profiled->steps);
    EXPECT_EQ(profile.instructions.size(), 32u);
    EXPECT_TRUE(profile.instructions_truncated);
    EXPECT_FALSE(profile.failed);
    // A one-node input read can be displaced by larger arithmetic allocations.
    // Inspect the retained hot instructions rather than requiring a cold read
    // to survive the explicitly bounded top-32 policy.
    auto hot = std::ranges::find_if(profile.instructions, [](const auto &record) { return record.native_pc == 8200; });
    ASSERT_NE(hot, profile.instructions.end());
    EXPECT_STREQ(hot->opcode, "add");
    EXPECT_EQ(hot->category, Profile::Ordinary);
    EXPECT_GT(hot->nodes_after - hot->nodes_before, 0u);
    // Standalone diagnostic export can perform backend formatting work. Check
    // all passive counters before serializing either expression.
    EXPECT_EQ(root_index(baseline->semantic_writes[0].value), root_index(profiled->semantic_writes[0].value));
}

TEST(DevirtHandlerAllocationProfile, ColdNativePreparationIsSeparateAndWarmEvaluationPreservesNodes) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    // mov rax,[rcx]; add rax,rdx; mov [rcx],rax; ret
    auto image = image::load_raw({0x48, 0x8b, 0x01, 0x48, 0x01, 0xd0, 0x48, 0x89, 0x01, 0xc3}, Arch::X86_64, 0x1000);
    auto lifter = sem::Lifter::create(image.arch());
    ASSERT_TRUE(lifter);
    llvm::LLVMContext context;
    lift::StateLayout layout(context, arch::RegisterFile::get(image.arch()));
    devirt::NativeHandlerCache cache(*lifter, image, {}, 1);
    std::uint64_t cold_nodes = 0;
    for (unsigned pass = 0; pass < 2; ++pass) {
        Profile profile;
        devirt::ByteStore memory(&image);
        devirt::EvalOptions options;
        options.capture_semantics = true;
        options.allocation_profile = &profile;
        options.registers = devirt::concrete_registers(layout, {{"rsp", 0x7000}, {"rcx", 0x2000}, {"rdx", 3}});
        auto result = cache.evaluate(0x1000, memory, options);
        ASSERT_TRUE(result);
        EXPECT_EQ(result->stop, devirt::EvalStop::Returned);
        EXPECT_TRUE(profile.cache_used);
        EXPECT_EQ(profile.cache_hit, pass != 0);
        EXPECT_GT(profile.evaluation_seconds, 0);
        EXPECT_EQ(stage_nodes(profile), profile.nodes_after - profile.nodes_before);
        if (!pass) {
            EXPECT_GT(profile.region_seconds, 0);
            EXPECT_GT(profile.lift_seconds, 0);
            cold_nodes = memory.symbolic_node_count();
        } else {
            EXPECT_EQ(profile.region_seconds, 0);
            EXPECT_EQ(profile.lift_seconds, 0);
            EXPECT_EQ(memory.symbolic_node_count(), cold_nodes);
        }
    }
}

TEST(DevirtHandlerAllocationProfile, RecoveryRetainsPartialErrorDeltasAndNoAdditionalQueries) {
#if TAROO_HAS_BITWRIGHT
    auto image = image::load_raw(std::vector<std::uint8_t>(0x200), Arch::X86_64, 0x1000);
    auto run = [&](bool enabled, std::uint64_t &final_nodes, std::uint32_t &input_index) {
        devirt::GuestRecoveryOptions options;
        options.profile_handler_allocations = enabled;
        return devirt::recover_guest_cfg([&](auto, auto &memory, const auto &) -> Result<devirt::EvalResult> {
            input_index = root_index(memory.semantic_value(0x8000, 8));
            final_nodes = memory.symbolic_node_count();
            // Inject a genuine isolated Bitwright allocation exception after
            // production-state allocations. Recovery must retain their delta,
            // without retrying or touching the shared arena for diagnostics.
            bitwright::Context failing(8, 20000);
            for (unsigned i = 0; i < 9; ++i) (void)failing.fresh_symbol(64);
            return make_error(ErrorCode::Internal, "fixture did not exhaust its isolated arena");
        }, image, 0x1000, devirt::ByteStore(&image), options);
    };
    std::uint64_t plain_nodes = 0, profiled_nodes = 0;
    std::uint32_t plain_index = 0, profiled_index = 0;
    auto plain = run(false, plain_nodes, plain_index), observed = run(true, profiled_nodes, profiled_index);
    ASSERT_TRUE(plain); ASSERT_TRUE(observed);
    EXPECT_EQ(plain_nodes, profiled_nodes);
    EXPECT_EQ(plain_index, profiled_index);
    EXPECT_EQ(plain->unresolved, observed->unresolved);
    EXPECT_FALSE(observed->exploration_complete);
    EXPECT_EQ(observed->evaluations, 1u);
    EXPECT_EQ(observed->handler_allocations_observed, 2u); // preparation + failed callback
    ASSERT_EQ(observed->handler_allocations.size(), 2u);
    const auto &failed = observed->handler_allocations.back();
    EXPECT_FALSE(failed.replay_inputs);
    EXPECT_TRUE(failed.allocation.failed);
    EXPECT_GT(failed.allocation.nodes_after - failed.allocation.nodes_before, 0u);
    EXPECT_EQ(failed.allocation.nodes_after, profiled_nodes);
    EXPECT_EQ(failed.instruction, 0u);
    EXPECT_EQ(failed.partition, 0u);
    EXPECT_EQ(failed.epoch, 1u);
    EXPECT_EQ(failed.evaluation, 1u);
    auto json = llvm::json::parse(devirt::guest_cfg_json(*observed));
    ASSERT_TRUE(static_cast<bool>(json));
    ASSERT_NE(json->getAsObject()->getObject("handler_allocation_profile"), nullptr);
    observed->handler_allocations_enabled = false;
    EXPECT_EQ(devirt::guest_cfg_json(*plain), devirt::guest_cfg_json(*observed));
#else
    GTEST_SKIP();
#endif
}

TEST(DevirtHandlerAllocationProfile, FailedInstructionSurvivesBoundedRetention) {
    Profile profile;
    for (unsigned i = 1; i <= 40; ++i)
        profile.retain({i, 0, 100 + i, 0x1000 + i, "add", Profile::Ordinary, false});
    EXPECT_EQ(profile.instructions.size(), 32u);
    EXPECT_TRUE(profile.instructions_truncated);
    profile.last_stage = Profile::Instruction;
    profile.last_instruction = Profile::InstructionRecord{41, 140, 143, 0x9000, "call", Profile::Read, false};
    profile.mark_failed();
    ASSERT_TRUE(profile.failed);
    ASSERT_EQ(profile.instructions.size(), 32u);
    auto failed = std::ranges::find(profile.instructions, 41u, &Profile::InstructionRecord::step);
    ASSERT_NE(failed, profile.instructions.end());
    EXPECT_TRUE(failed->failed);
    EXPECT_EQ(failed->nodes_after - failed->nodes_before, 3u);
    profile.retain({42, 0, 1000, 0x1234, "mul", Profile::Ordinary, false});
    EXPECT_NE(std::ranges::find(profile.instructions, 41u, &Profile::InstructionRecord::step), profile.instructions.end());
}
