#include "taroo/devirt/guest_cfg.hpp"
#include "taroo/image/loader.hpp"
#include <llvm/Support/JSON.h>
#include <gtest/gtest.h>
#include <numeric>
#include <stdexcept>
#if TAROO_HAS_BITWRIGHT
#include <bitwright.hpp>
#endif

using namespace taroo;
using AllocationProfile = devirt::ByteStoreAllocationDiagnostic;

TEST(DevirtJoinAllocationProfile, ExceptionRetainsPartialAllocationWithoutRetryingOperation) {
    AllocationProfile profile;
    unsigned size_reads = 0, operations = 0;
    std::uint64_t nodes = 10;
    profile.nodes_before = profile.nodes_after = nodes;
    profile.word_address = 0x9000;
    auto size = [&] { ++size_reads; return nodes; };
    EXPECT_EQ(profile.measure(AllocationProfile::Reconstruct, size, [&] { ++operations; nodes += 3; return 123; }), 123);
    EXPECT_THROW(profile.measure(AllocationProfile::Simplify, size, [&]() -> int {
        ++operations; nodes += 7; throw std::runtime_error("arena allocation failed");
    }), std::runtime_error);
    EXPECT_EQ(size_reads, 4u);
    EXPECT_EQ(operations, 2u);
    EXPECT_TRUE(profile.failed);
    EXPECT_EQ(profile.last_stage, AllocationProfile::Simplify);
    EXPECT_EQ(profile.nodes_after, 20u);
    EXPECT_EQ(profile.stages[AllocationProfile::Reconstruct].nodes, 3u);
    EXPECT_EQ(profile.stages[AllocationProfile::Simplify].nodes, 7u);
    EXPECT_EQ(profile.stages[AllocationProfile::Simplify].peak_word_address, 0x9000u);
}

TEST(DevirtJoinAllocationProfile, RealArenaExceptionPreservesTheAlreadyCreatedNodes) {
#if TAROO_HAS_BITWRIGHT
    bitwright::Context context(8, 20000); // isolated test arena, production cap unchanged
    AllocationProfile profile;
    profile.nodes_before = profile.nodes_after = context.size();
    profile.word_address = 0x9010;
    EXPECT_THROW(profile.measure(AllocationProfile::Choice, [&] { return context.size(); }, [&] {
        for (unsigned i = 0; i < 9; ++i) (void)context.fresh_symbol(64);
        return 0;
    }), bitwright::Error);
    EXPECT_TRUE(profile.failed);
    EXPECT_EQ(profile.last_stage, AllocationProfile::Choice);
    EXPECT_EQ(profile.nodes_after, context.size());
    EXPECT_GT(profile.stages[AllocationProfile::Choice].nodes, 0u);
    EXPECT_EQ(profile.stages[AllocationProfile::Choice].nodes, profile.nodes_after - profile.nodes_before);
#else
    GTEST_SKIP();
#endif
}

TEST(DevirtJoinAllocationProfile, RealWordJoinCountersAreDisjointAndUnchangedJoinAllocatesNothing) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore left;
    (void)left.semantic_value(0xa000, 8);
    auto right = left;
    left.write(0x9000, 8, 0); right.write(0x9000, 8, 1);
    // The common symbolic word lies on a page both copies share, so the join
    // skips it without reconstructing or simplifying it. The differing
    // concrete word forms a choice.
    AllocationProfile profile;
    EXPECT_TRUE(left.widen_with(right, nullptr, &profile));
    EXPECT_FALSE(profile.failed);
    EXPECT_GT(profile.stages[AllocationProfile::Reconstruct].calls, 0u);
    EXPECT_EQ(profile.stages[AllocationProfile::Specialize].calls, 0u);
    EXPECT_EQ(profile.stages[AllocationProfile::Simplify].calls, 0u);
    EXPECT_EQ(profile.stages[AllocationProfile::Finite].calls, 2u);
    EXPECT_EQ(profile.stages[AllocationProfile::Choice].calls, 1u);
    std::uint64_t sum = 0;
    for (const auto &stage : profile.stages) sum += stage.nodes;
    EXPECT_EQ(sum, profile.nodes_after - profile.nodes_before);
    EXPECT_FALSE(left.widen_with(right, nullptr, &profile));
    // The guaranteed allocation-free path is identical bit facts with no
    // symbolic root, not an unsimplified freshly joined finite expression.
    devirt::ByteStore facts;
    llvm::KnownBits known(64);
    known.Zero = llvm::APInt(64, ~1ull);
    facts.write_bits(0x9000, known);
    auto same_facts = facts;
    EXPECT_FALSE(facts.widen_with(same_facts, nullptr, &profile));
    EXPECT_EQ(profile.nodes_after, profile.nodes_before);
    EXPECT_EQ(profile.stages[AllocationProfile::Choice].calls, 0u);
    EXPECT_EQ(profile.stages[AllocationProfile::Reconstruct].calls, 0u);
}

TEST(DevirtJoinAllocationProfile, BoundedRecoveryObservationsPreserveNodeIdsAndGraph) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto image = image::load_raw(std::vector<std::uint8_t>(0x2000), Arch::X86_64, 0x1000);
    auto run = [&](bool enabled, std::vector<std::uint32_t> &node_indices) {
        devirt::GuestRecoveryOptions options;
        options.max_handler_paths = 128;
        options.profile_join_allocations = enabled;
        devirt::ByteStore initial(&image);
        (void)initial.semantic_value(0xa000, 8);
        return devirt::recover_guest_cfg([&](auto at, auto &memory, const auto &eval) -> Result<devirt::EvalResult> {
            devirt::EvalResult result;
            if (at == 0x1000) {
                if (eval.indexed_choices.empty()) {
                    result.stop = devirt::EvalStop::DataBranch;
                    for (unsigned arm = 0; arm < 80; ++arm) result.read_choices.push_back(arm);
                    return result;
                }
                const auto arm = eval.indexed_choices.front();
                memory.write(0x9000, 8, arm);
                result.stop = devirt::EvalStop::Dispatch;
                result.next = 0x1100 + (arm / 2) * 16;
                return result;
            }
            auto expression = llvm::json::parse(memory.semantic_value(0xb000, 8).json());
            if (!expression) return make_error(ErrorCode::Internal, "invalid allocation-profile fixture JSON");
            node_indices.push_back(static_cast<std::uint32_t>(expression->getAsObject()->getInteger("root").value()));
            result.stop = devirt::EvalStop::Returned;
            return result;
        }, image, 0x1000, std::move(initial), options);
    };
    std::vector<std::uint32_t> plain_ids, observed_ids;
    auto plain = run(false, plain_ids), observed = run(true, observed_ids);
    ASSERT_TRUE(plain); ASSERT_TRUE(observed);
    EXPECT_EQ(plain_ids, observed_ids);
    EXPECT_EQ(plain->evaluations, observed->evaluations);
    EXPECT_EQ(plain->widened_states, observed->widened_states);
    EXPECT_EQ(plain->unresolved, observed->unresolved);
    EXPECT_TRUE(observed->exploration_complete);
    EXPECT_EQ(observed->join_allocations_observed, 40u);
    EXPECT_EQ(observed->join_allocations.size(), 32u);
    EXPECT_TRUE(observed->join_allocations_truncated);
    EXPECT_EQ(observed->join_allocation_totals[AllocationProfile::Choice].calls, 40u);
    for (const auto &record : observed->join_allocations) {
        EXPECT_EQ(record.instruction, record.partition);
        EXPECT_EQ(record.predecessor, 0u);
        EXPECT_EQ(record.handler, 0x1100 + (record.instruction - 1) * 16);
        EXPECT_FALSE(record.allocation.failed);
        EXPECT_GT(record.evaluation, 1u);
        std::uint64_t sum = 0;
        for (const auto &stage : record.allocation.stages) sum += stage.nodes;
        EXPECT_EQ(sum, record.allocation.nodes_after - record.allocation.nodes_before);
    }
    auto serialized = llvm::json::parse(devirt::guest_cfg_json(*observed));
    ASSERT_TRUE(static_cast<bool>(serialized));
    auto *profile = serialized->getAsObject()->getObject("join_allocation_profile");
    ASSERT_NE(profile, nullptr);
    EXPECT_EQ(profile->getArray("records")->size(), 32u);
    EXPECT_EQ(profile->getObject("totals")->getObject("choice")->getInteger("calls"), 40u);
    observed->join_allocations_enabled = false;
    EXPECT_EQ(devirt::guest_cfg_json(*plain), devirt::guest_cfg_json(*observed));
}
