#include "taroo/devirt/guest_cfg.hpp"
#include "taroo/image/loader.hpp"
#include <llvm/Support/JSON.h>
#include <gtest/gtest.h>

using namespace taroo;

TEST(DevirtJoinDiagnostics, ExistingJoinOperandsAndLossAreObservedWithoutAllocatingNodes) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto image = image::load_raw(std::vector<std::uint8_t>(0x2000), Arch::X86_64, 0x1000);
    auto recover = [&](bool watched, std::vector<std::uint32_t> &later_indices, bool all_loss = false) {
        devirt::GuestRecoveryOptions options;
        options.eval.seed_return_address = false;
        options.max_handler_paths = 128;
        if (watched) {
            options.diagnostic_join_address = 0x9000;
            options.diagnostic_join_related_addresses = {0x8000, 0xa000};
        }
        return devirt::recover_guest_cfg([&](auto at, auto &memory, const auto &eval)
            -> Result<devirt::EvalResult> {
            devirt::EvalResult result;
            if (at == 0x1000) {
                if (eval.indexed_choices.empty()) {
                    result.stop = devirt::EvalStop::DataBranch;
                    for (unsigned arm = 0; arm < 80; ++arm) result.read_choices.push_back(arm);
                    return result;
                }
                const auto arm = eval.indexed_choices.front();
                if (arm == 0 || (all_loss && arm % 2 == 0)) {
                    memory.forget(0x9000, 8, "symbolic producer");
                    (void)memory.semantic_value(0x9000, 8);
                } else memory.write(0x9000, 8, arm == 1 ? 0 : 0x8000000000000000ull + arm);
                result.writes.push_back({0x9000, 8, memory.read(0x9000, 8), std::string(memory.source(0x9000))});
                result.stop = devirt::EvalStop::Dispatch;
                result.next = 0x1100 + (arm / 2) * 16;
                return result;
            }
            // Each later fresh symbol detects extra inspector allocations in
            // the shared arena. Expr::to_bits has a context tag in high32 and
            // a dense, creation-ordered node index in low32.
            auto json = llvm::json::parse(memory.semantic_value(0xb000, 8).json());
            if (!json) return make_error(ErrorCode::Internal, "invalid join-test input JSON");
            later_indices.push_back(static_cast<std::uint32_t>(json->getAsObject()->getInteger("root").value()));
            result.stop = devirt::EvalStop::Returned;
            return result;
        }, image, 0x1000, devirt::ByteStore(&image), options);
    };
    std::vector<std::uint32_t> plain_indices, observed_indices;
    auto plain = recover(false, plain_indices);
    auto observed = recover(true, observed_indices);
    ASSERT_TRUE(plain);
    ASSERT_TRUE(observed);
    EXPECT_EQ(plain_indices, observed_indices);
    EXPECT_TRUE(observed->exploration_complete);
    EXPECT_EQ(plain->evaluations, observed->evaluations);
    EXPECT_EQ(plain->widened_states, observed->widened_states);
    EXPECT_EQ(plain->unresolved, observed->unresolved);
    EXPECT_EQ(observed->join_diagnostics_observed, 40u);
    EXPECT_EQ(observed->join_diagnostics.size(), 32u);
    EXPECT_TRUE(observed->join_diagnostics_truncated);
    bool loss_retained = false, finite_union_seen = false;
    for (const auto &text : observed->join_diagnostics) {
        auto document = llvm::json::parse(text);
        ASSERT_TRUE(static_cast<bool>(document));
        const auto *record = document->getAsObject();
        ASSERT_NE(record, nullptr);
        EXPECT_EQ(record->getString("address"), "0x9000");
        EXPECT_EQ(record->getBoolean("overflow_merge"), false);
        const auto *effects = record->getObject("predecessor_effects");
        ASSERT_NE(effects, nullptr);
        EXPECT_EQ(effects->getBoolean("writes_truncated"), false);
        ASSERT_EQ(effects->getArray("writes")->size(), 1u);
        EXPECT_EQ(effects->getArray("writes")->front().getAsObject()->getString("address"), "0x9000");
        EXPECT_LE(record->getArray("nodes")->size(), 256u);
        ASSERT_NE(record->getArray("related_words"), nullptr);
        EXPECT_EQ(record->getArray("related_words")->size(), 2u);
        EXPECT_EQ(record->getString("related_words_stage"), "original stores before any widening word write");
        EXPECT_EQ(record->getBoolean("related_words_truncated"), false);
        for (const auto &related : *record->getArray("related_words")) {
            const auto *word = related.getAsObject();
            EXPECT_EQ(word->getObject("left")->getArray("raw_bytes")->size(), 8u);
            EXPECT_EQ(word->getObject("right")->getArray("raw_bytes")->size(), 8u);
        }
        const auto *left = record->getObject("left"), *right = record->getObject("right");
        ASSERT_NE(left, nullptr);
        ASSERT_NE(right, nullptr);
        EXPECT_EQ(left->getString("raw_finite"), "not_evaluated");
        EXPECT_EQ(right->getString("raw_finite"), "not_evaluated");
        EXPECT_EQ(left->getArray("raw_bytes")->size(), 8u);
        if (record->getBoolean("left_expression_dropped") == true) {
            loss_retained = true;
            EXPECT_EQ(record->getInteger("instruction"), 1);
            EXPECT_EQ(record->getInteger("partition"), 1);
            EXPECT_EQ(record->getInteger("epoch"), 0);
            EXPECT_EQ(record->getString("decision"), "bit_facts");
            ASSERT_NE(left->getObject("raw"), nullptr);
            ASSERT_NE(left->getObject("normalized"), nullptr);
            EXPECT_TRUE(left->get("finite")->kind() == llvm::json::Value::Null);
            EXPECT_EQ(right->getArray("finite")->size(), 1u);
            EXPECT_EQ(record->getObject("result")->getBoolean("retains_expression"), false);
            EXPECT_EQ(left->getArray("raw_bytes")->front().getAsObject()->getString("source"), "symbolic producer");
            EXPECT_NE(left->getArray("raw_bytes")->front().getAsObject()->getObject("expression"), nullptr);
        } else {
            finite_union_seen = true;
            EXPECT_EQ(record->getString("decision"), "finite_union");
            EXPECT_EQ(record->getObject("result")->getArray("joined_values")->size(), 2u);
            EXPECT_EQ(record->getObject("result")->getBoolean("retains_expression"), true);
        }
    }
    EXPECT_TRUE(loss_retained);
    EXPECT_TRUE(finite_union_seen);
    auto exported = llvm::json::parse(devirt::guest_cfg_json(*observed));
    ASSERT_TRUE(static_cast<bool>(exported));
    EXPECT_EQ(exported->getAsObject()->getArray("join_diagnostics")->size(), 32u);
    observed->join_diagnostics_enabled = false;
    observed->join_diagnostics.clear();
    EXPECT_EQ(devirt::guest_cfg_json(*observed), devirt::guest_cfg_json(*plain));
    std::vector<std::uint32_t> unused_indices;
    auto all_losses = recover(true, unused_indices, true);
    ASSERT_TRUE(all_losses);
    ASSERT_EQ(all_losses->join_diagnostics.size(), 32u);
    for (unsigned i = 0; i < 32; ++i) {
        auto record = llvm::json::parse(all_losses->join_diagnostics[i]);
        ASSERT_TRUE(static_cast<bool>(record));
        EXPECT_EQ(record->getAsObject()->getBoolean("left_expression_dropped"), true);
        EXPECT_EQ(record->getAsObject()->getInteger("instruction"), i < 16 ? i + 1 : i + 9);
    }
}

TEST(DevirtJoinDiagnostics, WatchedSpanObservesOnlyOverlappingAlignedWords) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore left, right;
    left.write(0x9000, 8, 0); left.write(0x9008, 8, 0); left.write(0x9010, 8, 0);
    right.write(0x9000, 8, 1); right.write(0x9008, 8, 1); right.write(0x9010, 8, 1);
    std::vector<std::uint64_t> words;
    devirt::ByteStoreJoinWatch watch;
    watch.address = 0x9006; watch.bytes = 4;
    watch.observe = [&](const auto &event) {
        words.push_back(event.address);
        EXPECT_TRUE(event.left.isConstant());
        EXPECT_TRUE(event.right.isConstant());
        ASSERT_TRUE(event.left_values);
        ASSERT_TRUE(event.right_values);
        EXPECT_EQ(*event.left_values, (std::vector<std::uint64_t>{0}));
        EXPECT_EQ(*event.right_values, (std::vector<std::uint64_t>{1}));
        EXPECT_EQ(event.result_values, (std::vector<std::uint64_t>{0, 1}));
        EXPECT_EQ(event.decision, "finite_union");
    };
    EXPECT_TRUE(left.widen_with(right, &watch));
    EXPECT_EQ(words, (std::vector<std::uint64_t>{0x9000, 0x9008}));
    EXPECT_FALSE(left.read(0x9010, 8)); // unwatched words still widen normally
}

TEST(DevirtJoinDiagnostics, InvalidWatchSpansAreRejectedBeforeReplay) {
    auto image = image::load_raw(std::vector<std::uint8_t>(0x1000), Arch::X86_64, 0x1000);
    unsigned calls = 0;
    auto handler = [&](auto, auto &, const auto &) -> Result<devirt::EvalResult> {
        ++calls;
        devirt::EvalResult result; result.stop = devirt::EvalStop::Returned; return result;
    };
    devirt::GuestRecoveryOptions options;
    options.diagnostic_join_address = 0x9000;
    for (auto bytes : {0u, 65u}) {
        options.diagnostic_join_bytes = bytes;
        EXPECT_FALSE(devirt::recover_guest_cfg(handler, image, 0x1000, devirt::ByteStore(&image), options));
    }
    options.diagnostic_join_address = UINT64_MAX;
    options.diagnostic_join_bytes = 2;
    EXPECT_FALSE(devirt::recover_guest_cfg(handler, image, 0x1000, devirt::ByteStore(&image), options));
    options.diagnostic_join_address = 0x9000;
    options.diagnostic_join_bytes = 8;
    for (const auto &addresses : {std::vector<std::uint64_t>{0x8001},
            std::vector<std::uint64_t>{UINT64_MAX}, std::vector<std::uint64_t>{0x8000, 0x8000},
            std::vector<std::uint64_t>(17, 0x8000)}) {
        options.diagnostic_join_related_addresses = addresses;
        EXPECT_FALSE(devirt::recover_guest_cfg(handler, image, 0x1000, devirt::ByteStore(&image), options));
    }
    options.diagnostic_join_address.reset();
    options.diagnostic_join_related_addresses = {0x8000};
    EXPECT_FALSE(devirt::recover_guest_cfg(handler, image, 0x1000, devirt::ByteStore(&image), options));
    EXPECT_EQ(calls, 0u);
}

TEST(DevirtJoinDiagnostics, RelatedWordsAreOriginalSnapshotsDespiteWideningOrder) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto run = [&](bool related) {
        devirt::ByteStore left;
        (void)left.semantic_value(0xa000, 8);
        auto right = left;
        left.write(0x8000, 8, 0); right.write(0x8000, 8, 1);
        left.write(0x9000, 8, 0); right.write(0x9000, 8, 1);
        devirt::ByteStoreJoinWatch watch;
        watch.address = 0x9000;
        if (related) watch.related_addresses = {0x8000, 0xa000};
        unsigned calls = 0;
        watch.observe = [&](const auto &event) {
            ++calls;
            EXPECT_FALSE(left.read(0x8000, 8)); // this earlier word has already widened
            if (!related) { EXPECT_TRUE(event.related_words.empty()); return; }
            ASSERT_EQ(event.related_words.size(), 2u);
            const auto &earlier = event.related_words[0];
            EXPECT_EQ(earlier.address, 0x8000);
            EXPECT_TRUE(earlier.left.isConstant()); EXPECT_TRUE(earlier.right.isConstant());
            EXPECT_EQ(earlier.left_bytes[0].value, 0u); EXPECT_EQ(earlier.right_bytes[0].value, 1u);
            EXPECT_EQ(earlier.left_bytes[0].known_zero, 255u);
            EXPECT_EQ(earlier.right_bytes[0].known_one, 1u);
            EXPECT_TRUE(earlier.left_joined_values.empty());
            const auto &symbolic = event.related_words[1];
            EXPECT_EQ(symbolic.address, 0xa000);
            ASSERT_TRUE(symbolic.left_bytes[0].expression);
            ASSERT_TRUE(symbolic.right_bytes[0].expression);
            EXPECT_EQ(symbolic.left_bytes[0].expression.json(), symbolic.right_bytes[0].expression.json());
            for (unsigned i = 0; i < 8; ++i) {
                EXPECT_EQ(symbolic.left_bytes[i].offset, i * 8);
                EXPECT_FALSE(symbolic.left_bytes[i].value);
            }
        };
        EXPECT_TRUE(left.widen_with(right, &watch));
        EXPECT_EQ(calls, 1u);
        auto later = llvm::json::parse(left.semantic_value(0xb000, 8).json());
        EXPECT_TRUE(static_cast<bool>(later));
        return static_cast<std::uint32_t>(later->getAsObject()->getInteger("root").value());
    };
    EXPECT_EQ(run(false), run(true)); // no diagnostic nodes in the symbolic arena
}

TEST(DevirtJoinDiagnostics, DirectRelatedWordCaptureHasFixedTraversalAndOutputBounds) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    devirt::ByteStore left, right;
    left.write(0x9000, 8, 0); right.write(0x9000, 8, 1);
    devirt::ByteStoreJoinWatch watch;
    watch.address = 0x9000;
    for (unsigned i = 0; i < 17; ++i) watch.related_addresses.push_back(0xa000 + i * 8);
    unsigned calls = 0;
    watch.observe = [&](const auto &event) {
        ++calls;
        EXPECT_EQ(event.related_words.size(), 16u);
        EXPECT_TRUE(event.related_words_truncated);
        for (const auto &word : event.related_words)
            for (const auto &byte : word.left_bytes) {
                EXPECT_FALSE(byte.value); EXPECT_FALSE(byte.expression);
                EXPECT_EQ(byte.known_zero, 0u); EXPECT_EQ(byte.known_one, 0u);
            }
    };
    EXPECT_TRUE(left.widen_with(right, &watch));
    EXPECT_EQ(calls, 1u);
}
