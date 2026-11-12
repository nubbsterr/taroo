#include "taroo/devirt/block_semantics.hpp"
#include "taroo/image/loader.hpp"
#include <llvm/Support/JSON.h>
#include <gtest/gtest.h>
#include <stdexcept>

using namespace taroo;

namespace {
devirt::ByteStore sparse_word(unsigned count, unsigned limit,
                              std::vector<std::uint64_t> *last_domain = nullptr,
                              bool *last_loss = nullptr) {
    devirt::ByteStore left;
    (void)left.semantic_value(0xa000, 8); // share an arena across all predecessors
    left.write(0x9000, 8, 0x1000);
    devirt::ByteStoreJoinWatch watch;
    watch.address = 0x9000;
    watch.observe = [&](const auto &event) {
        if (last_domain) *last_domain = event.result_values;
        if (last_loss) *last_loss = event.finite_domain_dropped;
    };
    for (unsigned i = 1; i < count; ++i) {
        auto right = left;
        right.write(0x9000, 8, 0x1000 + i * 3);
        EXPECT_TRUE(left.widen_with(right, &watch, nullptr, limit));
    }
    return left;
}

Result<llvm::APInt> at_value(const devirt::SemanticExpression &expression, std::uint64_t value) {
    std::map<std::uint64_t, llvm::APInt> inputs;
    for (const auto &input : expression.inputs()) {
        EXPECT_EQ(input.address, 0x9000u);
        EXPECT_FALSE(input.opaque);
        inputs.emplace(input.id, llvm::APInt(input.width, value));
    }
    return expression.evaluate(inputs);
}
}

TEST(DevirtFiniteWordLimit, LargerSparseDomainRetainsEveryValueAndExplicitlyRejectsHoles) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    std::vector<std::uint64_t> domain;
    bool loss = false;
    auto memory = sparse_word(32, 32, &domain, &loss);
    ASSERT_EQ(domain.size(), 32u);
    EXPECT_FALSE(loss);
    for (unsigned i = 0; i < 32; ++i) EXPECT_EQ(domain[i], 0x1000 + 3 * i);
    const auto guards = memory.begin_semantic_block(true, 32);
    ASSERT_EQ(guards.size(), 1u);
    const auto value = memory.semantic_value(0x9000, 8);
    EXPECT_TRUE(value.exact()); EXPECT_TRUE(guards.front().exact());
    for (unsigned offset = 0; offset < 128; ++offset) {
        auto member = at_value(guards.front(), 0x1000 + offset);
        ASSERT_TRUE(member);
        const bool expected = offset <= 93 && offset % 3 == 0;
        EXPECT_EQ(member->getBoolValue(), expected) << offset;
        if (expected) {
            auto selected = at_value(value, 0x1000 + offset);
            ASSERT_TRUE(selected);
            EXPECT_EQ(selected->getZExtValue(), 0x1000 + offset);
        }
    }
}

TEST(DevirtFiniteWordLimit, DefaultAndNonPowerOfTwoOverflowNeverKeepTruncatedDomains) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    std::vector<std::uint64_t> domain;
    bool loss = false;
    auto sixteen = sparse_word(17, 16, &domain, &loss);
    EXPECT_TRUE(loss); EXPECT_TRUE(domain.empty());
    EXPECT_TRUE(sixteen.begin_semantic_block(true).empty());
    auto thirty_one = sparse_word(32, 31, &domain, &loss);
    EXPECT_TRUE(loss); EXPECT_TRUE(domain.empty());
    EXPECT_TRUE(thirty_one.begin_semantic_block(true, 31).empty());
    // A larger stored domain cannot be silently truncated during rebasing.
    auto thirty_two = sparse_word(32, 32);
    EXPECT_TRUE(thirty_two.begin_semantic_block(true, 31).empty());
}

TEST(DevirtFiniteWordLimit, MaskEnumerationUsesWholeDomainSize) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto run = [&](unsigned limit) {
        devirt::ByteStore left;
        (void)left.semantic_value(0xa000, 8);
        left.write(0x9000, 8, 0);
        auto right = left;
        llvm::KnownBits bits(64);
        bits.Zero = llvm::APInt(64, ~31ull);
        right.write_bits(0x9000, bits);
        std::vector<std::uint64_t> domain;
        devirt::ByteStoreJoinWatch watch;
        watch.address = 0x9000;
        watch.observe = [&](const auto &event) { domain = event.result_values; };
        EXPECT_TRUE(left.widen_with(right, &watch, nullptr, limit));
        return domain;
    };
    EXPECT_TRUE(run(16).empty());
    EXPECT_TRUE(run(31).empty());
    const auto domain = run(32);
    ASSERT_EQ(domain.size(), 32u);
    for (unsigned i = 0; i < 32; ++i) EXPECT_EQ(domain[i], i);
}

TEST(DevirtFiniteWordLimit, RecoveryAndSemanticOptionsCarryTheBudgetAndRejectInvalidValues) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto image = image::load_raw(std::vector<std::uint8_t>(0x2000), Arch::X86_64, 0x1000);
    auto recover = [&](unsigned limit, unsigned count = 17) {
        devirt::GuestRecoveryOptions options;
        options.finite_word_values = limit;
        options.diagnostic_join_address = 0x9000;
        options.diagnostic_join_related_addresses = {0x9000};
        return devirt::recover_guest_cfg([count](auto at, auto &memory, const auto &eval) -> Result<devirt::EvalResult> {
            devirt::EvalResult result;
            if (at == 0x1000) {
                if (eval.indexed_choices.empty()) {
                    result.stop = devirt::EvalStop::DataBranch;
                    for (unsigned i = 0; i < count; ++i) result.read_choices.push_back(i);
                } else {
                    // Unmapped values must not form different pointer-context
                    // partitions; all seventeen predecessors really join.
                    memory.write(0x9000, 8, 0x8000 + eval.indexed_choices.front() * 3);
                    result.stop = devirt::EvalStop::Dispatch; result.next = 0x1100;
                }
            } else result.stop = devirt::EvalStop::Returned;
            return result;
        }, image, 0x1000, devirt::ByteStore(&image), options);
    };
    auto default_cfg = recover(16), larger_cfg = recover(32);
    ASSERT_TRUE(default_cfg); ASSERT_TRUE(larger_cfg);
    EXPECT_TRUE(default_cfg->exploration_complete); EXPECT_TRUE(larger_cfg->exploration_complete);
    auto old_join = llvm::json::parse(default_cfg->join_diagnostics.back());
    auto new_join = llvm::json::parse(larger_cfg->join_diagnostics.back());
    ASSERT_TRUE(static_cast<bool>(old_join)); ASSERT_TRUE(static_cast<bool>(new_join));
    EXPECT_EQ(old_join->getAsObject()->getBoolean("finite_domain_dropped"), true);
    // Diagnostics retain their independent sixteen-value display bound.
    EXPECT_EQ(new_join->getAsObject()->getBoolean("finite_domain_dropped"), false);
    const auto *result = new_join->getAsObject()->getObject("result");
    ASSERT_NE(result, nullptr);
    EXPECT_EQ(result->getArray("joined_values")->size(), 16u);
    EXPECT_EQ(result->getInteger("joined_values_count"), 17);
    EXPECT_EQ(result->getBoolean("joined_values_truncated"), true);
    const auto *right = new_join->getAsObject()->getObject("right");
    ASSERT_NE(right, nullptr);
    EXPECT_EQ(right->getInteger("finite_count"), 1);
    EXPECT_EQ(right->getBoolean("finite_truncated"), false);
    EXPECT_EQ(right->getInteger("normalized_finite_count"), 1);
    EXPECT_EQ(right->getBoolean("normalized_finite_truncated"), false);
    if (right->getBoolean("raw_finite_evaluated") == false)
        EXPECT_EQ(right->get("raw_finite_count")->kind(), llvm::json::Value::Null);
    auto eighteen_cfg = recover(32, 18);
    ASSERT_TRUE(eighteen_cfg);
    auto eighteen_join = llvm::json::parse(eighteen_cfg->join_diagnostics.back());
    ASSERT_TRUE(static_cast<bool>(eighteen_join));
    const auto *left = eighteen_join->getAsObject()->getObject("left");
    EXPECT_EQ(left->getArray("finite")->size(), 16u);
    EXPECT_EQ(left->getInteger("finite_count"), 17);
    EXPECT_EQ(left->getBoolean("finite_truncated"), true);
    EXPECT_EQ(left->getInteger("stored_finite_count"), 17);
    EXPECT_EQ(left->getArray("stored_finite")->size(), 16u);
    EXPECT_EQ(left->getBoolean("stored_finite_truncated"), true);
    EXPECT_TRUE(left->getString("finite_basis") == "stored_word_domain" ||
                left->getString("finite_basis") == "stored_word_domain_intersection");
    // Equivalent simplification need not preserve the structural certificate;
    // unavailable bounds stay null rather than inventing a displayed count.
    if (left->getArray("normalized_finite")) {
        EXPECT_GE(left->getInteger("normalized_finite_count").value(), 17);
        EXPECT_EQ(left->getBoolean("normalized_finite_truncated"), true);
    } else EXPECT_EQ(left->get("normalized_finite_count")->kind(), llvm::json::Value::Null);
    const auto *related = eighteen_join->getAsObject()->getArray("related_words")->front().getAsObject();
    const auto *related_left = related->getObject("left");
    EXPECT_EQ(related_left->getArray("joined_values")->size(), 16u);
    EXPECT_EQ(related_left->getInteger("joined_values_count"), 17);
    EXPECT_EQ(related_left->getBoolean("joined_values_truncated"), true);

    const std::array<std::uint64_t, 1> handlers{0x1000};
    auto handler = [](auto, auto &, const auto &) -> Result<devirt::EvalResult> {
        devirt::EvalResult result; result.stop = devirt::EvalStop::Returned; return result;
    };
    devirt::BlockSemanticOptions semantic;
    auto finite = sparse_word(32, 32);
    auto old_semantics = devirt::recover_block_semantics(handler, image, handlers, finite, semantic);
    semantic.finite_word_values = 32;
    auto new_semantics = devirt::recover_block_semantics(handler, image, handlers, finite, semantic);
    ASSERT_TRUE(old_semantics); ASSERT_TRUE(new_semantics);
    ASSERT_EQ(old_semantics->outcomes.size(), 1u); ASSERT_EQ(new_semantics->outcomes.size(), 1u);
    EXPECT_TRUE(old_semantics->outcomes.front().guards.empty());
    EXPECT_EQ(new_semantics->outcomes.front().guards.size(), 1u);
    for (unsigned invalid : {0u, 257u}) {
        auto cfg = recover(invalid);
        ASSERT_FALSE(cfg); EXPECT_EQ(cfg.error().code, ErrorCode::InvalidArgument);
        semantic.finite_word_values = invalid;
        auto rejected = devirt::recover_block_semantics(handler, image, handlers, finite, semantic);
        ASSERT_FALSE(rejected); EXPECT_EQ(rejected.error().code, ErrorCode::InvalidArgument);
        EXPECT_THROW(finite.widen_with(finite, nullptr, nullptr, invalid), std::invalid_argument);
        EXPECT_THROW(finite.begin_semantic_block(true, invalid), std::invalid_argument);
    }
}

// A guest loop's counter gains nothing from a finite union but another
// unrolled iteration. On a back edge (given a pointer predicate) data words
// widen to bit facts at the data limit; pointer-like values keep the full
// finite union, as on any acyclic merge.
TEST(DevirtFiniteWordLimit, LoopBackEdgesWidenDataButKeepPointerAlternatives) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    const std::function<bool(std::uint64_t)> pointer_like = [](std::uint64_t value) {
        return value >= 0x1000 && value < 0x3000;
    };
    auto domain_after = [&](std::uint64_t base, bool back_edge) {
        devirt::ByteStore left;
        (void)left.semantic_value(0xa000, 8);
        left.write(0x9000, 8, base);
        std::vector<std::uint64_t> domain;
        devirt::ByteStoreJoinWatch watch;
        watch.address = 0x9000;
        watch.observe = [&](const auto &event) { domain = event.result_values; };
        for (unsigned i = 1; i < 4; ++i) {
            auto right = left;
            right.write(0x9000, 8, base + i * 0x40);
            (void)left.widen_with(right, &watch, nullptr, 16, back_edge ? &pointer_like : nullptr, 1);
        }
        return std::pair{domain, left.read(0x9000, 8)};
    };
    // Data on a back edge: no union is kept, only bit facts.
    auto [data, data_value] = domain_after(0x100000, true);
    EXPECT_TRUE(data.empty());
    EXPECT_FALSE(data_value);
    // The same data on an acyclic merge keeps all four alternatives.
    auto [merge, merge_value] = domain_after(0x100000, false);
    EXPECT_EQ(merge.size(), 4u);
    // Pointer-like values keep their union on a back edge too.
    auto [pointers, pointer_value] = domain_after(0x1000, true);
    EXPECT_EQ(pointers, (std::vector<std::uint64_t>{0x1000, 0x1040, 0x1080, 0x10c0}));
    devirt::ByteStore store;
    EXPECT_THROW(store.widen_with(store, nullptr, nullptr, 16, &pointer_like, 0), std::invalid_argument);
    EXPECT_THROW(store.widen_with(store, nullptr, nullptr, 4, &pointer_like, 5), std::invalid_argument);
}

// The guest CFG applies the cap on a self loop and still converges.
TEST(DevirtFiniteWordLimit, GuestLoopWithTheCapConverges) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto image = image::load_raw(std::vector<std::uint8_t>(0x2000), Arch::X86_64, 0x1000);
    devirt::GuestRecoveryOptions options;
    options.max_evaluations = 200;
    devirt::ByteStore entry(&image);
    entry.write(0x9000, 8, 0x100000);
    auto cfg = devirt::recover_guest_cfg([](auto, auto &memory, const auto &) -> Result<devirt::EvalResult> {
        if (auto value = memory.read(0x9000, 8)) memory.write(0x9000, 8, *value + 1);
        else memory.forget(0x9000, 8, "incremented unknown counter");
        devirt::EvalResult result;
        result.stop = devirt::EvalStop::Dispatch;
        result.next = 0x1000; // the loop's own head
        return result;
    }, image, 0x1000, std::move(entry), options);
    ASSERT_TRUE(cfg);
    EXPECT_TRUE(cfg->exploration_complete);
    EXPECT_LE(cfg->evaluations, 4u);
}
