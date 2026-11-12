#include "taroo/devirt/guest_cfg.hpp"
#include "taroo/devirt/lift.hpp"
#include "taroo/image/loader.hpp"
#include <llvm/AsmParser/Parser.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/SourceMgr.h>
#include <gtest/gtest.h>
#include <format>
#include <set>

using namespace taroo;

namespace {
Result<devirt::EvalResult> run_diagnostic_ir(std::string_view body, devirt::ByteStore &memory,
                                          const devirt::EvalOptions &options) {
    llvm::LLVMContext context;
    lift::StateLayout layout(context, arch::RegisterFile::get(Arch::X86_64));
    llvm::SMDiagnostic diagnostic;
    auto module = llvm::parseAssemblyString(std::format(R"(
        declare i64 @__taroo_read_64(ptr, i64)
        declare void @__taroo_write_64(ptr, i64, i64)
        define i64 @region(ptr %state, ptr %mem) {{ {} }}
    )", body), diagnostic, context);
    if (!module || llvm::verifyModule(*module))
        return make_error(ErrorCode::Internal, "invalid failure-diagnostic IR");
    return devirt::evaluate(*module->getFunction("region"), layout, memory, options);
}
devirt::EvalResult diagnostic_transfer(std::uint64_t target) {
    devirt::EvalResult result;
    result.stop = devirt::EvalStop::Dispatch;
    result.next = target;
    return result;
}
}

TEST(DevirtFailureDiagnostics, UnalignedOperandIdentityAndDefaultRecoveryArePreserved) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto image = image::load_raw(std::vector<std::uint8_t>(0x2000), Arch::X86_64, 0x1000);
    auto recover = [&](bool diagnostics, std::uint64_t &later_input_id) {
        devirt::ByteStore initial(&image);
        initial.write(0x9000, 6, 0xaaaaaaaaaaaaull);
        initial.write(0x900e, 2, 0xbbbb);
        initial.forget(0xa000, 8, "guest CFG join");
        devirt::GuestRecoveryOptions options;
        options.eval.seed_return_address = false;
        options.capture_failure_diagnostics = diagnostics;
        return devirt::recover_guest_cfg([&](auto at, auto &memory, const auto &eval)
            -> Result<devirt::EvalResult> {
            if (at == 0x1000) {
                if (eval.indexed_choices.empty()) {
                    devirt::EvalResult fork;
                    fork.stop = devirt::EvalStop::DataBranch;
                    fork.read_choices = {0, 1};
                    return fork;
                }
                return run_diagnostic_ir(std::format(R"(
                    %input = call i64 @__taroo_read_64(ptr %mem, i64 40960)
                    %pointer = and i64 %input, -8
                    call void @__taroo_write_64(ptr %mem, i64 36870, i64 %pointer)
                    ret i64 {}
                )", eval.indexed_choices.front() ? 0x1020 : 0x1010), memory, eval);
            }
            if (at == 0x1010) return run_diagnostic_ir(R"(
                %pointer = call i64 @__taroo_read_64(ptr %mem, i64 36870)
                %value = call i64 @__taroo_read_64(ptr %mem, i64 %pointer)
                ret i64 123
            )", memory, eval);
            // A later evaluation allocates a fresh node in the shared arena.
            // Its ID detects any extra symbolic allocation by the inspector.
            auto node = llvm::json::parse(memory.semantic_value(0xb000, 8).json());
            if (!node) return make_error(ErrorCode::Internal, "invalid later-input JSON");
            later_input_id = node->getAsObject()->getInteger("root").value();
            devirt::EvalResult returned;
            returned.stop = devirt::EvalStop::Returned;
            return returned;
        }, image, 0x1000, std::move(initial), options);
    };
    std::uint64_t plain_input = 0, diagnostic_input = 0;
    auto plain = recover(false, plain_input);
    auto observed = recover(true, diagnostic_input);
    ASSERT_TRUE(plain);
    ASSERT_TRUE(observed);
    // Bitwright Expr::to_bits encodes the context tag in the upper 32 bits
    // and the arena-local node index in the lower 32 (expr/mod.rs). These
    // independent recovery runs intentionally own different contexts. Compare
    // the later allocation index so any inspector-created nodes still fail.
    EXPECT_EQ(static_cast<std::uint32_t>(plain_input), static_cast<std::uint32_t>(diagnostic_input));
    EXPECT_FALSE(observed->exploration_complete);
    EXPECT_EQ(plain->unresolved, observed->unresolved);
    EXPECT_EQ(plain->evaluations, observed->evaluations);
    EXPECT_EQ(plain->widened_states, observed->widened_states);
    EXPECT_TRUE(plain->failure_diagnostics.empty());
    EXPECT_EQ(devirt::guest_cfg_json(*plain).find("failure_diagnostics"), std::string::npos);
    ASSERT_EQ(observed->failure_diagnostics.size(), 1u);
    auto document = llvm::json::parse(observed->failure_diagnostics.front());
    ASSERT_TRUE(static_cast<bool>(document));
    const auto *record = document->getAsObject();
    ASSERT_NE(record, nullptr);
    EXPECT_EQ(record->getString("handler"), "0x1010");
    EXPECT_EQ(record->getInteger("instruction"), 1);
    EXPECT_EQ(record->getInteger("partition"), 1);
    EXPECT_EQ(record->getInteger("epoch"), 1);
    EXPECT_EQ(record->getBoolean("dag_truncated"), false);
    const auto *root = record->getObject("unresolved_address");
    ASSERT_NE(root, nullptr);
    const auto *nodes = record->getArray("nodes");
    ASSERT_NE(nodes, nullptr);
    ASSERT_FALSE(nodes->empty());
    EXPECT_EQ(nodes->front().getAsObject()->getInteger("id"), root->getInteger("id"));
    bool located_input = false;
    for (const auto &node : *nodes)
        located_input |= node.getAsObject()->getString("address") == "0xa000";
    EXPECT_TRUE(located_input);
    const auto *bytes = record->getObject("failure_memory")->getArray("bytes");
    ASSERT_NE(bytes, nullptr);
    std::set<std::int64_t> pointer_ids;
    std::set<std::int64_t> offsets;
    unsigned pointer_bytes = 0;
    for (const auto &byte : *bytes) {
        const auto *object = byte.getAsObject();
        const auto address = object->getString("address").value();
        if (address < "0x9006" || address > "0x900d") continue;
        ++pointer_bytes;
        const auto *expression = object->getObject("expression");
        ASSERT_NE(expression, nullptr);
        pointer_ids.insert(expression->getInteger("id").value());
        offsets.insert(object->getInteger("offset").value());
        if (address == "0x9006") EXPECT_EQ(object->getInteger("known_zero"), 7);
    }
    EXPECT_EQ(pointer_bytes, 8u);
    EXPECT_EQ(pointer_ids.size(), 1u);
    EXPECT_EQ(offsets, (std::set<std::int64_t>{0, 8, 16, 24, 32, 40, 48, 56}));
    auto exported = llvm::json::parse(devirt::guest_cfg_json(*observed));
    ASSERT_TRUE(static_cast<bool>(exported));
    ASSERT_EQ(exported->getAsObject()->getArray("failure_diagnostics")->size(), 1u);
    observed->failure_diagnostics.clear();
    observed->failure_diagnostics_enabled = false;
    EXPECT_EQ(devirt::guest_cfg_json(*observed), devirt::guest_cfg_json(*plain));
}

TEST(DevirtFailureDiagnostics, RecordOperandAndTextCapsDoNotDiscardFailures) {
    auto image = image::load_raw(std::vector<std::uint8_t>(0x2000), Arch::X86_64, 0x1000);
    devirt::GuestRecoveryOptions options;
    options.eval.seed_return_address = false;
    options.capture_failure_diagnostics = true;
    auto cfg = devirt::recover_guest_cfg([](auto at, auto &, const auto &eval)
        -> Result<devirt::EvalResult> {
        if (at == 0x1000) {
            if (eval.indexed_choices.empty()) {
                devirt::EvalResult fork;
                fork.stop = devirt::EvalStop::DataBranch;
                for (unsigned arm = 0; arm < 20; ++arm) fork.read_choices.push_back(arm);
                return fork;
            }
            return diagnostic_transfer(0x1100 + eval.indexed_choices.front() * 16);
        }
        devirt::EvalResult failure;
        failure.stop = devirt::EvalStop::Unknown;
        failure.detail = std::string(2000, 'x');
        for (unsigned read = 0; read < 20; ++read) failure.reads.emplace_back(0x9006 + read * 128, 64);
        return failure;
    }, image, 0x1000, devirt::ByteStore(&image), options);
    ASSERT_TRUE(cfg);
    EXPECT_FALSE(cfg->exploration_complete);
    EXPECT_EQ(cfg->unresolved.size(), 20u);
    EXPECT_EQ(cfg->failure_diagnostics.size(), 16u);
    EXPECT_TRUE(cfg->failure_diagnostics_truncated);
    for (const auto &text : cfg->failure_diagnostics) {
        EXPECT_LT(text.size(), 512u * 1024);
        auto document = llvm::json::parse(text);
        ASSERT_TRUE(static_cast<bool>(document));
        const auto *record = document->getAsObject();
        EXPECT_EQ(record->getString("detail")->size(), 1024u);
        EXPECT_EQ(record->getBoolean("detail_truncated"), true);
        EXPECT_EQ(record->getBoolean("recent_reads_truncated"), true);
        EXPECT_EQ(record->getBoolean("operand_bytes_truncated"), true);
        EXPECT_EQ(record->getArray("recent_reads")->size(), 16u);
        EXPECT_EQ(record->getObject("entry_memory")->getArray("bytes")->size(), 128u);
        EXPECT_EQ(record->getObject("failure_memory")->getArray("bytes")->size(), 128u);
        // Address sampling starts with the most recent completed operand.
        EXPECT_EQ(record->getObject("failure_memory")->getArray("bytes")->front()
            .getAsObject()->getString("address"), std::format("{:#x}", (0x9006 + 19 * 128) & ~7ull));
    }
}

TEST(DevirtFailureDiagnostics, PathConstraintsReportDisjointZeroAndOneBits) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto image = image::load_raw(std::vector<std::uint8_t>(0x2000), Arch::X86_64, 0x1000);
    devirt::ByteStore initial(&image);
    for (unsigned choice = 0; choice < 4; ++choice) initial.write(0x8000 + choice * 8, 8, choice);
    devirt::GuestRecoveryOptions options;
    options.eval.seed_return_address = false;
    options.eval.fork_indexed_reads = true;
    options.capture_failure_diagnostics = true;
    auto cfg = devirt::recover_guest_cfg([](auto, auto &memory, const auto &eval) {
        return run_diagnostic_ir(R"(
            %input = call i64 @__taroo_read_64(ptr %mem, i64 40960)
            %small = trunc i64 %input to i8
            %index = and i8 %small, 3
            %wide = zext i8 %index to i64
            %offset = shl i64 %wide, 3
            %address = add i64 %offset, 32768
            %table = call i64 @__taroo_read_64(ptr %mem, i64 %address)
            %pointer = and i64 %input, -4
            %value = call i64 @__taroo_read_64(ptr %mem, i64 %pointer)
            ret i64 123
        )", memory, eval);
    }, image, 0x1000, std::move(initial), options);
    ASSERT_TRUE(cfg);
    ASSERT_EQ(cfg->failure_diagnostics.size(), 4u);
    std::set<unsigned> choices;
    for (const auto &text : cfg->failure_diagnostics) {
        auto document = llvm::json::parse(text);
        ASSERT_TRUE(static_cast<bool>(document));
        const auto *record = document->getAsObject();
        const auto *indexed = record->getArray("indexed_choices");
        ASSERT_NE(indexed, nullptr);
        ASSERT_EQ(indexed->size(), 1u);
        const auto choice = static_cast<unsigned>(indexed->front().getAsInteger().value());
        choices.insert(choice);
        bool found_input = false;
        for (const auto &value : *record->getArray("nodes")) {
            const auto *node = value.getAsObject();
            if (node->getString("address") != "0xa000") continue;
            found_input = true;
            EXPECT_EQ(node->getString("path_known_zero"), std::format("{:#x}", 3u & ~choice));
            EXPECT_EQ(node->getString("path_known_one"), std::format("{:#x}", choice));
        }
        EXPECT_TRUE(found_input);
    }
    EXPECT_EQ(choices, (std::set<unsigned>{0, 1, 2, 3}));
}

TEST(DevirtFailureDiagnostics, DeepAddressDagIsBoundedAndRootComesFirst) {
    if (!devirt::symbolic_evaluation_available()) GTEST_SKIP();
    auto image = image::load_raw(std::vector<std::uint8_t>(0x2000), Arch::X86_64, 0x1000);
    std::string body = "%x0 = call i64 @__taroo_read_64(ptr %mem, i64 40960)\n";
    for (unsigned step = 0; step < 180; ++step)
        body += std::format("%m{} = mul i64 %x{}, %x0\n%x{} = xor i64 %m{}, {}\n",
            step, step, step + 1, step, 2 * step + 1);
    body += "%value = call i64 @__taroo_read_64(ptr %mem, i64 %x180)\nret i64 123\n";
    devirt::GuestRecoveryOptions options;
    options.eval.seed_return_address = false;
    options.capture_failure_diagnostics = true;
    auto cfg = devirt::recover_guest_cfg([&](auto, auto &memory, const auto &eval) {
        return run_diagnostic_ir(body, memory, eval);
    }, image, 0x1000, devirt::ByteStore(&image), options);
    ASSERT_TRUE(cfg);
    EXPECT_FALSE(cfg->exploration_complete);
    ASSERT_EQ(cfg->failure_diagnostics.size(), 1u);
    auto document = llvm::json::parse(cfg->failure_diagnostics.front());
    ASSERT_TRUE(static_cast<bool>(document));
    const auto *record = document->getAsObject();
    EXPECT_EQ(record->getBoolean("dag_truncated"), true);
    const auto *nodes = record->getArray("nodes");
    ASSERT_NE(nodes, nullptr);
    EXPECT_EQ(nodes->size(), 256u);
    EXPECT_EQ(nodes->front().getAsObject()->getInteger("id"),
        record->getObject("unresolved_address")->getInteger("id"));
}
