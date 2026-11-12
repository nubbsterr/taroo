#pragma once
#include "taroo/devirt/guest_cfg.hpp"

namespace taroo::devirt {
struct BlockOutcome {
    EvalStop stop = EvalStop::Budget;
    std::optional<std::uint64_t> next;
    std::optional<BytecodeDispatch> dispatch;
    std::optional<std::size_t> target_block;
    std::vector<SemanticExpression> guards; // conjunction, all must hold
    std::vector<SemanticWrite> effects; // final values of the bytes written
    std::vector<SemanticMemoryAccess> memory_accesses; // actual ordered accesses
    bool memory_trace_complete = false;
    std::vector<std::string> gaps;
    bool exact = false;
    std::string fault; // EvalStop::Fault: its architectural name
    SemanticExpression fault_divisor_zero; // "#DE": the divisor was zero
};
struct BlockSemantics {
    std::vector<BlockOutcome> outcomes;
    std::map<std::uint64_t, std::uint8_t> entry_constants;
    std::uint64_t evaluations = 0;
    bool complete = false;
};
struct BlockSemanticOptions {
    EvalOptions eval;
    bool capture_memory_effects = false;
    std::uint64_t max_evaluations = 30000;
    std::size_t max_paths = 64;
    // Entry finite domains retain full membership guards; range 1..256.
    unsigned finite_word_values = 16;
    // A fault is a complete terminal outcome (see GuestRecoveryOptions).
    bool fault_exits = false;
};
// Recover local transfer functions under the supplied entry-state constants
// and bit facts. Bounded finite word domains become explicit outcome guards.
// Unknown entry words become independent local inputs. If that
// abstraction loses required VM correlations, recovery is explicitly partial.
Result<BlockSemantics> recover_block_semantics(const HandlerEvaluator &evaluate_handler,
    const image::BinaryImage &image, std::span<const std::uint64_t> handlers,
    ByteStore entry, const BlockSemanticOptions &options = {});
// Legacy self-contained v1 is the default. Shared mode emits v2 with a
// row-local expression_table of complete v1 DAGs and ref.v1/index values.
std::string block_semantics_json(const BlockSemantics &semantics, bool shared_expressions = false);
void write_block_semantics_json(const BlockSemantics &semantics, llvm::json::OStream &json,
                               bool shared_expressions = false);
} // namespace taroo::devirt
