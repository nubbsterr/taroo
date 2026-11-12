#pragma once

// Mixed boolean-arithmetic (MBA) simplification of LLVM IR, backed by
// bitwright's verified bit-vector simplifier. Each integer SSA value is
// lowered to a bit-vector expression over opaque leaves (arguments, loads,
// calls, phis, unsupported ops), simplified with the deobfuscate engine,
// and rewritten in place when the result is a smaller expression. Every
// rewrite preserves the value at every input, so this is always sound.
// Integer min/max intrinsics and equal-input funnel shifts (rotations) are
// modeled, and wide integer constants retain every bit of their value.
//
// It folds the additive MBA identities obfuscators emit —
// (a ^ b) + 2*(a & b) => a + b, (a | b) - (a & b) => a ^ b, ... — that
// LLVM's InstCombine leaves untouched. Without bitwright it is a no-op.

#include "taroo/core/error.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace llvm {
class Function;
class Module;
} // namespace llvm

namespace taroo::analysis {

struct MbaOptions {
    // Only rewrite when the simplified expression has at least this many
    // fewer distinct nodes than the original (avoids churn on a tie).
    unsigned min_savings = 1;
    // Skip values wider than this (bitwright handles up to 512 bits, but
    // very wide vectors-as-integers are rarely obfuscation).
    unsigned max_bits = 128;
};

// Simplifies every function of `module`. Returns the number of values
// rewritten, or an error if bitwright reports one.
Result<std::size_t> simplify_mba(llvm::Module &module, const MbaOptions &options = {});
Result<std::size_t> simplify_mba(llvm::Function &function, const MbaOptions &options = {});

// Recognize a pure 64-bit xor/and carry-propagation loop and replace its
// escaping result with modular addition. Reject memory, side effects and
// escaped intermediate state; termination is bounded by64 iterations.
std::size_t simplify_carry_loops(llvm::Function &function);

struct PredicateProof {
    std::string function;
    std::string before;
    std::string after;
};

// Bounded synthesis of small single-input predicates. Each replacement is
// proved equivalent for all bit-vector inputs, without source/path assumptions.
Result<std::vector<PredicateProof>> simplify_predicates(llvm::Module &module);

} // namespace taroo::analysis
