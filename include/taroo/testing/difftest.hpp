#pragma once

// Differential testing of the instruction translator: each lifted
// instruction is JIT-compiled from taroo's LLVM IR and run from a random
// state, and the result is compared with archsem's reference machine
// executing the same fragment from the same state.

#include "taroo/core/arch.hpp"
#include "taroo/core/error.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <span>
#include <string>
#include <vector>

namespace taroo::image {
class BinaryImage;
}

namespace taroo::testing {

struct DiffOptions {
    Arch arch = Arch::X86_64;
    std::uint64_t seed = 1;
    bool optimize = true;       // lift with archsem's optimizer
    std::size_t batch = 256;    // instructions per JIT module
    std::size_t max_failures = 200; // examples kept, one per semantic row
    std::size_t states = 2;     // random initial states per instruction
    // Semantic rows where archsem's reference machine is known to diverge
    // from the architecture (and taroo follows the architecture). Mismatches
    // there are counted under `divergent`, not `failed`.
    //   SMSW: archsem treats CR0's 16-bit view as a register independent of
    //   CR0 (its control-register bank declares no sub-register aliasing).
    std::vector<std::string> known_divergent_rows{"SMSW"};

    // Function mode:
    bool optimize_ir = false;           // run LLVM -O2 over the lifted module
    bool abi_flags_dead = false;        // lift::FunctionOptions::abi_flags_dead
    std::uint64_t block_budget = 2000; // machine's block budget; taroo gets twice this
    bool resolve_jump_tables = true;   // translate resolved tables as switches
};

struct DiffFailure {
    std::string disassembly;
    std::string semantic_row;
    std::vector<std::uint8_t> bytes;
    std::string message;
};

struct DiffReport {
    std::size_t candidates = 0;
    std::size_t lifted = 0;
    std::size_t compared = 0; // instruction x state runs compared
    std::size_t passed = 0;
    std::size_t failed = 0;
    std::size_t divergent = 0; // mismatches in known_divergent_rows
    std::map<std::string, std::size_t> skipped;   // reason -> count
    std::map<std::string, std::size_t> failed_rows; // semantic row -> count
    std::vector<DiffFailure> failures;
};

// Produces the next candidate encoding; returns false when exhausted.
using CandidateSource = std::function<bool(std::vector<std::uint8_t> &bytes)>;

// Random encodings for `arch` (x86: templated random bytes; AArch64: words).
CandidateSource random_candidates(Arch arch, std::uint64_t seed, std::uint64_t count);
// Fixed encodings.
CandidateSource fixed_candidates(std::vector<std::vector<std::uint8_t>> encodings);

Result<DiffReport> run_difftest(const DiffOptions &options, const CandidateSource &source);

// Function mode: discovers each entry in `image`, translates the function
// (calls leave the function, as in archsem's Machine::run(function)), and
// compares whole-function execution from shared random state, with the
// image's contents as memory on both sides.
Result<DiffReport> run_function_difftest(const DiffOptions &options,
                                         const image::BinaryImage &image,
                                         std::span<const std::uint64_t> entries);

// Human-readable summary.
std::string format_report(const DiffReport &report);

} // namespace taroo::testing
