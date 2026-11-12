#pragma once

// Differential testing of the clean IR (analysis::lift_clean) against the
// state-passing lift of the same functions (itself checked against
// archsem's reference machine by difftest): each candidate is JIT-compiled
// both ways and called with the same random arguments; the results must
// agree. Candidates are conforming, non-variadic functions with integer or
// FP parameters that call no import and make no indirect call (also
// through their callees). A call that faults on either side (an argument
// used as an address) is skipped when both fault.

#include "taroo/analysis/facts.hpp"
#include "taroo/core/error.hpp"
#include "taroo/discover/program.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace taroo::testing {

struct CleanDiffOptions {
    std::uint64_t seed = 1;
    std::size_t runs = 4; // argument sets per function
    std::size_t max_functions = 500;
};

struct CleanDiffReport {
    std::size_t candidates = 0;
    std::size_t compared = 0; // function x argument-set runs
    std::size_t passed = 0;
    std::size_t failed = 0;
    std::map<std::string, std::size_t> skipped; // reason -> count
    std::vector<std::string> failures;
};

Result<CleanDiffReport> run_clean_difftest(const discover::Program &program, const analysis::ProgramFacts &facts,
                                           const CleanDiffOptions &options = {});

std::string format_report(const CleanDiffReport &report);

} // namespace taroo::testing
