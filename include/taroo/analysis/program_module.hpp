#pragma once

// A discovered program lifted into one LLVM module: every function that
// lifted becomes sub_<entry>; calls to import stubs and indirect calls
// through import slots (PE IAT, ELF GOT) become calls to `import.<name>`
// declarations; resolved jump tables become switches.

#include "taroo/core/error.hpp"
#include "taroo/discover/program.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace llvm {
class LLVMContext;
class Module;
} // namespace llvm

namespace taroo::analysis {

struct ProgramLiftOptions {
    bool optimize = true;      // LLVM -O2
    bool abi_flags_dead = true; // lift::FunctionOptions::abi_flags_dead
    // Emit the analysis markers analyze() needs (lift::FunctionOptions::mark_returns)
    // and keep functions from being inlined into each other.
    bool analysis_markers = false;
    // Promote private stack frames to locals (analysis::promote_stack).
    bool promote_stack = false;
    // Define __taroo_call_indirect as a dispatcher over the lifted functions
    // and route unresolved indirect jumps through it.
    bool dispatcher = true;
    // Tick the runtime's block budget at every block (bounded execution for
    // testing: lift::FunctionOptions::block_budget).
    bool block_budget = false;
};

struct ProgramModule {
    std::unique_ptr<llvm::Module> module;
    std::size_t lifted = 0;
    std::size_t stack_promoted = 0; // functions whose frame became locals
    std::vector<std::pair<std::uint64_t, std::string>> failed; // entry, reason
};

// "import.ExitProcess"
std::string import_function_name(std::string_view import_name);

Result<ProgramModule> lift_program(llvm::LLVMContext &context, const discover::Program &program,
                                   const ProgramLiftOptions &options = {});

// Defines `__taroo_call_indirect(state, mem, target)` in `module`: a switch
// over every lifted function's entry that tail-calls it; other targets go to
// the runtime's __taroo_unresolved. Returns the number of cases.
std::size_t emit_dispatcher(llvm::Module &module, const discover::Program &program);

// Rewrites `__taroo_call_indirect(state, mem, read_64(mem, <slot>))` where
// <slot> is an import slot or a relocated code pointer into a direct call.
// Returns the number of calls rewritten.
std::size_t resolve_indirect_calls(llvm::Module &module, const image::BinaryImage &image);

} // namespace taroo::analysis
