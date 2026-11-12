#pragma once

// Program-wide function discovery: a worklist over function entries that
// starts from the image's seeds, follows direct calls and tail jumps,
// resolves jump tables (re-discovering functions with the new block
// entries), adds code pointers found in relocated data, and infers
// noreturn functions.

#include "taroo/core/error.hpp"
#include "taroo/discover/exceptions.hpp"
#include "taroo/discover/jump_tables.hpp"
#include "taroo/image/image.hpp"
#include "taroo/sem/lifter.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace taroo::discover {

// Why an address is believed to start a function, beyond image seeds.
enum class FoundBy : std::uint32_t {
    Seed = 1u << 0,        // image seed (see FunctionInfo::seed_sources)
    Call = 1u << 1,        // target of a direct call
    TailJump = 1u << 2,    // direct jump out of another function
    CodePointer = 1u << 3, // relocated pointer slot into executable memory
    CodeReference = 1u << 4, // a constant in lifted code (lea of a function)
    ExceptionHandler = 1u << 5, // filter / termination handler / funclet from unwind data
};

struct FunctionInfo {
    std::uint64_t entry = 0;
    std::uint32_t found_by = 0;     // FoundBy bits
    std::uint32_t seed_sources = 0; // image::SeedSource bits
    std::optional<sem::Function> cfg;
    std::string error; // when discovery failed
    JumpTargets jump_tables;
    std::set<std::uint64_t> callees;      // direct call targets
    // Calls through an import slot (`call [__imp_X]`): call site → slot.
    std::map<std::uint64_t, std::uint64_t> import_calls;
    std::set<std::uint64_t> tail_targets; // direct jumps out of the function
    JumpTargets pointer_tail_calls;       // jumps through code-pointer tables
    std::map<std::uint64_t, std::uint64_t> import_tail_calls; // jump site → import slot
    std::vector<std::uint64_t> unresolved_indirect_jumps; // jump instruction addresses
    // The jump-table targets agree with a re-derivation on the final CFG
    // (false: the closure check gave up after a few rediscoveries).
    bool closure_stable = true;
    // Handlers the function's unwind data names; the in_function() ones are
    // additional block entries of its CFG.
    std::vector<ExceptionHandler> handlers;
    bool noreturn = false;
    // Discovery was bounded to [entry, scope_end) because the unbounded CFG
    // ran into another function.
    std::optional<std::uint64_t> scope_end;

    bool ok() const { return cfg.has_value(); }
};

struct DiscoveryOptions {
    // Which image seeds to start from (image::SeedSource bits). Dropping
    // Symbol / ExceptionTable simulates a stripped binary.
    std::uint32_t seed_sources = ~0u;
    bool follow_calls = true;
    bool follow_tail_jumps = true;
    bool code_pointers = true;
    bool code_references = true; // constants in code that address executable memory
    bool resolve_jump_tables = true;
    // Handlers from unwind data (see exception_handlers): handler functions
    // as seeds, in-function handlers as additional block entries.
    bool exception_handlers = true;
    std::size_t max_functions = 100000;
    unsigned threads = 0; // CFG recovery threads (0: one per hardware thread)
    JumpTableOptions jump_tables;
};

class Program {
public:
    const image::BinaryImage &image() const noexcept { return *image_; }
    const std::map<std::uint64_t, FunctionInfo> &functions() const noexcept { return functions_; }
    const FunctionInfo *function(std::uint64_t entry) const;
    // The function whose blocks contain `address`, if any.
    const FunctionInfo *containing(std::uint64_t address) const;
    std::set<std::uint64_t> callers(std::uint64_t entry) const;

private:
    friend Result<Program> discover_program(const image::BinaryImage &, const DiscoveryOptions &);
    const image::BinaryImage *image_ = nullptr;
    std::map<std::uint64_t, FunctionInfo> functions_;
    // Block start → function entry, for containing().
    std::map<std::uint64_t, std::pair<std::uint64_t, std::uint64_t>> block_ranges_;
};

Result<Program> discover_program(const image::BinaryImage &image,
                                 const DiscoveryOptions &options = {});

// Names of imported functions that never return (exit, abort, ...).
bool is_noreturn_import(std::string_view name) noexcept;

} // namespace taroo::discover
