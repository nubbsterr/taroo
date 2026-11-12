#pragma once

// Thin C++23 facade over Architectura's archsem.hpp.
//
// archsem.hpp reports failures with exceptions; this layer converts them to
// taroo::Result so no exception escapes into code that may sit under LLVM
// frames. archsem's view types (Node, Register, FragmentRef, ...) are
// non-owning and cheap, so they are re-exported unchanged.

#include "taroo/core/arch.hpp"
#include "taroo/core/error.hpp"
#include "taroo/image/image.hpp"

#include <archsem.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace taroo::sem {

using archsem::Control;
using archsem::Fragment;
using archsem::FragmentRef;
using archsem::Memory;
using archsem::Node;
using archsem::NodeKind;
using archsem::Register;
using archsem::RegisterRole;
using archsem::ValueId;

using archsem::Block;
using archsem::Function;
using archsem::Terminator;
using archsem::TerminatorKind;

struct LiftOptions {
    // Run archsem's typed simplifier/optimizer over the lifted RTL.
    bool optimize = true;
};

struct DiscoverOptions {
    // Decode only instructions starting in [first, second).
    std::optional<std::pair<std::uint64_t, std::uint64_t>> scope;
    // Further ranges decoding may enter when `scope` is set (out-of-line
    // chunks of the function).
    std::vector<std::pair<std::uint64_t, std::uint64_t>> extra_scopes;
    // Block entries no normal edge reaches (exception handlers, ...).
    std::vector<std::uint64_t> additional_entries;
    // Return the partial CFG when discovery stops early (the function then
    // reports !complete()).
    bool keep_partial = true;
    // Only let archsem read executable memory.
    bool executable_only = true;
    std::uint64_t max_instructions = 0; // 0: archsem default
    std::uint64_t max_blocks = 0;
};

// An archsem code source reading from `image`, which must outlive it.
archsem::Image make_archsem_image(const image::BinaryImage &image, bool executable_only = true);

// True when the linked archsem library speaks the ABI archsem.h was built for.
bool abi_compatible() noexcept;

archsem::Arch to_archsem(Arch arch) noexcept;
ErrorCode to_error_code(archsem::Status status) noexcept;

// Owns an archsem lifter. Immutable after creation and safe to share across
// threads (archsem guarantees this for lifters).
class Lifter {
public:
    static Result<Lifter> create(Arch arch, const LiftOptions &options = {});

    Arch arch() const noexcept { return arch_; }
    bool optimizes_fragments() const noexcept { return optimize_; }

    // Decode and lift the first instruction of `bytes` at `address`.
    Result<Fragment> lift_instruction(std::span<const std::uint8_t> bytes,
                                      std::uint64_t address) const;

    // Recover the CFG of the function at `entry` from `image`.
    Result<Function> discover(const image::BinaryImage &image, std::uint64_t entry,
                              const DiscoverOptions &options = {}) const;

    const archsem::Lifter &raw() const noexcept { return *raw_; }

private:
    Lifter(Arch arch, std::unique_ptr<archsem::Lifter> raw,
           std::unique_ptr<archsem::Lifter> unoptimized, bool optimize)
        : arch_(arch), optimize_(optimize), raw_(std::move(raw)), unoptimized_(std::move(unoptimized)) {}

    Arch arch_;
    bool optimize_;
    std::unique_ptr<archsem::Lifter> raw_;
    // Set when raw_ optimizes. archsem's function-level optimizer rejects
    // functions with open-world indirect jumps (FunctionSummary /
    // OpenWorldIndirectTarget); discovery then retries without it.
    // TODO: drop once the taroo-ffi Architectura branch fixes this.
    std::unique_ptr<archsem::Lifter> unoptimized_;
};

} // namespace taroo::sem
