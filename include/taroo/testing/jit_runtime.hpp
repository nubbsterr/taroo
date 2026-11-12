#pragma once

// Host implementation of taroo's runtime ABI (taroo/lift/runtime.hpp) for
// running lifted code under ORC JIT in tests: a sparse byte memory, fault /
// stop recording, an exclusive monitor and a block budget.

#include "taroo/image/image.hpp"

#include <llvm/ExecutionEngine/Orc/LLJIT.h>

#include <cstdint>
#include <optional>
#include <set>
#include <vector>
#include <span>
#include <string_view>
#include <string>
#include <unordered_map>
#include <utility>

namespace taroo::testing {

struct JitMemory {
    std::unordered_map<std::uint64_t, std::uint8_t> bytes;
    std::set<std::uint64_t> written;
    const image::BinaryImage *image = nullptr; // contents behind unwritten bytes
    // [begin, end) ranges that read as zeros when unwritten (scratch buffers).
    std::vector<std::pair<std::uint64_t, std::uint64_t>> zeros;
    std::uint64_t ticks_left = ~0ull;
    bool budget_out = false;
    bool faulted = false;
    bool stopped = false;
    bool opaque = false; // an opaque intrinsic or indirect call ran
    std::optional<std::uint64_t> unresolved; // dispatcher found no function
    std::optional<std::uint64_t> stop_site;  // the first fault or stop's guest address
    std::optional<std::pair<std::uint64_t, std::uint64_t>> monitor; // address, size
    // Some read touched memory nothing wrote and the image does not map
    // (an address made up from an argument).
    mutable bool wild = false;
    std::string reason;

    std::uint8_t get(std::uint64_t address) const;
    void put(std::uint64_t address, std::uint8_t value);

    // Backs unwritten memory with `image`, with relocated pointer slots
    // holding their relocated values (as a loader would leave them).
    void attach(const image::BinaryImage &image);
};

// Hint intrinsics without architectural effect (pause, prefetch): the
// translator lowers them to nothing.
bool is_hint_intrinsic(std::string_view name);

// A deterministic host model of the opaque intrinsics tests can compare
// (x86.cpuid, x86.xgetbv): one 64-bit limb per argument and result. Shared by
// the JIT runtime and the difftest's reference machine so both sides agree.
// False for intrinsics without a model.
bool has_opaque_model(std::string_view name);
bool emulate_opaque(std::string_view name, std::span<const std::uint64_t> args,
                    std::span<std::uint64_t> results);

// Defines the runtime symbols (and the libm / compiler-rt entry points
// codegen may call) in `jit`'s main dylib. The `mem` token lifted code
// receives must point to a JitMemory.
llvm::Error define_runtime(llvm::orc::LLJIT &jit);

// The libm / compiler-rt entry points codegen may call (i128 division,
// fmod, ...), by name; define_compiler_support defines those not in `skip`
// (names a module defines itself).
std::vector<std::pair<std::string, std::uint64_t>> compiler_support_symbols();
llvm::Error define_compiler_support(llvm::orc::LLJIT &jit, const std::set<std::string> &skip = {});

} // namespace taroo::testing
