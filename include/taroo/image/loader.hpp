#pragma once

#include "taroo/core/error.hpp"
#include "taroo/image/image.hpp"

#include <filesystem>
#include <optional>
#include <vector>

namespace taroo::image {

struct LoadOptions {
    // Selects the slice of a universal Mach-O. Must match the file otherwise.
    std::optional<Arch> arch;
    // Skip .eh_frame parsing (can be slow on very large binaries).
    bool unwind_seeds = true;
};

// Loads PE/COFF, ELF (64-bit little-endian) and Mach-O (64-bit, including
// universal) executables and shared libraries for x86-64 and AArch64.
Result<BinaryImage> load_file(const std::filesystem::path &path, const LoadOptions &options = {});
Result<BinaryImage> load_memory(std::vector<std::uint8_t> bytes, std::string name,
                                const LoadOptions &options = {});

// A flat blob mapped RWX at `base`.
BinaryImage load_raw(std::vector<std::uint8_t> bytes, Arch arch, std::uint64_t base,
                     std::optional<std::uint64_t> entry = std::nullopt);

} // namespace taroo::image
