#pragma once

// Facade over bitwright (bit-vector expressions, verified simplification,
// LLVM IR translation validation). bitwright.hpp throws; this layer returns
// taroo::Result. When taroo is configured with TAROO_WITH_BITWRIGHT=OFF every
// call fails with ErrorCode::Unsupported.

#include "taroo/core/error.hpp"

#include <cstdint>
#include <string>
#include <string_view>

namespace taroo::expr {

bool bitwright_available() noexcept;
std::string bitwright_version();

enum class SimplifyPreset {
    Standard,
    Deobfuscate, // adds MBA / equality-saturation passes
};

// Parses `text` in bitwright's expression syntax (untyped symbols default to
// `width` bits), simplifies it, and prints the result.
Result<std::string> simplify(std::string_view text, std::uint16_t width,
                             SimplifyPreset preset = SimplifyPreset::Standard);

struct ValidationReport {
    std::string text;
    std::uint32_t valid = 0;
    std::uint32_t invalid = 0;
    std::uint32_t undecided = 0;

    bool all_valid() const { return invalid == 0 && undecided == 0 && valid > 0; }
};

// Translation validation of LLVM IR: checks that each function in `target`
// refines the same-named function in `source`. With `target` empty, checks
// @tgt against @src within `source`.
Result<ValidationReport> validate_llvm(std::string_view source, std::string_view target = {});

} // namespace taroo::expr
