#pragma once

#include <optional>
#include <string_view>

namespace taroo {

enum class Arch {
    X86_64,
    AArch64,
};

std::string_view to_string(Arch arch) noexcept;

// Accepts common spellings: x86-64, x86_64, x64, amd64, aarch64, arm64.
std::optional<Arch> parse_arch(std::string_view name) noexcept;

} // namespace taroo
