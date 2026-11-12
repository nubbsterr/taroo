// AArch64 register file. cids mirror archsem-arm64/src/regmap.rs; banks and
// widths mirror archsem-arm64/src/manifest.rs.

#include "taroo/arch/register_file.hpp"

#include <array>
#include <format>

namespace taroo::arch {

namespace {
constexpr std::uint8_t kBank = 1; // regmap::ARCH
constexpr std::uint32_t kSp = 31;
constexpr std::uint32_t kXzr = 32;
constexpr std::uint32_t kFlagBase = 0x80; // N, Z, C, V
constexpr std::uint32_t kVecBase = 0x100;
constexpr std::uint32_t kFpcr = 0x200;
constexpr std::uint32_t kFpsr = 0x201;
} // namespace

RegisterFile make_aarch64_register_file() {
    RegisterFile file(Arch::AArch64, kBank);
    using enum RegRole;

    // X0..X30 and SP; Wn is the low half of Xn (writes zero-extend).
    for (std::uint32_t i = 0; i < 31; ++i)
        file.add(std::format("x{}", i), Physical, i, 64, RegClass::Gpr, AliasRule::GprNested);
    file.add("sp", Physical, kSp, 64, RegClass::Gpr, AliasRule::GprNested);

    static constexpr std::array<const char *, 4> flags{"n", "z", "c", "v"};
    for (std::uint32_t i = 0; i < flags.size(); ++i)
        file.add(flags[i], Flag, kFlagBase + i, 1, RegClass::Flag, AliasRule::Exact);

    file.add("pc", ProgramCounter, 0, 64, RegClass::ProgramCounter, AliasRule::Exact);

    // V0..V31. archsem's manifest declares the bank without aliasing, but its
    // reference machine treats B/H/S/D/Q as low slices of the 128-bit V
    // register with zero-extending writes, which is the architecture; taroo
    // follows the machine.
    for (std::uint32_t i = 0; i < 32; ++i)
        file.add(std::format("v{}", i), Physical, kVecBase + i, 128, RegClass::Vector,
                 AliasRule::VectorZext);

    file.add("fpcr", System, kFpcr, 32, RegClass::FpControl, AliasRule::Exact);
    file.add("fpsr", System, kFpsr, 32, RegClass::FpControl, AliasRule::Exact);

    file.set_zero_register(RegKey{kBank, Physical, kXzr});
    file.finalize();
    return file;
}

} // namespace taroo::arch
