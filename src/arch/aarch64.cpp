// AArch64 register file. cids mirror architectura/src/arm64/regmap.rs; banks and
// widths mirror architectura/src/arm64/manifest.rs.

#include "taroo/arch/register_file.hpp"

#include <array>
#include <format>
#include <initializer_list>
#include <tuple>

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

    // Vn is the low 128-bit view of Zn. Architectura stores the maximum VL
    // (2048 bits); B/H/S/D/Q writes zero-extend through the whole register.
    for (std::uint32_t i = 0; i < 32; ++i)
        file.add(std::format("v{}", i), Physical, kVecBase + i, 2048, RegClass::Vector,
                 AliasRule::VectorZext);

    file.add("fpcr", System, kFpcr, 32, RegClass::FpControl, AliasRule::Exact);
    file.add("fpsr", System, kFpsr, 32, RegClass::FpControl, AliasRule::Exact);

    // SVE predicates and FFR, SME ZA/ZT0 and streaming state, Apple AMX,
    // FPMR, and the PAC/TINDEX/MTE state archsem's AArch64 manifest declares.
    auto bank = [&](const char *name, RegRole role, unsigned first, unsigned count,
                    std::uint16_t width, RegClass cls) {
        for (unsigned i = 0; i < count; ++i)
            file.add(std::format("{}{}", name, i), role, first + i, width, cls, AliasRule::Exact);
    };
    bank("p", Physical, 0x300, 16, 256, RegClass::Mask);
    bank("za_row", System, 0x400, 256, 2048, RegClass::Tile);
    bank("amx_x", System, 0x600, 8, 512, RegClass::Tile);
    bank("amx_y", System, 0x608, 8, 512, RegClass::Tile);
    bank("amx_z", System, 0x620, 64, 512, RegClass::Tile);
    file.add("ffr", System, 0x310, 256, RegClass::Mask, AliasRule::Exact);
    file.add("zt0", System, 0x500, 512, RegClass::Tile, AliasRule::Exact);
    file.add("fpmr", System, 0x202, 64, RegClass::FpControl, AliasRule::Exact);
    for (auto [name, cid, width] : std::initializer_list<std::tuple<const char *, unsigned, std::uint16_t>>{
             {"streaming", 0x501, 1}, {"za_enabled", 0x502, 1}, {"pacm", 0x503, 1},
             {"amx_enabled", 0x660, 1}, {"tindex", 0x670, 7}, {"saved_tindex", 0x671, 7},
             {"tenter_return", 0x672, 64}, {"rgsr_seed", 0x680, 16}, {"rgsr_tag", 0x681, 4}})
        file.add(name, System, cid, width, RegClass::Control, AliasRule::Exact);

    file.set_zero_register(RegKey{kBank, Physical, kXzr});
    file.finalize();
    return file;
}

} // namespace taroo::arch
