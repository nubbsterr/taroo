#pragma once

// Per-architecture register files: one entry per *parent* register (RAX, not
// EAX/AL/AH), keyed by archsem's register identity, plus the sub-register
// aliasing and write-back rules archsem's reference machine applies.
//
// The tables mirror Architectura's manifests (architectura/src/x86/regmap.rs,
// manifest.rs; architectura/src/arm64 likewise) and are validated against lifted code
// by sem::check_registers. Where archsem declares no alias relationship for
// an architecturally aliased register (x87 status/control words), taroo
// models the architectural aliasing.

#include "taroo/core/arch.hpp"
#include "taroo/core/error.hpp"

#include <compare>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace taroo::arch {

// Values match ARCHSEM_REGISTER_ROLE_*.
enum class RegRole : std::uint8_t {
    Physical = 0,
    Flag = 1,
    System = 2,
    ProgramCounter = 3,
};

// archsem's register identity without the slice offset.
struct RegKey {
    std::uint8_t bank = 0; // archsem "arch" byte: 0 = x86, 1 = aarch64
    RegRole role = RegRole::Physical;
    std::uint32_t cid = 0;

    friend auto operator<=>(const RegKey &, const RegKey &) = default;
};

enum class RegClass : std::uint8_t {
    Gpr,
    Flag,
    ProgramCounter,
    Vector,
    Mask,       // AVX-512 k0..k7
    X87,        // st0..st7
    X87Control, // fpcw, fpsw, fptw, top
    Tile,       // AMX tmm0..tmm7
    Segment,
    SegmentBase,
    Control,
    Debug,
    FpControl, // mxcsr, fpcr, fpsr
    Other,
};

// How narrower accesses relate to the parent, and what a Default-policy
// write does to the bits outside the slice.
enum class AliasRule : std::uint8_t {
    Exact,       // only full-width, offset-0 accesses
    GprNested,   // slices; a 32-bit write at offset 0 zero-extends, others merge
    VectorMerge, // x86 XMM/YMM/ZMM: narrower writes merge by default
    VectorZext,  // AArch64 B/H/S/D/Q: narrower writes zero-extend by default
    Slices,      // any in-range slice; narrower writes merge
    ZeroExtendSlices, // any in-range slice; narrower writes zero-extend
};

struct Register {
    std::string name;
    RegKey key;
    std::uint16_t bits = 0;
    RegClass cls = RegClass::Other;
    AliasRule alias = AliasRule::Exact;
};

// ARCHSEM_WRITE_POLICY_* (DEFAULT=1, MERGE=2, ZERO_UPPER=3).
enum class WritePolicy : std::uint8_t { Default = 1, Merge = 2, ZeroUpper = 3 };

enum class WriteKind : std::uint8_t {
    Replace,    // the slice is the whole register
    Merge,      // bits outside the slice keep their value
    ZeroExtend, // bits outside the slice become zero
};

// A resolved access: bits [offset, offset + bits) of registers()[reg].
struct Slice {
    std::uint32_t reg = 0;
    std::uint16_t offset = 0;
    std::uint16_t bits = 0;

    friend bool operator==(const Slice &, const Slice &) = default;
};

class RegisterFile {
public:
    static const RegisterFile &get(Arch arch);

    Arch arch() const noexcept { return arch_; }
    std::uint8_t bank() const noexcept { return bank_; }

    // Parent registers, in State-struct field order.
    std::span<const Register> registers() const noexcept { return registers_; }
    const Register &at(std::uint32_t index) const { return registers_.at(index); }

    std::optional<std::uint32_t> index_of(RegKey key) const noexcept;
    std::optional<std::uint32_t> find(std::string_view name) const noexcept;

    // Maps an archsem register access onto its parent. Fails for unknown
    // registers, out-of-range slices, and slices the alias rule forbids.
    Result<Slice> resolve(RegKey key, std::uint16_t offset, std::uint16_t bits) const;

    // AArch64 XZR/WZR: reads as zero, writes are discarded; not in the state.
    bool is_zero_register(RegKey key) const noexcept {
        return zero_register_ && *zero_register_ == key;
    }

    WriteKind write_kind(const Slice &slice, WritePolicy policy) const;

    std::uint32_t stack_pointer() const noexcept { return stack_pointer_; }
    std::uint32_t program_counter() const noexcept { return program_counter_; }
    std::optional<std::uint32_t> link_register() const noexcept { return link_register_; }
    std::span<const std::uint32_t> flags() const noexcept { return flags_; }

    // Builder interface for the per-architecture tables.
    RegisterFile(Arch arch, std::uint8_t bank) : arch_(arch), bank_(bank) {}
    std::uint32_t add(std::string name, RegRole role, std::uint32_t cid, std::uint16_t bits,
                      RegClass cls, AliasRule alias);
    void set_zero_register(RegKey key) { zero_register_ = key; }
    void finalize();

private:
    Arch arch_;
    std::uint8_t bank_;
    std::vector<Register> registers_;
    std::vector<std::pair<RegKey, std::uint32_t>> by_key_; // sorted
    std::vector<std::uint32_t> flags_;
    std::optional<RegKey> zero_register_;
    std::uint32_t stack_pointer_ = 0;
    std::uint32_t program_counter_ = 0;
    std::optional<std::uint32_t> link_register_;
};

std::string_view to_string(RegClass cls) noexcept;

} // namespace taroo::arch
