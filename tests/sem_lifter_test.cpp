#include "taroo/sem/dump.hpp"
#include "taroo/sem/lifter.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>

using namespace taroo;

namespace {

bool writes_register(const sem::FragmentRef &fragment, std::string_view name) {
    auto nodes = fragment.nodes();
    return std::any_of(nodes.begin(), nodes.end(), [&](sem::Node node) {
        return node.kind() == sem::NodeKind::WriteReg && node.reg().name() == name;
    });
}

bool writes_flag(const sem::FragmentRef &fragment) {
    auto nodes = fragment.nodes();
    return std::any_of(nodes.begin(), nodes.end(), [](sem::Node node) {
        return node.kind() == sem::NodeKind::WriteReg &&
               node.reg().role() == sem::RegisterRole::Flag;
    });
}

} // namespace

TEST(SemLifter, AbiCompatible) { EXPECT_TRUE(sem::abi_compatible()); }

TEST(SemLifter, LiftsX64Add) {
    auto lifter = sem::Lifter::create(Arch::X86_64);
    ASSERT_TRUE(lifter) << lifter.error().message;

    constexpr std::array<std::uint8_t, 3> add_rax_rbx{0x48, 0x01, 0xd8};
    auto fragment = lifter->lift_instruction(add_rax_rbx, 0x1000);
    ASSERT_TRUE(fragment) << fragment.error().message;

    EXPECT_EQ(fragment->length(), 3u);
    EXPECT_EQ(fragment->address(), 0x1000u);
    EXPECT_TRUE(writes_register(*fragment, "rax"));
    EXPECT_TRUE(writes_flag(*fragment));
    EXPECT_FALSE(sem::dump(*fragment).empty());
}

TEST(SemLifter, LiftsArm64Adds) {
    auto lifter = sem::Lifter::create(Arch::AArch64);
    ASSERT_TRUE(lifter) << lifter.error().message;

    constexpr std::array<std::uint8_t, 4> adds_x0_x1_x2{0x20, 0x00, 0x02, 0xab};
    auto fragment = lifter->lift_instruction(adds_x0_x1_x2, 0x4000);
    ASSERT_TRUE(fragment) << fragment.error().message;

    EXPECT_EQ(fragment->length(), 4u);
    EXPECT_TRUE(writes_flag(*fragment));
}

TEST(SemLifter, RawAndOptimizedBothLift) {
    constexpr std::array<std::uint8_t, 3> xor_eax_eax{0x31, 0xc0, 0x90};
    for (bool optimize : {false, true}) {
        auto lifter = sem::Lifter::create(Arch::X86_64, {.optimize = optimize});
        ASSERT_TRUE(lifter);
        auto fragment = lifter->lift_instruction(xor_eax_eax, 0);
        ASSERT_TRUE(fragment) << fragment.error().message;
        EXPECT_EQ(fragment->length(), 2u);
    }
}

TEST(SemLifter, EmptyInputIsError) {
    auto lifter = sem::Lifter::create(Arch::X86_64);
    ASSERT_TRUE(lifter);
    auto fragment = lifter->lift_instruction({}, 0);
    ASSERT_FALSE(fragment);
    EXPECT_EQ(fragment.error().code, ErrorCode::InvalidArgument);
}

TEST(SemLifter, TruncatedInstructionIsError) {
    auto lifter = sem::Lifter::create(Arch::X86_64);
    ASSERT_TRUE(lifter);
    constexpr std::array<std::uint8_t, 1> rex_only{0x48};
    auto fragment = lifter->lift_instruction(rex_only, 0);
    ASSERT_FALSE(fragment);
    EXPECT_NE(fragment.error().code, ErrorCode::Internal) << fragment.error().message;
}

// taroo builds with RTTI off to match LLVM; archsem.hpp still throws. Make sure
// throwing and catching archsem::Error works in this configuration.
TEST(SemLifter, ArchsemExceptionsWorkWithoutRtti) {
    archsem::Lifter lifter(archsem::Arch::X86_64);
    constexpr std::array<std::uint8_t, 1> rex_only{0x48};
    bool caught = false;
    try {
        (void)lifter.lift(rex_only, 0);
    } catch (const archsem::Error &error) {
        caught = true;
        EXPECT_NE(error.status(), archsem::Status::Ok);
    }
    EXPECT_TRUE(caught);
}
