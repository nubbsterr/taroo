#include "taroo/image/loader.hpp"

#include <gtest/gtest.h>

#include <array>

using namespace taroo;
using namespace taroo::image;

TEST(BinaryImage, RawBlobReads) {
    BinaryImage img = load_raw({0x48, 0x01, 0xd8, 0xc3}, Arch::X86_64, 0x1000, 0x1000);
    EXPECT_EQ(img.format(), Format::Raw);
    EXPECT_EQ(img.entry_point(), 0x1000u);
    ASSERT_EQ(img.seeds().size(), 1u);
    EXPECT_EQ(img.seeds()[0].sources, static_cast<std::uint32_t>(SeedSource::Entry));

    std::array<std::uint8_t, 2> out{};
    ASSERT_TRUE(img.read(0x1002, out));
    EXPECT_EQ(out[0], 0xd8);
    EXPECT_EQ(out[1], 0xc3);
    EXPECT_FALSE(img.read(0x1003, out)); // runs off the end
    EXPECT_FALSE(img.read(0xfff, out));
    EXPECT_TRUE(img.is_executable(0x1003));
    EXPECT_FALSE(img.is_mapped(0x1004));
    EXPECT_EQ(img.read_value<std::uint32_t>(0x1000), 0xc3d80148u);
    EXPECT_EQ(img.bytes_at(0x1001).size(), 3u);
}

TEST(BinaryImage, BuilderMergesSeedsAndZeroFills) {
    static const std::array<std::uint8_t, 4> text{0x90, 0x90, 0x90, 0xc3};
    ImageBuilder builder(Format::Raw, Arch::X86_64, "t");
    builder.add_segment({"text", 0x1000, 0x10, Perm::Read | Perm::Execute, text});
    builder.add_segment({"data", 0x1010, 0x10, Perm::Read | Perm::Write, {}});
    builder.add_seed(0x1001, SeedSource::Export);
    builder.add_seed(0x1001, SeedSource::Symbol, 3);
    builder.add_seed(0x1000, SeedSource::Entry);
    builder.add_seed(0x1014, SeedSource::Symbol); // not executable: dropped
    BinaryImage img = std::move(builder).build();

    ASSERT_EQ(img.seeds().size(), 2u);
    EXPECT_EQ(img.seeds()[0].address, 0x1000u);
    EXPECT_EQ(img.seeds()[1].address, 0x1001u);
    EXPECT_EQ(img.seeds()[1].sources, static_cast<std::uint32_t>(SeedSource::Export) |
                                          static_cast<std::uint32_t>(SeedSource::Symbol));
    EXPECT_EQ(img.seeds()[1].size, 3u);

    // Reads cross segments and zero-fill beyond file data.
    std::array<std::uint8_t, 8> out{};
    out.fill(0xff);
    ASSERT_TRUE(img.read(0x100c, out));
    for (std::uint8_t byte : out) EXPECT_EQ(byte, 0);
    EXPECT_FALSE(img.read(0x101c, out));
}
