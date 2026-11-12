#include "../tools/taroo-cli/frontier_hash.hpp"
#include <gtest/gtest.h>

TEST(FrontierHash, StandardVectorsAndFinalization) {
    EXPECT_EQ(taroo::cli::frontier_sha256(""),"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EXPECT_EQ(taroo::cli::frontier_sha256("abc"),"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    taroo::cli::FrontierHasher hash;
    ASSERT_TRUE(hash.update("a"));ASSERT_TRUE(hash.update("bc"));
    EXPECT_EQ(hash.finish(),taroo::cli::frontier_sha256("abc"));
    EXPECT_FALSE(hash.update("d"));EXPECT_FALSE(hash.finish());
}

TEST(FrontierHash, MoreThan512MiBMatchesIndependentSHA256) {
#if !defined(_WIN32) && !defined(TAROO_CLI_HASH_OPENSSL)
    GTEST_SKIP()<<"Large frontier hashes require a system crypto provider";
#endif
    const std::string block(1u<<20,'a');taroo::cli::FrontierHasher hash;
    for (unsigned i=0;i<512;++i) ASSERT_TRUE(hash.update(block));
    ASSERT_TRUE(hash.update(std::string(17,'b')));
    // Independently calculated with Python hashlib over the same byte stream.
    EXPECT_EQ(hash.finish(),"bce14dd9d63125b40c4e5199d996b3e3aee371abcffcd8ee4b9744d2485ddcd6");
}
