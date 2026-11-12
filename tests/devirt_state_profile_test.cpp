#include "taroo/devirt/guest_cfg.hpp"
#include "taroo/devirt/lift.hpp"
#include <llvm/IR/LLVMContext.h>
#include <gtest/gtest.h>

using namespace taroo;

TEST(DevirtStateProfile, ObservesPartitionsWithoutChangingRecovery) {
    llvm::LLVMContext context;
    lift::StateLayout layout(context, arch::RegisterFile::get(Arch::X86_64));
    image::ImageBuilder builder(image::Format::Raw, Arch::X86_64, "profile-test");
    auto image = std::move(builder).build();
    devirt::GuestRecoveryOptions options;
    options.eval.registers = devirt::concrete_registers(layout, {{"rsp", 0x8000}});
    auto handler = [](std::uint64_t at, devirt::ByteStore &memory,
                      const devirt::EvalOptions &eval) -> Result<devirt::EvalResult> {
        devirt::EvalResult result;
        if (at == 200) { result.stop = devirt::EvalStop::Returned; return result; }
        if (eval.indexed_choices.empty()) {
            result.stop = devirt::EvalStop::DataBranch;
            result.read_choices = {0x8010, 0x8018, 0x8020, 0x8028, 0x8030, 0x8038};
            return result;
        }
        auto choice = eval.indexed_choices.front();
        memory.write(0x9000, 8, 0x8010 + choice * 8);
        if (choice & 1) memory.write(0x9008, 8, 0x8040);
        result.stop = devirt::EvalStop::Dispatch;
        result.next = 200;
        return result;
    };
    auto plain = devirt::recover_guest_cfg(handler, image, 100, devirt::ByteStore{}, options);
    ASSERT_TRUE(plain);
    EXPECT_TRUE(plain->state_profile.empty());
    options.profile_states = true;
    auto observed = devirt::recover_guest_cfg(handler, image, 100, devirt::ByteStore{}, options);
    ASSERT_TRUE(observed);
    ASSERT_TRUE(observed->exploration_complete);
    ASSERT_EQ(observed->state_profile.size(), 2u);
    EXPECT_EQ(observed->evaluations, 13u);
    EXPECT_EQ(observed->state_partitions, 7u);
    EXPECT_EQ(observed->state_profile[0].evaluations, 7u);
    const auto &profile = observed->state_profile[1];
    EXPECT_EQ(profile.partitions, 6u);
    EXPECT_EQ(profile.epochs, 6u);
    EXPECT_EQ(profile.evaluations, 6u);
    EXPECT_EQ(profile.widenings, 0u);
    EXPECT_GE(profile.evaluation_seconds, 0.0);
    ASSERT_TRUE(profile.pointer_words.contains(0x9000));
    const auto &word = profile.pointer_words.at(0x9000);
    EXPECT_EQ(word.partitions_present, 6u);
    EXPECT_EQ(word.value_sample.size(), 4u);
    EXPECT_TRUE(word.values_truncated);
    EXPECT_EQ(profile.pointer_words.at(0x9008).partitions_present, 3u);
    EXPECT_FALSE(profile.pointer_words.at(0x9008).values_truncated);
    EXPECT_NE(devirt::guest_cfg_json(*observed).find("state_profile"), std::string::npos);
    observed->state_profile.clear();
    EXPECT_EQ(devirt::guest_cfg_json(*observed), devirt::guest_cfg_json(*plain));
}
