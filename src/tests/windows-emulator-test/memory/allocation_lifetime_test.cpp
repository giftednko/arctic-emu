#include "../emulation_test_utils.hpp"

namespace sogen::test
{
    TEST(AllocationLifetimeTest, ProtectionAndCommitKeepReservationIdentity)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;
        const auto base = memory.allocate_memory(0x3000, memory_permission::read_write, true);

        ASSERT_NE(base, 0u);

        const auto generation = memory.get_allocation_generation(base);
        ASSERT_NE(generation, 0u);
        EXPECT_EQ(memory.get_allocation_generation(base + 0x2fff), generation);
        ASSERT_TRUE(memory.commit_memory(base, 0x3000, memory_permission::read_write));
        ASSERT_TRUE(memory.protect_memory(base + 0x1000, 0x1000, memory_permission::read));
        EXPECT_EQ(memory.get_allocation_generation(base + 0x1000), generation);
        ASSERT_TRUE(memory.decommit_memory(base, 0x3000));
        EXPECT_EQ(memory.get_allocation_generation(base), generation);
        ASSERT_TRUE(memory.commit_memory(base, 0x1000, memory_permission::read_write));
        EXPECT_EQ(memory.get_allocation_generation(base), generation);
    }

    TEST(AllocationLifetimeTest, ReleaseAndAddressReuseInvalidateLease)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;
        const auto base = memory.allocate_memory(0x2000, memory_permission::read_write);

        ASSERT_NE(base, 0u);

        const auto generation = memory.get_allocation_generation(base);

        EXPECT_FALSE(memory.release_memory(base + 1, 0));
        EXPECT_EQ(memory.get_allocation_generation(base), generation);
        ASSERT_TRUE(memory.release_memory(base, 0));
        EXPECT_EQ(memory.get_allocation_generation(base), 0u);
        ASSERT_TRUE(memory.allocate_memory(base, 0x2000, memory_permission::read_write));
        EXPECT_GT(memory.get_allocation_generation(base), generation);
    }

    TEST(AllocationLifetimeTest, PartialReleaseInvalidatesBothRetainedPieces)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;
        const auto base = memory.allocate_memory(0x3000, memory_permission::read_write);

        ASSERT_NE(base, 0u);

        const auto generation = memory.get_allocation_generation(base);

        EXPECT_THROW(memory.release_memory(base, 0x4000), std::runtime_error);
        EXPECT_EQ(memory.get_allocation_generation(base), generation);
        ASSERT_TRUE(memory.release_memory(base + 0x1000, 0x1000));

        const auto left = memory.get_allocation_generation(base);
        const auto right = memory.get_allocation_generation(base + 0x2000);

        EXPECT_GT(left, generation);
        EXPECT_GT(right, generation);
        EXPECT_NE(left, right);
        EXPECT_EQ(memory.get_allocation_generation(base + 0x1000), 0u);
    }

    TEST(AllocationLifetimeTest, RestoringSnapshotInvalidatesExternalLeases)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;
        const auto base = memory.allocate_memory(0x1000, memory_permission::read_write);

        ASSERT_NE(base, 0u);

        const auto generation = memory.get_allocation_generation(base);

        emu.save_snapshot();
        ASSERT_TRUE(memory.release_memory(base, 0));
        ASSERT_TRUE(memory.allocate_memory(base, 0x1000, memory_permission::read_write));

        const auto replacement = memory.get_allocation_generation(base);
        EXPECT_GT(replacement, generation);

        emu.restore_snapshot();
        EXPECT_GT(memory.get_allocation_generation(base), replacement);
    }

    TEST(AllocationLifetimeTest, LeasesAreAbsentFromSerializedState)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;
        const auto base = memory.allocate_memory(0x1000, memory_permission::read_write);

        ASSERT_NE(base, 0u);

        utils::buffer_serializer before{};
        memory.serialize_memory_state(before, false);

        const auto generation = memory.get_allocation_generation(base);
        utils::buffer_serializer after{};

        memory.serialize_memory_state(after, false);
        EXPECT_EQ(before.get_buffer(), after.get_buffer());

        memory.unmap_all_memory();
        EXPECT_EQ(memory.get_allocation_generation(base), 0u);

        utils::buffer_deserializer reader{before};
        memory.deserialize_memory_state(reader, false);

        EXPECT_GT(memory.get_allocation_generation(base), generation);
    }

    TEST(AllocationLifetimeTest, NonPrivateMemoryDoesNotGrantLease)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;

        EXPECT_EQ(memory.get_allocation_generation(0), 0u);

        const auto base = memory.allocate_memory(
            0x1000, memory_permission::read_write, false, 0, memory_region_kind::pagefile_section_view
        );

        ASSERT_NE(base, 0u);
        EXPECT_EQ(memory.get_allocation_generation(base), 0u);
    }
}
