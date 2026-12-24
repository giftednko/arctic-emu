#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtFreeVirtualMemory(
        const syscall_context&,
        handle,
        emulator_object<uint64_t>,
        emulator_object<uint64_t>,
        uint32_t
    );
}

namespace sogen::test
{
    namespace
    {
        struct free_boundary_fixture
        {
            windows_emulator emu = create_empty_emulator();
            uint64_t arguments = emu.memory.allocate_memory(0x1000, memory_permission::read_write);

            NTSTATUS free(const uint64_t base, const uint64_t size, const uint32_t flags)
            {
                emu.emu().write_memory<uint64_t>(arguments, base);
                emu.emu().write_memory<uint64_t>(arguments + 8, size);

                const syscall_context context{
                    .win_emu = emu,
                    .emu = emu.vcpu(0).cpu,
                    .vcpu = emu.vcpu(0),
                    .proc = emu.process,
                };

                return syscalls::handle_NtFreeVirtualMemory(
                    context, CURRENT_PROCESS, {emu.emu(), arguments}, {emu.emu(), arguments + 8}, flags
                );
            }

            void expect_unchanged(
                const uint64_t base,
                const uint64_t size,
                const uint64_t allocation,
                const uint64_t generation
            )
            {
                EXPECT_EQ(emu.emu().read_memory<uint64_t>(arguments), base);
                EXPECT_EQ(emu.emu().read_memory<uint64_t>(arguments + 8), size);
                EXPECT_EQ(emu.memory.get_allocation_generation(allocation), generation);
                EXPECT_EQ(emu.memory.get_region_info(allocation).allocation_length, 0x4000u);
                EXPECT_TRUE(emu.memory.get_region_info(allocation).is_committed);
                EXPECT_TRUE(emu.memory.get_region_info(allocation + 0x3000).is_committed);
                EXPECT_EQ(emu.emu().read_memory<uint8_t>(allocation), 0x5A);
            }
        };
    }

    TEST(NativeFreeBoundaryTest, UnqualifiedFlagsDoNotReleasePrivateMemory)
    {
        free_boundary_fixture f;
        const auto base = f.emu.memory.allocate_memory(0x4000, memory_permission::read_write);
        const auto generation = f.emu.memory.get_allocation_generation(base);

        f.emu.emu().write_memory<uint8_t>(base, 0x5A);

        const std::array<std::pair<uint32_t, NTSTATUS>, 4> cases{
            {
                {MEM_PRESERVE_PLACEHOLDER, STATUS_INVALID_PARAMETER_4},
                {MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER, STATUS_CONFLICTING_ADDRESSES},
                {MEM_DECOMMIT | MEM_PRESERVE_PLACEHOLDER, STATUS_INVALID_PARAMETER_4},
                {0xFFFFFFFFu, STATUS_INVALID_PARAMETER_4},
            },
        };

        for (const auto& [flags, status] : cases)
        {
            EXPECT_EQ(f.free(base, 0, flags), status);

            f.expect_unchanged(base, 0, base, generation);
        }
    }

    TEST(NativeFreeBoundaryTest, CrossReservationAndOverflowFailWithoutMutation)
    {
        free_boundary_fixture f;
        const auto base = f.emu.memory.allocate_memory(0x4000, memory_permission::read_write);
        const auto generation = f.emu.memory.get_allocation_generation(base);

        f.emu.emu().write_memory<uint8_t>(base, 0x5A);

        for (const auto flags : {MEM_RELEASE, MEM_DECOMMIT})
        {
            // Windows refuses a release past the private allocation or the user address space; a decommit there stays
            // unqualified.
            const auto release = flags == MEM_RELEASE;
            const auto past_end = release ? STATUS_UNABLE_TO_FREE_VM : STATUS_NOT_SUPPORTED;
            const auto overflow = release ? STATUS_INVALID_PARAMETER : STATUS_NOT_SUPPORTED;

            EXPECT_EQ(f.free(base, 0x5000, flags), past_end);

            f.expect_unchanged(base, 0x5000, base, generation);
            EXPECT_EQ(f.free(base, UINT64_MAX, flags), overflow);

            f.expect_unchanged(base, UINT64_MAX, base, generation);
            EXPECT_EQ(f.free(base + 0x3FFF, 2, flags), past_end);

            f.expect_unchanged(base + 0x3FFF, 2, base, generation);
        }
    }

    TEST(NativeFreeBoundaryTest, SectionOwnershipStillRejectsWholeAndPartialFree)
    {
        free_boundary_fixture f;

        for (const auto kind : {
                 memory_region_kind::section_image,
                 memory_region_kind::file_section_view,
                 memory_region_kind::pagefile_section_view,
             })
        {
            const auto base = f.emu.memory.allocate_memory(0x4000, memory_permission::read_write, false, 0, kind);
            f.emu.emu().write_memory<uint8_t>(base, 0x5A);

            for (const auto flags : {MEM_RELEASE, MEM_DECOMMIT})
            {
                for (const auto size : {0ULL, 0x1000ULL})
                {
                    EXPECT_EQ(f.free(base, size, flags), STATUS_UNABLE_TO_DELETE_SECTION);

                    f.expect_unchanged(base, size, base, 0);
                }
            }
        }
    }
}
