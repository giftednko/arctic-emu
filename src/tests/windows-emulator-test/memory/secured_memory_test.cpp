#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtProtectVirtualMemory(
        const syscall_context&,
        handle,
        emulator_object<uint64_t>,
        emulator_object<uint64_t>,
        uint32_t,
        emulator_object<uint32_t>
    );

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
    TEST(SecuredMemoryTest, OriginalNoChangeRangeAndNativeMutationStatus)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        auto& memory = emu.memory;
        const auto allocation = memory.allocate_memory(0xb000, memory_permission::read_write);

        ASSERT_NE(allocation, 0u);
        ASSERT_TRUE(memory.protect_memory(allocation, 0xa000, memory_permission::read_exec));
        ASSERT_TRUE(memory.protect_memory(allocation + 0xa000, 0x1000, memory_permission::all));

        const auto generation = memory.get_allocation_generation(allocation);
        const auto token = memory.secure_memory(allocation, 0xa000, 1, 2);

        ASSERT_NE(token, 0u);
        EXPECT_EQ(memory.get_allocation_generation(allocation), generation);
        EXPECT_EQ(memory.get_region_info(allocation).permissions.common, memory_permission::read_exec);
        EXPECT_EQ(memory.get_region_info(allocation).length, 0xa000u);
        EXPECT_TRUE(memory.protect_memory(allocation, 0xa000, memory_permission::read_exec));
        EXPECT_FALSE(memory.protect_memory(allocation + 0x8000, 0x1000, memory_permission::read_write));
        EXPECT_FALSE(memory.commit_memory(allocation, 0x1000, memory_permission::read_write));
        EXPECT_FALSE(memory.decommit_memory(allocation + 0x9000, 0x1000));
        EXPECT_FALSE(memory.release_memory(allocation, 0));
        EXPECT_TRUE(memory.protect_memory(allocation + 0xa000, 0x1000, memory_permission::read));

        const auto outputs = memory.allocate_memory(0x1000, memory_permission::read_write);
        const emulator_object<uint64_t> base{emu.emu(), outputs};
        const emulator_object<uint64_t> size{emu.emu(), outputs + 8};
        const emulator_object<uint32_t> old{emu.emu(), outputs + 16};
        const syscall_context c{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        base.write(allocation + 1);
        size.write(31);
        old.write(0xa5a5a5a5);

        EXPECT_EQ(
            syscalls::handle_NtProtectVirtualMemory(c, CURRENT_PROCESS, base, size, PAGE_READWRITE, old),
            STATUS_INVALID_PAGE_PROTECTION
        );

        EXPECT_EQ(base.read(), allocation + 1);
        EXPECT_EQ(size.read(), 31u);
        EXPECT_EQ(old.read(), 0xa5a5a5a5u);

        base.write(allocation);
        size.write(0);

        EXPECT_EQ(
            syscalls::handle_NtFreeVirtualMemory(c, CURRENT_PROCESS, base, size, MEM_RELEASE),
            STATUS_INVALID_PAGE_PROTECTION
        );

        EXPECT_EQ(base.read(), allocation);
        EXPECT_EQ(size.read(), 0u);
        ASSERT_TRUE(memory.unsecure_memory(token));
        EXPECT_FALSE(memory.unsecure_memory(token));
        EXPECT_TRUE(memory.release_memory(allocation, 0));
        EXPECT_EQ(memory.secured_memory_count(), 0u);
    }

    TEST(SecuredMemoryTest, ProbeRightsExclusiveAndForeignOpaqueTokens)
    {
        auto first = create_sample_emulator();
        auto second = create_sample_emulator();

        first.start(1);
        second.start(1);

        auto& memory = first.memory;
        const auto address = memory.allocate_memory(0x2000, memory_permission::read_write);
        const uint8_t before = 0x31;

        memory.write_memory(address, &before, sizeof(before));

        const auto writable = memory.secure_memory(address + 1, 1, PAGE_READWRITE, 0);
        ASSERT_NE(writable, 0u);

        const uint8_t after = 0x73;
        memory.write_memory(address, &after, sizeof(after));

        EXPECT_EQ(memory.read_memory<uint8_t>(address), 0x73);
        EXPECT_FALSE(memory.protect_memory(address, 0x1000, memory_permission::read));
        EXPECT_FALSE(second.memory.unsecure_memory(writable));
        ASSERT_TRUE(memory.unsecure_memory(writable));
        ASSERT_TRUE(memory.protect_memory(address, 0x1000, memory_permission::read));
        EXPECT_EQ(memory.secure_memory(address, 1, PAGE_READWRITE, 0), 0u);

        const auto readable = memory.secure_memory(address, 1, PAGE_READONLY, 0);
        ASSERT_NE(readable, 0u);
        EXPECT_FALSE(memory.protect_memory(address, 0x1000, memory_permission::none));
        EXPECT_TRUE(memory.protect_memory(address, 0x1000, memory_permission::read_write));
        EXPECT_EQ(memory.secure_memory(address + 0x1000, 1, 1, 1), 0u);
        ASSERT_TRUE(memory.unsecure_memory(readable));

        const auto exclusive = memory.secure_memory(address, 1, 1, 1);
        ASSERT_NE(exclusive, 0u);
        EXPECT_EQ(memory.secure_memory(address + 0x1000, 1, 1, 0), 0u);
        EXPECT_EQ(memory.secure_memory(address, 0x2001, 1, 0), 0u);
        EXPECT_EQ(memory.secure_memory(address, 1, 3, 0), 0u);
        EXPECT_THROW(memory.secure_memory(address, 1, 1, 4), std::runtime_error);
        ASSERT_TRUE(memory.unsecure_memory(exclusive));

        const nt_memory_permission guarded{memory_permission::read_write, memory_permission_ext::guard};
        ASSERT_TRUE(memory.protect_memory(address, 0x1000, guarded));

        const auto no_change_guard = memory.secure_memory(address, 1, 1, 2);
        ASSERT_NE(no_change_guard, 0u);
        EXPECT_TRUE(memory.protect_memory(address, 0x1000, guarded));
        EXPECT_FALSE(memory.protect_memory(address, 0x1000, memory_permission::read_write));
        ASSERT_TRUE(memory.unsecure_memory(no_change_guard));
    }

    TEST(SecuredMemoryTest, SnapshotAdmissionAndProcessRundown)
    {
        auto emu = create_sample_emulator();
        emu.start(1);

        auto& memory = emu.memory;
        const auto address = memory.allocate_memory(0x1000, memory_permission::read_write);
        const auto generation = memory.get_allocation_generation(address);
        const auto token = memory.secure_memory(address, 1, 1, 2);

        ASSERT_NE(token, 0u);

        utils::buffer_serializer buffer{};
        EXPECT_THROW(memory.serialize_memory_state(buffer, true), std::runtime_error);
        EXPECT_EQ(memory.secured_memory_count(), 1u);

        memory.rundown_secured_memory();
        EXPECT_EQ(memory.secured_memory_count(), 0u);
        EXPECT_FALSE(memory.unsecure_memory(token));
        ASSERT_TRUE(memory.release_memory(address, 0));
        ASSERT_TRUE(memory.allocate_memory(address, 0x1000, memory_permission::read_write));
        EXPECT_NE(memory.get_allocation_generation(address), generation);
        EXPECT_FALSE(memory.unsecure_memory(token));
    }
}
