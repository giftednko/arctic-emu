#include "../emulation_test_utils.hpp"
#include <memory/memory_utils.hpp>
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
}

namespace sogen::test
{
    TEST(ImageProtectionTest, GuestCpuWriteResolvesOnlyItsFaultedPage)
    {
        auto emu = create_sample_emulator();
        emu.start(200000);

        ASSERT_NOT_TERMINATED(emu);

        auto& memory = emu.memory;

        const auto target = memory.allocate_memory(
            0x2000, memory_permission::read_write, false, 0, memory_region_kind::section_image
        );

        const auto code = memory.allocate_memory(0x1000, memory_permission::all);
        const std::array<uint8_t, 4> stub{0xc6, 0x01, 0x5a, 0x90};

        memory.write_memory(code, stub.data(), stub.size());
        ASSERT_TRUE(memory.protect_image_memory(target, 0x2000, memory_permission::read_write));

        emu.vcpu(0).x64_cpu().reg(x86_register::rip, code);
        emu.vcpu(0).x64_cpu().reg(x86_register::rcx, target);
        emu.start(2);

        EXPECT_EQ(memory.read_memory<uint8_t>(target), 0x5a);
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(target).permissions), PAGE_READWRITE);
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(target + 0x1000).permissions), PAGE_WRITECOPY);
        ASSERT_NOT_TERMINATED(emu);
    }

    TEST(ImageProtectionTest, OwnedPageHistoryAndIndependentBacking)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;

        const auto a = memory.allocate_memory(
            0x3000, memory_permission::all, false, 0, memory_region_kind::section_image
        );

        const auto b = memory.allocate_memory(
            0x3000, memory_permission::all, false, 0, memory_region_kind::section_image
        );

        ASSERT_NE(a, 0u);
        ASSERT_NE(b, 0u);

        const uint8_t original = 0x90;
        memory.write_memory(a, &original, 1);
        memory.write_memory(b, &original, 1);

        ASSERT_TRUE(memory.protect_memory(a, 0x3000, memory_permission::read | memory_permission::exec));

        const auto generation = memory.get_image_view_generation(a);
        ASSERT_NE(generation, 0u);

        nt_memory_permission previous{};
        ASSERT_TRUE(memory.protect_image_memory(a, 0x2000, memory_permission::read_write, &previous));
        EXPECT_EQ(map_emulator_to_nt_protection(previous), PAGE_EXECUTE_READ);
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(a).permissions), PAGE_WRITECOPY);

        const uint8_t changed = 0xcc;
        memory.write_memory(a, &changed, 1);

        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(a).permissions), PAGE_READWRITE);
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(a + 0x1000).permissions), PAGE_WRITECOPY);
        EXPECT_EQ(memory.read_memory<uint8_t>(b), original);

        ASSERT_TRUE(
            memory.protect_image_memory(a, 0x2000, memory_permission::read | memory_permission::exec, &previous)
        );

        EXPECT_EQ(map_emulator_to_nt_protection(previous), PAGE_READWRITE);
        EXPECT_EQ(memory.get_region_info(a).length, 0x3000u);

        emu.save_snapshot();
        ASSERT_TRUE(memory.protect_image_memory(a, 0x2000, memory_permission::read_write));
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(a).permissions), PAGE_READWRITE);
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(a + 0x1000).permissions), PAGE_WRITECOPY);

        memory.write_memory(a + 0x1000, &changed, 1);
        emu.restore_snapshot();

        ASSERT_TRUE(memory.protect_image_memory(a, 0x2000, memory_permission::read_write));
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(a).permissions), PAGE_READWRITE);
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(a + 0x1000).permissions), PAGE_WRITECOPY);
        EXPECT_GT(memory.get_image_view_generation(a), generation);

        const auto restored_generation = memory.get_image_view_generation(a);

        ASSERT_TRUE(memory.release_memory(a, 0));
        EXPECT_EQ(memory.get_image_view_generation(a), 0u);

        ASSERT_TRUE(
            memory.allocate_memory(a, 0x3000, memory_permission::all, false, memory_region_kind::section_image)
        );

        EXPECT_GT(memory.get_image_view_generation(a), restored_generation);
        ASSERT_TRUE(memory.protect_image_memory(a, 0x1000, memory_permission::all));
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(a).permissions), PAGE_EXECUTE_WRITECOPY);
    }

    TEST(ImageProtectionTest, RejectionsPreservePagesAndOldProtection)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;

        const auto a = memory.allocate_memory(
            0x3000, memory_permission::all, true, 0, memory_region_kind::section_image
        );

        ASSERT_TRUE(memory.commit_image_memory(a, 0x1000, memory_permission::read));

        const auto layout = memory.get_layout_version();
        nt_memory_permission old = memory_permission::all;

        EXPECT_FALSE(memory.protect_image_memory(a, 0x2000, memory_permission::read_write, &old));
        EXPECT_EQ(old.common, memory_permission::all);
        EXPECT_EQ(memory.get_region_info(a).permissions.common, memory_permission::read);
        EXPECT_EQ(memory.get_layout_version(), layout);
        EXPECT_FALSE(memory.protect_image_memory(a, 0x4000, memory_permission::read_write));
        EXPECT_FALSE(memory.protect_image_memory(a + 1, 0x1000, memory_permission::read_write));
        EXPECT_FALSE(memory.protect_image_memory(a, 0, memory_permission::read_write));
        EXPECT_FALSE(memory.resolve_image_write(a, 1));

        const auto private_base = memory.allocate_memory(0x1000, memory_permission::read_write);
        EXPECT_FALSE(memory.protect_image_memory(private_base, 0x1000, memory_permission::all));
        EXPECT_EQ(memory.get_image_view_generation(private_base), 0u);
    }

    TEST(ImageProtectionTest, NativeProtectionOutputsUseFullSizeT)
    {
        auto emu = create_empty_emulator();
        auto& memory = emu.memory;
        const auto arguments = memory.allocate_memory(0x1000, memory_permission::read_write);

        const auto base = memory.allocate_memory(
            0x3000, memory_permission::read | memory_permission::exec, false, 0, memory_region_kind::section_image
        );

        const syscall_context context{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};

        emu.emu().write_memory<uint64_t>(arguments, base + 7);
        emu.emu().write_memory<uint64_t>(arguments + 8, 8);

        const auto protect = [&](const uint32_t protection) {
            return syscalls::handle_NtProtectVirtualMemory(
                context,
                CURRENT_PROCESS,
                {emu.emu(), arguments},
                {emu.emu(), arguments + 8},
                protection,
                {emu.emu(), arguments + 16}
            );
        };

        ASSERT_EQ(protect(PAGE_READWRITE), STATUS_SUCCESS);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(arguments), base);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(arguments + 8), 4096u);
        EXPECT_EQ(emu.emu().read_memory<uint32_t>(arguments + 16), PAGE_EXECUTE_READ);
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(base).permissions), PAGE_WRITECOPY);
        ASSERT_EQ(protect(PAGE_EXECUTE_READ), STATUS_SUCCESS);
        EXPECT_EQ(emu.emu().read_memory<uint32_t>(arguments + 16), PAGE_WRITECOPY);

        emu.emu().write_memory<uint64_t>(arguments, base + 7);
        emu.emu().write_memory<uint64_t>(arguments + 8, 0x100000008ULL);
        emu.emu().write_memory<uint32_t>(arguments + 16, 0xdeadbeef);

        EXPECT_NE(protect(PAGE_READWRITE), STATUS_SUCCESS);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(arguments), base + 7);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(arguments + 8), 0x100000008ULL);
        EXPECT_EQ(emu.emu().read_memory<uint32_t>(arguments + 16), 0xdeadbeef);
        EXPECT_EQ(map_emulator_to_nt_protection(memory.get_region_info(base).permissions), PAGE_EXECUTE_READ);
    }
}
