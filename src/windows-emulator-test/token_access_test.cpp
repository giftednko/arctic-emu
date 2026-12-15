#include "emulation_test_utils.hpp"
#include <syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtAccessCheck(const syscall_context&, uint64_t, handle, ACCESS_MASK, emulator_object<EMU_GENERIC_MAPPING>, uint64_t,
                                  emulator_object<ULONG>, emulator_object<ACCESS_MASK>, emulator_object<NTSTATUS>);
    NTSTATUS handle_NtQueryInformationToken(const syscall_context&, handle, TOKEN_INFORMATION_CLASS, uint64_t, ULONG,
                                            emulator_object<ULONG>);
}

namespace sogen::test
{
    namespace
    {
        constexpr std::array<uint8_t, 12> world_sid = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
        constexpr ACCESS_MASK file_read = 0x120089;
        constexpr ACCESS_MASK file_write = 0x120116;
        constexpr ACCESS_MASK file_execute = 0x1200A0;

        struct token_fixture
        {
            windows_emulator emu = create_empty_emulator();
            uint64_t memory = emu.memory.allocate_memory(0x3000, memory_permission::read_write);

            token_fixture()
            {
                SECURITY_DESCRIPTOR_RELATIVE descriptor{};
                descriptor.Revision = 1;
                descriptor.Control = SE_SELF_RELATIVE | SE_DACL_PRESENT;
                descriptor.Dacl = 0x100;
                emu.emu().write_memory(memory, descriptor);
                ACL acl{};
                acl.AclRevision = 2;
                acl.AclSize = sizeof(ACL);
                emu.emu().write_memory(memory + 0x100, acl);
                emu.emu().write_memory(memory + 0x400, EMU_GENERIC_MAPPING{.GenericRead = file_read,
                                                                           .GenericWrite = file_write,
                                                                           .GenericExecute = file_execute,
                                                                           .GenericAll = 0x1F01FF});
            }

            syscall_context context()
            {
                return {.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
            }

            void ace(const uint8_t type, const ACCESS_MASK mask, const uint8_t flags = 0)
            {
                auto acl = emu.emu().read_memory<ACL>(memory + 0x100);
                const auto address = memory + 0x100 + acl.AclSize;
                ACCESS_ALLOWED_ACE entry{};
                entry.Header.AceType = type;
                entry.Header.AceFlags = flags;
                entry.Header.AceSize = static_cast<USHORT>(8 + world_sid.size());
                entry.Mask = mask;
                emu.emu().write_memory(address, entry);
                emu.emu().write_memory(address + 8, world_sid);
                acl.AclSize += entry.Header.AceSize;
                ++acl.AceCount;
                emu.emu().write_memory(memory + 0x100, acl);
            }

            NTSTATUS check(const ACCESS_MASK access = 0xC0100080)
            {
                return syscalls::handle_NtAccessCheck(context(), memory, CURRENT_PROCESS_TOKEN, access, {emu.emu(), memory + 0x400}, 0,
                                                      {emu.emu(), memory + 0x500}, {emu.emu(), memory + 0x508},
                                                      {emu.emu(), memory + 0x510});
            }

            NTSTATUS decision()
            {
                return emu.emu().read_memory<NTSTATUS>(memory + 0x510);
            }
        };
    }

    TEST(TokenAccessTest, WorldGrantMapsGenericFileRights)
    {
        token_fixture f;
        f.ace(0, file_read | file_write | file_execute);
        EXPECT_EQ(f.check(), STATUS_SUCCESS);
        EXPECT_EQ(f.decision(), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.emu().read_memory<ACCESS_MASK>(f.memory + 0x508), 0x12019Fu);
    }

    TEST(TokenAccessTest, DenyPrecedesWorldGrant)
    {
        token_fixture f;
        f.ace(1, 2);
        f.ace(0, file_read | file_write);
        EXPECT_EQ(f.check(), STATUS_SUCCESS);
        EXPECT_EQ(f.decision(), STATUS_ACCESS_DENIED);
    }

    TEST(TokenAccessTest, EmptyAndInsufficientGrantsDeny)
    {
        token_fixture f;
        EXPECT_EQ(f.check(), STATUS_SUCCESS);
        EXPECT_EQ(f.decision(), STATUS_ACCESS_DENIED);
        f.ace(0, file_read);
        EXPECT_EQ(f.check(), STATUS_SUCCESS);
        EXPECT_EQ(f.decision(), STATUS_ACCESS_DENIED);
        EXPECT_EQ(f.check(0x40000), STATUS_SUCCESS);
        EXPECT_EQ(f.decision(), STATUS_ACCESS_DENIED);
    }

    TEST(TokenAccessTest, InheritOnlyDoesNotGrantThisObject)
    {
        token_fixture f;
        f.ace(0, file_read | file_write, 8);
        EXPECT_EQ(f.check(), STATUS_SUCCESS);
        EXPECT_EQ(f.decision(), STATUS_ACCESS_DENIED);
    }

    TEST(TokenAccessTest, MissingAclSidAndUnsupportedAceAreDistinct)
    {
        token_fixture f;
        f.ace(0, file_read | file_write);
        f.emu.emu().write_memory<uint32_t>(f.memory + 0x118, 1);
        EXPECT_EQ(f.check(), STATUS_SUCCESS);
        EXPECT_EQ(f.decision(), STATUS_ACCESS_DENIED);
        f.emu.emu().write_memory<uint8_t>(f.memory + 0x108, 2);
        EXPECT_EQ(f.check(), STATUS_NOT_SUPPORTED);
        f.emu.emu().write_memory<uint8_t>(f.memory + 0x108, 0);
        f.emu.emu().write_memory<uint8_t>(f.memory + 0x111, 15);
        EXPECT_EQ(f.check(), STATUS_INVALID_PARAMETER);
        f.emu.emu().write_memory<USHORT>(f.memory + 0x102, sizeof(ACL));
        EXPECT_EQ(f.check(), STATUS_INVALID_PARAMETER);
    }

    TEST(TokenAccessTest, TokenGroupsContainsEnabledWorldAndHonorsLength)
    {
        token_fixture f;
        const auto query = [&](const ULONG size) {
            return syscalls::handle_NtQueryInformationToken(f.context(), CURRENT_PROCESS_TOKEN, TokenGroups, f.memory + 0x1000, size,
                                                            {f.emu.emu(), f.memory + 0x500});
        };
        EXPECT_EQ(query(0), STATUS_BUFFER_TOO_SMALL);
        const auto size = f.emu.emu().read_memory<ULONG>(f.memory + 0x500);
        EXPECT_EQ(query(size - 1), STATUS_BUFFER_TOO_SMALL);
        EXPECT_EQ(query(size), STATUS_SUCCESS);
        const auto groups = f.emu.emu().read_memory<TOKEN_GROUPS64>(f.memory + 0x1000);
        ASSERT_EQ(groups.GroupCount, 3u);
        const auto entry =
            f.emu.emu().read_memory<SID_AND_ATTRIBUTES64>(f.memory + 0x1000 + sizeof(TOKEN_GROUPS64) + sizeof(SID_AND_ATTRIBUTES64));
        EXPECT_EQ(entry.Attributes, 7u);
        const auto actual_sid = f.emu.emu().read_memory<std::array<uint8_t, 12>>(entry.Sid);
        EXPECT_EQ(actual_sid, world_sid);
        EXPECT_LE(entry.Sid + world_sid.size(), f.memory + 0x1000 + size);
        EXPECT_EQ(syscalls::handle_NtQueryInformationToken(f.context(), CURRENT_PROCESS_TOKEN, TokenStatistics, f.memory + 0x2000,
                                                           sizeof(TOKEN_STATISTICS), {f.emu.emu(), f.memory + 0x500}),
                  STATUS_SUCCESS);
        EXPECT_EQ(f.emu.emu().read_memory<TOKEN_STATISTICS>(f.memory + 0x2000).GroupCount, groups.GroupCount);
    }

    TEST(TokenAccessTest, PrimaryTokenRejectsImpersonationLevelWithoutTouchingOutputs)
    {
        token_fixture f;
        constexpr ULONG sentinel = 0xA5A5A5A5;
        for (const ULONG size : {0u, 3u, 4u, 8u})
        {
            f.emu.emu().write_memory<ULONG>(f.memory + 0x500, sentinel);
            f.emu.emu().write_memory<uint64_t>(f.memory + 0x1000, 0xA5A5A5A5A5A5A5A5ULL);
            EXPECT_EQ(syscalls::handle_NtQueryInformationToken(f.context(), CURRENT_PROCESS_TOKEN, TokenImpersonationLevel,
                                                               f.memory + 0x1000, size, {f.emu.emu(), f.memory + 0x500}),
                      STATUS_INVALID_INFO_CLASS);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 0x500), sentinel);
            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1000), 0xA5A5A5A5A5A5A5A5ULL);
        }
    }

    TEST(TokenAccessTest, ImpersonationTokenRetainsLengthAndStatisticsContract)
    {
        token_fixture f;
        f.emu.emu().write_memory<uint64_t>(f.memory + 0x1000, 0xA5A5A5A5A5A5A5A5ULL);
        const auto query = [&](const ULONG size) {
            return syscalls::handle_NtQueryInformationToken(f.context(), DUMMY_IMPERSONATION_TOKEN, TokenImpersonationLevel,
                                                            f.memory + 0x1000, size, {f.emu.emu(), f.memory + 0x500});
        };
        for (const ULONG size : {0u, 3u})
        {
            EXPECT_EQ(query(size), STATUS_BUFFER_TOO_SMALL);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 0x500), sizeof(SECURITY_IMPERSONATION_LEVEL));
            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1000), 0xA5A5A5A5A5A5A5A5ULL);
        }
        EXPECT_EQ(query(sizeof(SECURITY_IMPERSONATION_LEVEL)), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 0x1000), SecurityImpersonation);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 0x1004), 0xA5A5A5A5u);
        EXPECT_EQ(syscalls::handle_NtQueryInformationToken(f.context(), DUMMY_IMPERSONATION_TOKEN, TokenStatistics, f.memory + 0x2000,
                                                           sizeof(TOKEN_STATISTICS), {f.emu.emu(), f.memory + 0x500}),
                  STATUS_SUCCESS);
        const auto stats = f.emu.emu().read_memory<TOKEN_STATISTICS>(f.memory + 0x2000);
        EXPECT_EQ(stats.TokenType, TokenImpersonation);
        EXPECT_EQ(stats.ImpersonationLevel, SecurityImpersonation);
    }
}
