#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>
#include <process/token_snapshot.hpp>
#include <cstring>
#include <utils/finally.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtOpenProcessToken(const syscall_context&, handle, ACCESS_MASK, emulator_object<handle>);
    NTSTATUS handle_NtOpenProcessTokenEx(const syscall_context&, handle, ACCESS_MASK, ULONG, emulator_object<handle>);
    NTSTATUS handle_NtOpenThreadToken(const syscall_context&, handle, ACCESS_MASK, BOOLEAN, emulator_object<handle>);
    NTSTATUS handle_NtSetInformationThread(const syscall_context&, handle, THREADINFOCLASS, uint64_t, uint32_t);
    NTSTATUS handle_NtClose(const syscall_context&, handle);

    NTSTATUS handle_NtQueryObject(
        const syscall_context&,
        handle,
        OBJECT_INFORMATION_CLASS,
        emulator_pointer,
        ULONG,
        emulator_object<ULONG>
    );

    NTSTATUS handle_NtDeleteKey(const syscall_context&, handle);

    NTSTATUS handle_NtSetValueKey(
        const syscall_context&,
        handle,
        emulator_object<UNICODE_STRING<EmulatorTraits<Emu64>>>,
        ULONG,
        ULONG,
        uint64_t,
        ULONG
    );

    NTSTATUS handle_NtQueryValueKey(
        const syscall_context&,
        handle,
        emulator_object<UNICODE_STRING<EmulatorTraits<Emu64>>>,
        KEY_VALUE_INFORMATION_CLASS,
        uint64_t,
        ULONG,
        emulator_object<ULONG>
    );

    NTSTATUS handle_NtEnumerateKey(
        const syscall_context&,
        handle,
        ULONG,
        KEY_INFORMATION_CLASS,
        uint64_t,
        ULONG,
        emulator_object<ULONG>
    );

    NTSTATUS handle_NtQuerySecurityObject(
        const syscall_context&,
        handle,
        SECURITY_INFORMATION,
        emulator_pointer,
        ULONG,
        emulator_object<ULONG>
    );

    NTSTATUS handle_NtOpenKey(
        const syscall_context&,
        emulator_object<handle>,
        ACCESS_MASK,
        emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>>
    );

    NTSTATUS handle_NtCreateKey(
        const syscall_context&,
        emulator_object<handle>,
        ACCESS_MASK,
        emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>>,
        ULONG,
        emulator_object<UNICODE_STRING<EmulatorTraits<Emu64>>>,
        ULONG,
        emulator_object<ULONG>
    );

    NTSTATUS handle_NtQueryKey(
        const syscall_context&,
        handle,
        KEY_INFORMATION_CLASS,
        uint64_t,
        ULONG,
        emulator_object<ULONG>
    );

    NTSTATUS handle_NtDuplicateToken(
        const syscall_context&,
        handle,
        ACCESS_MASK,
        emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>>,
        BOOLEAN,
        TOKEN_TYPE,
        emulator_object<handle>
    );

    NTSTATUS handle_NtQuerySecurityAttributesToken(
        const syscall_context&,
        handle,
        emulator_object<UNICODE_STRING<EmulatorTraits<Emu64>>>,
        ULONG,
        uint64_t,
        ULONG,
        emulator_object<ULONG>
    );

    NTSTATUS handle_NtQueryInformationToken(
        const syscall_context&,
        handle,
        TOKEN_INFORMATION_CLASS,
        uint64_t,
        ULONG,
        emulator_object<ULONG>
    );

    NTSTATUS handle_NtAccessCheck(
        const syscall_context&,
        uint64_t,
        handle,
        ACCESS_MASK,
        emulator_object<EMU_GENERIC_MAPPING>,
        uint64_t,
        emulator_object<ULONG>,
        emulator_object<ACCESS_MASK>,
        emulator_object<NTSTATUS>
    );
}

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t original_address = 0x10000;

        const std::vector<uint8_t> world = {1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};

        template <typename T>
        void put(std::vector<uint8_t>& bytes, const size_t offset, const T value)
        {
            std::memcpy(bytes.data() + offset, &value, sizeof(value));
        }

        std::vector<token_query_input> inputs()
        {
            std::vector<uint8_t> user(28, 0xA5);
            put(user, 0, original_address + 16);
            put(user, 8, uint32_t{0});
            std::ranges::copy(world, user.begin() + 16);

            return {
                {
                    .information_class = 1,
                    .probe_status = 0xC0000023,
                    .original_address = original_address,
                    .bytes = user,
                },
                {
                    .information_class = 8,
                    .probe_status = 0xC0000023,
                    .original_address = original_address,
                    .bytes = {1, 0, 0, 0},
                },
                {.information_class = 9, .probe_status = 0xC0000003, .original_address = 0, .bytes = {}},
                {
                    .information_class = 20,
                    .probe_status = 0xC0000004,
                    .original_address = original_address,
                    .bytes = {0, 0, 0, 0},
                },
            };
        }

        struct access_ace
        {
            uint8_t type{};
            uint8_t flags{};
            uint32_t mask{1};
            std::vector<uint8_t> sid = world;
        };

        std::vector<token_query_input> access_inputs(const uint32_t group_attributes = 4)
        {
            auto values = inputs();
            std::vector<uint8_t> groups(36);

            put(groups, 0, uint32_t{1});
            put(groups, 8, original_address + 24);
            put(groups, 16, group_attributes);

            const std::vector<uint8_t> interactive = {1, 1, 0, 0, 0, 0, 0, 5, 4, 0, 0, 0};
            std::ranges::copy(interactive, groups.begin() + 24);

            values.push_back({
                .information_class = 2,
                .probe_status = 0xC0000023,
                .original_address = original_address,
                .bytes = groups,
            });

            values.push_back({
                .information_class = 11,
                .probe_status = 0xC0000023,
                .original_address = original_address,
                .bytes = {0, 0, 0, 0, 0, 0, 0, 0},
            });

            values.push_back({
                .information_class = 29,
                .probe_status = 0xC0000023,
                .original_address = original_address,
                .bytes = {0, 0, 0, 0},
            });

            return values;
        }

        struct snapshot_fixture
        {
            windows_emulator emu = create_empty_emulator();
            uint64_t memory = emu.memory.allocate_memory(0x3000, memory_permission::read_write);

            snapshot_fixture()
            {
                emu.process.primary_token.emplace(std::string(64, 'a'), inputs());
                reset();
            }

            void reset()
            {
                const std::vector<uint8_t> bytes(0x3000, 0xCC);
                emu.emu().write_memory(memory, bytes.data(), bytes.size());
            }

            syscall_context context()
            {
                return {.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
            }

            NTSTATUS query(const uint32_t info, const ULONG size, const handle token = CURRENT_PROCESS_TOKEN)
            {
                return syscalls::handle_NtQueryInformationToken(
                    context(),
                    token,
                    static_cast<TOKEN_INFORMATION_CLASS>(info),
                    memory + 0x1000,
                    size,
                    {emu.emu(), memory}
                );
            }

            NTSTATUS access(
                const std::vector<access_ace>& aces,
                const ULONG desired = 1,
                const ULONG capacity = 64,
                const handle token = CURRENT_PROCESS_TOKEN
            )
            {
                std::vector<uint8_t> acl(8);
                acl[0] = 2;
                put(acl, 4, static_cast<uint16_t>(aces.size()));

                for (const auto& ace : aces)
                {
                    const auto offset = acl.size();
                    acl.resize(offset + 8 + ace.sid.size());
                    acl[offset] = ace.type;
                    acl[offset + 1] = ace.flags;

                    put(acl, offset + 2, static_cast<uint16_t>(8 + ace.sid.size()));
                    put(acl, offset + 4, ace.mask);
                    std::memcpy(acl.data() + offset + 8, ace.sid.data(), ace.sid.size());
                }

                put(acl, 2, static_cast<uint16_t>(acl.size()));

                std::vector<uint8_t> sd(40);
                sd[0] = 1;

                put(sd, 2, uint16_t{4});
                put(sd, 8, memory + 0x1200);
                put(sd, 16, memory + 0x1200);
                put(sd, 32, memory + 0x1100);

                emu.emu().write_memory(memory + 0x1000, sd.data(), sd.size());
                emu.emu().write_memory(memory + 0x1100, acl.data(), acl.size());
                emu.emu().write_memory(memory + 0x1200, world.data(), world.size());
                emu.emu().write_memory(memory, capacity);

                emu.emu().write_memory(
                    memory + 0x100,
                    EMU_GENERIC_MAPPING{.GenericRead = 1, .GenericWrite = 2, .GenericExecute = 4, .GenericAll = 7}
                );

                return syscalls::handle_NtAccessCheck(
                    context(),
                    memory + 0x1000,
                    token,
                    desired,
                    {emu.emu(), memory + 0x100},
                    memory + 0x200,
                    {emu.emu(), memory},
                    {emu.emu(), memory + 8},
                    {emu.emu(), memory + 16}
                );
            }
        };

        std::vector<uint8_t> token_security(const std::vector<access_ace>& aces)
        {
            std::vector<uint8_t> bytes(52);
            bytes[0] = 1;

            put(bytes, 2, uint16_t{0x8004});
            put(bytes, 4, uint32_t{20});
            put(bytes, 8, uint32_t{32});
            put(bytes, 16, uint32_t{44});

            std::ranges::copy(world, bytes.begin() + 20);
            std::ranges::copy(world, bytes.begin() + 32);
            bytes[44] = 2;
            put(bytes, 48, static_cast<uint16_t>(aces.size()));

            for (const auto& ace : aces)
            {
                const auto offset = bytes.size();
                bytes.resize(offset + 8 + ace.sid.size());
                bytes[offset] = ace.type;
                bytes[offset + 1] = ace.flags;

                put(bytes, offset + 2, static_cast<uint16_t>(8 + ace.sid.size()));
                put(bytes, offset + 4, ace.mask);
                std::memcpy(bytes.data() + offset + 8, ace.sid.data(), ace.sid.size());
            }

            put(bytes, 46, static_cast<uint16_t>(bytes.size() - 44));

            return bytes;
        }

        std::vector<uint8_t> token_security(const uint8_t type = 0, const uint32_t mask = 0xf01ff)
        {
            return token_security(std::vector<access_ace>{{.type = type, .mask = mask}});
        }

        std::vector<token_query_input> maximum_inputs(const uint32_t group_attributes = 4)
        {
            auto values = access_inputs(group_attributes);

            values.push_back({
                .information_class = 3,
                .probe_status = 0xC0000023,
                .original_address = original_address,
                .bytes = {0, 0, 0, 0},
            });

            return values;
        }

        NTSTATUS duplicate_identification(
            snapshot_fixture& f,
            const handle source,
            const ACCESS_MASK access = 0x2000c,
            const SECURITY_IMPERSONATION_LEVEL level = SecurityIdentification,
            const ULONG flags = 0
        )
        {
            const OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>> attributes{
                .Length = sizeof(OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>),
                .Attributes = flags,
                .SecurityQualityOfService = f.memory + 0x380,
            };

            const SECURITY_QUALITY_OF_SERVICE qos{
                .Length = sizeof(SECURITY_QUALITY_OF_SERVICE),
                .ImpersonationLevel = level,
                .ContextTrackingMode = 1,
            };

            f.emu.emu().write_memory(f.memory + 0x300, attributes);
            f.emu.emu().write_memory(f.memory + 0x380, qos);

            return syscalls::handle_NtDuplicateToken(
                f.context(),
                source,
                access,
                {f.emu.emu(), f.memory + 0x300},
                FALSE,
                TokenImpersonation,
                {f.emu.emu(), f.memory + 40}
            );
        }
    }

    namespace
    {
        registry_profile deletion_profile()
        {
            registry_profile profile{.user_sid = "S-1-1-0"};
            registry_profile_key parent{.path = uR"(\Registry\Machine\Software\Owned)", .complete_values = true};

            parent.subkey_order = {"leaf", "long_sibling"};
            parent.subkey_information.emplace();
            parent.cached_information = std::vector<uint8_t>(sizeof(KEY_CACHED_INFORMATION));

            KEY_CACHED_INFORMATION cached{};
            cached.LastWriteTime.QuadPart = 41;
            cached.SubKeys = 2;
            cached.MaxNameLen = 24;
            cached.NameLength = 10;

            std::memcpy(parent.cached_information->data(), &cached, sizeof(cached));

            for (const auto& name : *parent.subkey_order)
            {
                const auto text = u8_to_u16(name);
                std::array<std::vector<uint8_t>, 2> information;

                for (size_t kind = 0; kind < 2; ++kind)
                {
                    const size_t header = kind == 0 ? 16 : 24;
                    information[kind].resize(header + text.size() * 2);
                    put(information[kind], 0, uint64_t{37});
                    put(information[kind], header - 4, static_cast<uint32_t>(text.size() * 2));

                    if (kind == 1)
                    {
                        put(information[kind], 12, UINT32_MAX);
                    }

                    std::memcpy(information[kind].data() + header, text.data(), text.size() * 2);
                }

                parent.subkey_information->push_back(std::move(information));

                registry_profile_key child{.path = parent.path / name, .complete_values = true};
                child.values.push_back({.name = "owned", .type = REG_BINARY, .data = {std::byte{7}}});
                child.value_order = {"owned"};
                child.subkey_order.emplace();
                child.subkey_information.emplace();

                profile.keys.push_back(std::move(child));
            }

            profile.keys.push_back(std::move(parent));

            return profile;
        }

        handle deletion_handle(snapshot_fixture& f, const std::filesystem::path& path, const uint32_t access = 0xf003f)
        {
            auto key = f.emu.registry.get_key({path});

            if (!key)
            {
                throw std::runtime_error("Missing deletion test key");
            }

            key->granted_access = access;

            return f.emu.process.registry_keys.store(std::move(*key));
        }
    }

    TEST(TokenSnapshotTest, RegistryDeletionPreservesAccessAndSharedHandleLifetime)
    {
        snapshot_fixture f;
        const auto profile = deletion_profile();
        const auto path = profile.keys[0].path;

        f.emu.registry = registry_manager{profile};

        const auto writer = deletion_handle(f, path);
        const auto reader = deletion_handle(f, path, 0x20019);
        const auto parent = deletion_handle(f, path.parent_path());
        const auto duplicate = f.emu.process.registry_keys.duplicate(writer);

        ASSERT_TRUE(duplicate);

        const std::weak_ptr<registry_key_lifetime> lifetime = f.emu.process.registry_keys.get(writer)->lifetime;
        EXPECT_EQ(f.emu.process.registry_keys.get(reader)->lifetime, lifetime.lock());
        EXPECT_EQ(syscalls::handle_NtDeleteKey(f.context(), {}), STATUS_INVALID_HANDLE);
        EXPECT_EQ(syscalls::handle_NtDeleteKey(f.context(), reader), STATUS_ACCESS_DENIED);
        EXPECT_EQ(syscalls::handle_NtDeleteKey(f.context(), parent), STATUS_CANNOT_DELETE);
        ASSERT_EQ(syscalls::handle_NtDeleteKey(f.context(), writer), STATUS_SUCCESS);
        EXPECT_FALSE(f.emu.registry.get_key({path}));
        EXPECT_EQ(syscalls::handle_NtDeleteKey(f.context(), writer), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtDeleteKey(f.context(), reader), STATUS_ACCESS_DENIED);

        for (const auto h : {writer, reader, *duplicate})
        {
            for (ULONG info = 0; info <= 6; ++info)
            {
                f.reset();

                EXPECT_EQ(
                    syscalls::handle_NtQueryKey(
                        f.context(),
                        h,
                        static_cast<KEY_INFORMATION_CLASS>(info),
                        f.memory + 0x1000,
                        1024,
                        {f.emu.emu(), f.memory}
                    ),
                    STATUS_KEY_DELETED
                );

                EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 0xccccccccu);
                EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1000), 0xccccccccccccccccull);
            }

            EXPECT_EQ(
                syscalls::handle_NtQueryKey(
                    f.context(), h, KeyHandleTagsInformation, f.memory + 0x1000, 4, {f.emu.emu(), f.memory}
                ),
                STATUS_SUCCESS
            );

            EXPECT_EQ(
                syscalls::handle_NtEnumerateKey(
                    f.context(), h, 0, KeyBasicInformation, f.memory + 0x1000, 1024, {f.emu.emu(), f.memory}
                ),
                STATUS_KEY_DELETED
            );

            EXPECT_EQ(
                syscalls::handle_NtQuerySecurityObject(
                    f.context(), h, 7, f.memory + 0x1000, 1024, {f.emu.emu(), f.memory}
                ),
                STATUS_KEY_DELETED
            );
        }

        f.emu.emu().write_memory(f.memory + 0x100, UNICODE_STRING<EmulatorTraits<Emu64>>{});

        f.emu.emu().write_memory(
            f.memory + 0x200,
            OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>{
                .Length = 48,
                .RootDirectory = writer.bits,
                .ObjectName = f.memory + 0x100,
                .Attributes = 0x40,
            }
        );

        EXPECT_EQ(
            syscalls::handle_NtOpenKey(f.context(), {f.emu.emu(), f.memory}, 0x20019, {f.emu.emu(), f.memory + 0x200}),
            STATUS_KEY_DELETED
        );

        EXPECT_EQ(syscalls::handle_NtClose(f.context(), writer), STATUS_SUCCESS);
        EXPECT_FALSE(lifetime.expired());
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), reader), STATUS_SUCCESS);
        EXPECT_FALSE(lifetime.expired());
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), *duplicate), STATUS_SUCCESS);
        EXPECT_TRUE(lifetime.expired());
        EXPECT_EQ(syscalls::handle_NtDeleteKey(f.context(), writer), STATUS_INVALID_HANDLE);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), parent), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.process.registry_keys.size(), 0u);
        EXPECT_EQ(profile.keys[0].values.size(), 1u);
    }

    TEST(TokenSnapshotTest, RegistryDeletionUpdatesEnumerationAndNativeCachedMetadata)
    {
        snapshot_fixture f;
        const auto profile = deletion_profile();
        const auto parent_path = profile.keys.back().path;

        f.emu.registry = registry_manager{profile};

        const auto parent = deletion_handle(f, parent_path);
        const auto sibling = deletion_handle(f, parent_path / "long_sibling");
        const auto leaf = deletion_handle(f, parent_path / "leaf");

        for (const auto [h, remaining] : {std::pair{sibling, 1u}, std::pair{leaf, 0u}})
        {
            ASSERT_EQ(syscalls::handle_NtDeleteKey(f.context(), h), STATUS_SUCCESS);

            const auto* key = f.emu.process.registry_keys.get(parent);
            EXPECT_EQ(f.emu.registry.get_sub_key_count(*key), remaining);

            EXPECT_EQ(
                syscalls::handle_NtQueryKey(
                    f.context(),
                    parent,
                    KeyCachedInformation,
                    f.memory + 0x1000,
                    sizeof(KEY_CACHED_INFORMATION),
                    {f.emu.emu(), f.memory}
                ),
                STATUS_SUCCESS
            );

            const auto cached = f.emu.emu().read_memory<KEY_CACHED_INFORMATION>(f.memory + 0x1000);
            EXPECT_EQ(cached.SubKeys, remaining);
            EXPECT_EQ(cached.MaxNameLen, remaining ? 24u : 0u);
            EXPECT_EQ(cached.LastWriteTime.QuadPart, 41);

            const auto* record = f.emu.registry.get_sub_key_information(*key, 0, 0);

            if (remaining)
            {
                ASSERT_NE(record, nullptr);
                EXPECT_EQ(*record, (*profile.keys.back().subkey_information)[0][0]);
                EXPECT_EQ(f.emu.registry.get_sub_key_name(*key, 0), "leaf");
            }
            else
            {
                EXPECT_EQ(record, nullptr);
                EXPECT_FALSE(f.emu.registry.get_sub_key_name(*key, 0));
            }

            EXPECT_EQ(syscalls::handle_NtClose(f.context(), h), STATUS_SUCCESS);
        }

        EXPECT_EQ(syscalls::handle_NtClose(f.context(), parent), STATUS_SUCCESS);
    }

    TEST(TokenSnapshotTest, RegistryDeletionUnknownCoverageDoesNotMutateAndSnapshotsStayGuarded)
    {
        for (const bool missing_parent_order : {false, true})
        {
            snapshot_fixture f;
            auto profile = deletion_profile();
            auto& incomplete = missing_parent_order ? profile.keys.back() : profile.keys[0];

            incomplete.subkey_order.reset();
            incomplete.subkey_information.reset();
            f.emu.registry = registry_manager{profile};

            const auto path = profile.keys[0].path;
            const auto key = deletion_handle(f, path);

            EXPECT_THROW(syscalls::handle_NtDeleteKey(f.context(), key), std::runtime_error);
            EXPECT_TRUE(f.emu.registry.get_key({path}));
            EXPECT_FALSE(f.emu.process.registry_keys.get(key)->is_deleted());

            utils::buffer_serializer buffer;
            EXPECT_THROW(f.emu.registry.serialize_runtime_state(buffer), std::runtime_error);
            EXPECT_EQ(syscalls::handle_NtClose(f.context(), key), STATUS_SUCCESS);
        }
    }

    TEST(TokenSnapshotTest, RegistryInheritOnlyGenericRightsDoNotGrantOrDeny)
    {
        auto rows = access_inputs();
        std::vector<uint8_t> integrity(28);

        put(integrity, 0, original_address + 16);
        put(integrity, 8, uint32_t{0x60});

        const std::vector<uint8_t> medium = {1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0};
        std::ranges::copy(medium, integrity.begin() + 16);

        rows.push_back({
            .information_class = 25,
            .probe_status = 0xC0000023,
            .original_address = original_address,
            .bytes = integrity,
        });

        rows.push_back({
            .information_class = 3,
            .probe_status = 0xC0000023,
            .original_address = original_address,
            .bytes = {0, 0, 0, 0},
        });

        const primary_token_snapshot token{std::string(64, 'a'), rows};

        const auto descriptor = [](const std::vector<access_ace>& aces) {
            std::vector<uint8_t> bytes(52);
            bytes[0] = 1;

            put(bytes, 2, uint16_t{0x8004});
            put(bytes, 4, uint32_t{20});
            put(bytes, 8, uint32_t{32});
            put(bytes, 16, uint32_t{44});

            const std::vector<uint8_t> system = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
            std::ranges::copy(system, bytes.begin() + 20);
            std::ranges::copy(system, bytes.begin() + 32);
            bytes[44] = 2;
            put(bytes, 48, static_cast<uint16_t>(aces.size()));

            for (const auto& ace : aces)
            {
                const auto offset = bytes.size();
                bytes.resize(offset + 8 + ace.sid.size());
                bytes[offset] = ace.type;
                bytes[offset + 1] = ace.flags;

                put(bytes, offset + 2, static_cast<uint16_t>(8 + ace.sid.size()));
                put(bytes, offset + 4, ace.mask);
                std::memcpy(bytes.data() + offset + 8, ace.sid.data(), ace.sid.size());
            }

            put(bytes, 46, static_cast<uint16_t>(bytes.size() - 44));

            return bytes;
        };

        for (const uint32_t generic : {0x10000000u, 0xc0000000u, 0xc0010000u})
        {
            const auto only = descriptor({{.flags = 0xa, .mask = generic}});
            EXPECT_FALSE(token.registry_access_allowed(only, 1));
            EXPECT_EQ(token.registry_maximum_access(only), 0u);

            const auto ignored_deny = descriptor({{.type = 1, .flags = 0xa, .mask = generic}, {.mask = 0x20019}});
            EXPECT_TRUE(token.registry_access_allowed(ignored_deny, 1));
            EXPECT_EQ(token.registry_maximum_access(ignored_deny), 0x20019u);

            const auto effective_deny = descriptor({{.flags = 0xa, .mask = generic}, {.type = 1, .mask = 0x20019}});
            EXPECT_FALSE(token.registry_access_allowed(effective_deny, 1));
            EXPECT_EQ(token.registry_maximum_access(effective_deny), 0u);

            const auto effective_generic = descriptor({{.flags = 2, .mask = generic}});
            EXPECT_THROW(token.registry_access_allowed(effective_generic, 1), std::invalid_argument);
            EXPECT_THROW(token.registry_maximum_access(effective_generic), std::invalid_argument);

            auto malformed = only;
            malformed[61] = 15;

            EXPECT_THROW(validate_registry_security_descriptor(malformed), std::invalid_argument);
        }
    }

    TEST(TokenSnapshotTest, RegistryEmptySaclKeepsDaclBytesAndRejectsUnsupportedPolicy)
    {
        auto descriptor = token_security({{.mask = 0x20019}});
        const auto before = descriptor;
        const auto offset = static_cast<uint32_t>(descriptor.size());

        descriptor.resize(descriptor.size() + 8);

        put(descriptor, 2, uint16_t{0x8014});
        put(descriptor, 12, offset);
        put(descriptor, offset, uint64_t{0x0000000000080002ull});

        EXPECT_NO_THROW(validate_registry_security_descriptor(descriptor));

        EXPECT_TRUE(
            std::ranges::equal(std::span{before}.subspan(20), std::span{descriptor}.subspan(20, before.size() - 20))
        );

        for (const auto index : {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u})
        {
            auto malformed = descriptor;
            malformed[offset + index] ^= 1;

            EXPECT_THROW(validate_registry_security_descriptor(malformed), std::invalid_argument);
        }

        for (const auto invalid : {4u, offset + 1, 0xfffffffcu})
        {
            auto malformed = descriptor;
            put(malformed, 12, invalid);

            EXPECT_THROW(validate_registry_security_descriptor(malformed), std::invalid_argument);
        }

        auto malformed = descriptor;
        put(malformed, 2, uint16_t{0x8004});

        EXPECT_THROW(validate_registry_security_descriptor(malformed), std::invalid_argument);

        descriptor.pop_back();
        EXPECT_THROW(validate_registry_security_descriptor(descriptor), std::invalid_argument);
    }

    TEST(TokenSnapshotTest, InheritedIdentityChangesOnlyStatisticsTokenId)
    {
        auto rows = inputs();
        std::vector<uint8_t> statistics(56);

        put(statistics, 0, uint64_t{41});
        put(statistics, 8, uint64_t{42});
        put(statistics, 24, uint32_t{1});
        put(statistics, 48, uint64_t{43});

        rows.push_back({
            .information_class = 10,
            .probe_status = 0xC0000023,
            .original_address = original_address,
            .bytes = statistics,
        });

        primary_token_snapshot parent{std::string(64, 'a'), rows};
        parent.set_attribute_errors(std::string(64, 'b'), {{u"WIN://SYSAPPID"}, {u"WIN://PKG"}});

        const auto child = parent.inherit(256, 388, 44);
        EXPECT_EQ(child.inheritance().parent_token_id, 41u);
        EXPECT_EQ(child.inheritance().token_id, 44u);
        EXPECT_EQ(child.source_sha256(), parent.source_sha256());
        EXPECT_EQ(child.attribute_errors_source(), parent.attribute_errors_source());
        EXPECT_TRUE(child.attribute_query_missing({u"WIN://SYSAPPID"}));
        EXPECT_FALSE(child.attribute_query_missing({u"TSA://ProcUnique"}));
        EXPECT_FALSE(child.attribute_query_missing({}));

        for (auto row : rows)
        {
            EXPECT_EQ(parent.find(row.information_class)->input().bytes, row.bytes);

            if (row.information_class == 10)
            {
                put(row.bytes, 0, uint64_t{44});
            }

            EXPECT_EQ(child.find(row.information_class)->input().bytes, row.bytes);
            EXPECT_EQ(child.find(row.information_class)->input().probe_status, row.probe_status);
            EXPECT_EQ(child.find(row.information_class)->input().original_address, row.original_address);
        }

        EXPECT_THROW(parent.inherit(256, 256, 44), std::invalid_argument);
        EXPECT_THROW(parent.inherit(256, 388, 41), std::invalid_argument);
        EXPECT_THROW(parent.inherit(256, 388, 0), std::invalid_argument);
        EXPECT_THROW(child.inherit(388, 520, 45), std::invalid_argument);

        const primary_token_snapshot missing{std::string(64, 'a'), inputs()};
        EXPECT_THROW(missing.inherit(256, 388, 44), std::invalid_argument);

        auto emu = create_empty_emulator();
        emu.process.primary_token.emplace(child);

        utils::buffer_serializer state;
        EXPECT_THROW(emu.process.serialize(state, nullptr), std::runtime_error);

        utils::buffer_deserializer reader{state};
        emulator_thread* thread = nullptr;

        EXPECT_THROW(emu.process.deserialize(reader, thread), std::runtime_error);
    }

    TEST(TokenSnapshotTest, OriginalFieldsRelocateWithoutChangingCapturedBytes)
    {
        const auto rows = inputs();
        const token_query_layout layout{rows[0]};

        EXPECT_EQ(layout.relocate(original_address), rows[0].bytes);

        const auto moved = layout.relocate(0x20000);
        uint64_t pointer{};

        std::memcpy(&pointer, moved.data(), sizeof(pointer));
        EXPECT_EQ(pointer, 0x20010u);
        EXPECT_EQ(layout.sid_at(0), world);
        EXPECT_EQ(layout.input().bytes, rows[0].bytes);
    }

    TEST(TokenSnapshotTest, CapturedPrimaryTokenCreatesNonImpersonatingThreads)
    {
        snapshot_fixture f;

        static_assert(offsetof(TEB64, IsImpersonating) == 0x179C);

        for (const bool initial : {true, false})
        {
            emulator_thread thread{f.emu.memory, f.emu.process, 0, 0, 0x100000, 0, 8, initial};
            EXPECT_EQ(thread.teb64->read().IsImpersonating, 0u);
        }
    }

    TEST(TokenSnapshotTest, DefaultThreadIsNotImpersonating)
    {
        auto emu = create_empty_emulator();
        emulator_thread thread{emu.memory, emu.process, 0, 0, 0x100000, 0, 8, true};

        EXPECT_EQ(thread.teb64->read().IsImpersonating, 0u);
    }

    TEST(TokenSnapshotTest, RejectsMalformedIdentitiesClassesAndPointers)
    {
        EXPECT_THROW((primary_token_snapshot{"bad", inputs()}), std::invalid_argument);

        auto values = inputs();
        values.push_back(values[0]);

        EXPECT_THROW((primary_token_snapshot{std::string(64, 'a'), values}), std::invalid_argument);

        values = inputs();
        values[1].bytes[0] = 2;

        EXPECT_THROW((primary_token_snapshot{std::string(64, 'a'), values}), std::invalid_argument);

        values = inputs();
        put(values[0].bytes, 0, original_address + 8);

        EXPECT_THROW((primary_token_snapshot{std::string(64, 'a'), values}), std::invalid_argument);

        values = inputs();
        values[0].bytes.pop_back();

        EXPECT_THROW((primary_token_snapshot{std::string(64, 'a'), values}), std::invalid_argument);

        values = inputs();
        values[0].information_class = 999;

        EXPECT_THROW((primary_token_snapshot{std::string(64, 'a'), values}), std::invalid_argument);
    }

    TEST(TokenSnapshotTest, NativeQueryWritesOnlyFieldsAndActualSize)
    {
        snapshot_fixture f;
        ASSERT_EQ(f.query(1, 128), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 28u);
        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1000), f.memory + 0x1010);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 0x1008), 0u);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 0x100C), 0xCCCCCCCCu);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 0x101C), 0xCCCCCCCCu);
    }

    TEST(TokenSnapshotTest, RecordedLengthStatusesRemainDistinct)
    {
        snapshot_fixture f;

        for (const ULONG size : {0u, 27u})
        {
            f.reset();
            EXPECT_EQ(f.query(1, size), STATUS_BUFFER_TOO_SMALL);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 28u);
            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1000), 0xCCCCCCCCCCCCCCCCull);
        }

        for (const ULONG size : {0u, 3u, 8u, 4096u})
        {
            f.reset();
            EXPECT_EQ(f.query(20, size), STATUS_INFO_LENGTH_MISMATCH);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 4u);
            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1000), 0xCCCCCCCCCCCCCCCCull);
        }

        EXPECT_EQ(f.query(20, 4), STATUS_SUCCESS);
    }

    TEST(TokenSnapshotTest, CapturedNullTrustLevelKeepsTheNativeWriteExtent)
    {
        snapshot_fixture f;
        auto values = inputs();

        values.push_back({
            .information_class = 41,
            .probe_status = 0xC0000023,
            .original_address = original_address,
            .bytes = std::vector<uint8_t>(8),
        });

        f.emu.process.primary_token.emplace(std::string(64, 'b'), values);

        for (const ULONG size : {0u, 1u, 7u, 8u, 16u, 76u, 4096u})
        {
            f.reset();
            EXPECT_EQ(f.query(41, size), size < 8 ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 8u);
            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1000), size < 8 ? 0xCCCCCCCCCCCCCCCCull : 0ull);
            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1008), 0xCCCCCCCCCCCCCCCCull);
        }

        for (const auto& bytes : {std::vector<uint8_t>(4), std::vector<uint8_t>(16), std::vector<uint8_t>(8, 1)})
        {
            values.back().bytes = bytes;
            EXPECT_THROW((primary_token_snapshot{std::string(64, 'b'), values}), std::invalid_argument);
        }
    }

    TEST(TokenSnapshotTest, DisabledBnoIsolationPreservesPaddingAndCapacity)
    {
        snapshot_fixture f;
        auto values = inputs();
        std::vector<uint8_t> bytes(16, 0xA5);

        std::fill_n(bytes.begin(), 9, 0);

        values.push_back(
            {.information_class = 44, .probe_status = 0xC0000023, .original_address = original_address, .bytes = bytes}
        );

        f.emu.process.primary_token.emplace(std::string(64, 'b'), values);

        for (const ULONG size : {0u, 1u, 7u, 8u, 9u, 15u, 16u, 17u, 76u, 288u, 4096u})
        {
            f.reset();
            EXPECT_EQ(f.query(44, size), size < 16 ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 16u);

            for (size_t offset = 0; offset < 32; ++offset)
            {
                const auto expected = size >= 16 && offset < 9 ? 0u : 0xCCu;
                EXPECT_EQ(f.emu.emu().read_memory<uint8_t>(f.memory + 0x1000 + offset), expected);
            }
        }

        for (const auto offset : {0u, 8u})
        {
            values.back().bytes = bytes;
            values.back().bytes[offset] = 1;

            EXPECT_THROW((primary_token_snapshot{std::string(64, 'b'), values}), std::invalid_argument);
        }

        values.back().bytes.resize(15);
        EXPECT_THROW((primary_token_snapshot{std::string(64, 'b'), values}), std::invalid_argument);
    }

    TEST(TokenSnapshotTest, MissingClassAndImpersonationNeverUseDefaultFields)
    {
        snapshot_fixture f;
        EXPECT_EQ(f.query(3, 4096), STATUS_NOT_SUPPORTED);
        EXPECT_EQ(f.query(1, 4096, DUMMY_IMPERSONATION_TOKEN), STATUS_NOT_SUPPORTED);
        EXPECT_EQ(f.query(1, 4096, CURRENT_THREAD_TOKEN), STATUS_NO_TOKEN);
        EXPECT_EQ(f.query(9, 4096), STATUS_INVALID_INFO_CLASS);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 0xCCCCCCCCu);
        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1000), 0xCCCCCCCCCCCCCCCCull);
    }

    TEST(TokenSnapshotTest, InvalidOutputAndOverlapDoNotPartiallyWrite)
    {
        snapshot_fixture f;
        ASSERT_TRUE(f.emu.memory.protect_memory(f.memory + 0x1000, 0x1000, memory_permission::read));
        EXPECT_EQ(f.query(1, 4096), STATUS_ACCESS_VIOLATION);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 0xCCCCCCCCu);

        EXPECT_EQ(
            syscalls::handle_NtQueryInformationToken(
                f.context(), CURRENT_PROCESS_TOKEN, TokenUser, f.memory + 0x2000, 128, {f.emu.emu(), f.memory + 0x2008}
            ),
            STATUS_NOT_SUPPORTED
        );

        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x2000), 0xCCCCCCCCCCCCCCCCull);
    }

    TEST(TokenSnapshotTest, UnknownAccessPolicyDoesNotGrantDefaultWorldRights)
    {
        snapshot_fixture f;

        const auto status = syscalls::handle_NtAccessCheck(
            f.context(),
            0,
            CURRENT_PROCESS_TOKEN,
            1,
            {f.emu.emu(), f.memory + 0x100},
            0,
            {f.emu.emu(), f.memory},
            {f.emu.emu(), f.memory + 8},
            {f.emu.emu(), f.memory + 16}
        );

        EXPECT_EQ(status, STATUS_NOT_SUPPORTED);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 0xCCCCCCCCu);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), 0xCCCCCCCCu);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), 0xCCCCCCCCu);
    }

    TEST(TokenSnapshotTest, SnapshotGuardsPrecedeStateMutation)
    {
        snapshot_fixture f;
        utils::buffer_serializer buffer{};

        EXPECT_THROW(f.emu.serialize(buffer), std::runtime_error);
        EXPECT_THROW(f.emu.save_snapshot(), std::runtime_error);
        EXPECT_THROW(f.emu.restore_snapshot(), std::runtime_error);
        EXPECT_EQ(f.emu.process.primary_token->source_sha256(), std::string(64, 'a'));
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 0xCCCCCCCCu);
    }

    TEST(TokenSnapshotTest, CapturedDaclMatchesNativeOrderingAndOutputContracts)
    {
        struct access_case
        {
            std::vector<access_ace> aces;
            ULONG desired{1};
            bool allowed{};
        };

        const std::vector<access_case> cases = {
            {.aces = {{}}, .allowed = true},
            {.aces = {{.type = 1}}},
            {.aces = {{}, {.type = 1}}, .allowed = true},
            {.aces = {{.type = 1}, {}}},
            {.aces = {{}}, .desired = 3},
            {.aces = {}},
            {.aces = {{.flags = 8}}},
            {.aces = {{.mask = 0x10000000}}},
        };

        for (const auto& value : cases)
        {
            snapshot_fixture f;
            f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs());

            EXPECT_EQ(f.access(value.aces, value.desired), STATUS_SUCCESS);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 64u);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), value.allowed ? value.desired : 0u);

            EXPECT_EQ(
                f.emu.emu().read_memory<NTSTATUS>(f.memory + 16), value.allowed ? STATUS_SUCCESS : STATUS_ACCESS_DENIED
            );

            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x200), 0u);
            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x208), 0xCCCCCCCCCCCCCCCCull);
        }
    }

    TEST(TokenSnapshotTest, CapturedGroupsRespectEnabledAndDenyOnlyAttributes)
    {
        const std::vector<uint8_t> interactive = {1, 1, 0, 0, 0, 0, 0, 5, 4, 0, 0, 0};

        for (const uint32_t attributes : {0u, 4u, 16u})
        {
            snapshot_fixture f;
            f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs(attributes));

            EXPECT_EQ(f.access({{.sid = interactive}}), STATUS_SUCCESS);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), attributes == 4 ? 1u : 0u);

            f.reset();
            EXPECT_EQ(f.access({{.type = 1, .sid = interactive}, {}}), STATUS_SUCCESS);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), attributes == 0 ? 1u : 0u);
        }
    }

    TEST(TokenSnapshotTest, CapturedDaclLimitsAreExplicitAndDoNotWriteResults)
    {
        snapshot_fixture f;
        f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs());

        EXPECT_EQ(f.access({{}}, 1, 12), STATUS_BUFFER_TOO_SMALL);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 20u);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), 0xCCCCCCCCu);
        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x200), 0xCCCCCCCCCCCCCCCCull);

        for (const ULONG right : {0x20000u, 0x40000u, 0x80000u, 0x1000000u, 0x2000000u, 0x80000000u})
        {
            EXPECT_EQ(f.access({{}}, right), STATUS_NOT_SUPPORTED);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), 0xCCCCCCCCu);
        }

        EXPECT_EQ(f.access({{.type = 9}}), STATUS_NOT_SUPPORTED);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), 0xCCCCCCCCu);
    }

    TEST(TokenSnapshotTest, QueryHandlesOwnRightsAndCloseIndependentlyOfPseudoTokens)
    {
        snapshot_fixture f;

        EXPECT_EQ(
            syscalls::handle_NtOpenProcessToken(f.context(), CURRENT_PROCESS, 8, {f.emu.emu(), f.memory + 32}),
            STATUS_SUCCESS
        );

        const auto first = f.emu.emu().read_memory<handle>(f.memory + 32);
        EXPECT_NE(first, CURRENT_PROCESS_TOKEN);
        EXPECT_EQ(f.emu.process.token_handles.size(), 1u);
        EXPECT_EQ(f.query(1, 128, first), STATUS_SUCCESS);
        EXPECT_EQ(f.query(7, 128, first), STATUS_ACCESS_DENIED);

        EXPECT_EQ(
            syscalls::handle_NtOpenProcessToken(f.context(), CURRENT_PROCESS, 0x18, {f.emu.emu(), f.memory + 32}),
            STATUS_SUCCESS
        );

        const auto second = f.emu.emu().read_memory<handle>(f.memory + 32);
        EXPECT_NE(first, second);
        EXPECT_EQ(f.emu.process.token_handles.size(), 2u);

        f.emu.emu().write_memory(f.memory, ULONG{64});

        const auto status = syscalls::handle_NtAccessCheck(
            f.context(),
            0,
            first,
            1,
            {f.emu.emu(), f.memory + 0x100},
            f.memory + 0x200,
            {f.emu.emu(), f.memory},
            {f.emu.emu(), f.memory + 8},
            {f.emu.emu(), f.memory + 16}
        );

        EXPECT_EQ(status, static_cast<NTSTATUS>(0xC000005C));
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), 0xCCCCCCCCu);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 0x200), 0u);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 0x204), 0xCCCCCCCCu);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), first), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), first), STATUS_INVALID_HANDLE);
        EXPECT_EQ(f.query(1, 128, first), STATUS_INVALID_HANDLE);
        EXPECT_EQ(f.query(1, 128, second), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), second), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
    }

    TEST(TokenSnapshotTest, RegistryUserOwnerPreservesImplicitRightsAndDaclDecisions)
    {
        auto values = access_inputs();
        std::vector<uint8_t> integrity(28);

        put(integrity, 0, original_address + 16);
        put(integrity, 8, uint32_t{0x60});

        const std::vector<uint8_t> medium{1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0};
        std::ranges::copy(medium, integrity.begin() + 16);

        values.push_back({
            .information_class = 25,
            .probe_status = 0xC0000023,
            .original_address = original_address,
            .bytes = integrity,
        });

        values.push_back({
            .information_class = 3,
            .probe_status = 0xC0000023,
            .original_address = original_address,
            .bytes = {0, 0, 0, 0},
        });

        primary_token_snapshot token{std::string(64, 'a'), values};
        EXPECT_EQ(token.registry_maximum_access(token_security(0, 0xf003f)), 0xf003fu);
        EXPECT_EQ(token.registry_maximum_access(token_security(1, 0xf003f)), 0x60000u);

        auto empty = token_security(0, 0);
        empty.resize(52);
        put(empty, 46, uint16_t{8});
        put(empty, 48, uint16_t{0});

        EXPECT_EQ(token.registry_maximum_access(empty), 0x60000u);

        const std::vector<uint8_t> system{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
        std::ranges::copy(system, empty.begin() + 20);

        EXPECT_EQ(token.registry_maximum_access(empty), 0u);

        const std::vector<uint8_t> interactive{1, 1, 0, 0, 0, 0, 0, 5, 4, 0, 0, 0};
        std::ranges::copy(interactive, empty.begin() + 20);

        EXPECT_THROW(token.registry_maximum_access(empty), std::invalid_argument);

        auto special = token_security(1, 0xf003f);
        const std::vector<uint8_t> owner_rights{1, 1, 0, 0, 0, 0, 0, 3, 4, 0, 0, 0};

        std::ranges::copy(owner_rights, special.begin() + 60);
        EXPECT_THROW(token.registry_maximum_access(special), std::invalid_argument);
    }

    TEST(TokenSnapshotTest, SecuredRegistryRelativeOpenPreservesAccessDecisions)
    {
        auto values = access_inputs();
        std::vector<uint8_t> integrity(28);

        put(integrity, 0, original_address + 16);
        put(integrity, 8, uint32_t{0x60});

        const std::vector<uint8_t> medium = {1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0};
        std::ranges::copy(medium, integrity.begin() + 16);

        values.push_back({
            .information_class = 25,
            .probe_status = 0xC0000023,
            .original_address = original_address,
            .bytes = integrity,
        });

        values.push_back({
            .information_class = 3,
            .probe_status = 0xC0000023,
            .original_address = original_address,
            .bytes = {0, 0, 0, 0},
        });

        for (const ULONG flags : {0x40u, 0x240u, 0x440u, 0x640u})
        {
            for (const ULONG access :
                 {1u,
                  4u,
                  0x10000u,
                  0x20019u,
                  0x20119u,
                  0x20219u,
                  0x20319u,
                  0x20006u,
                  0x2001fu,
                  0x3001fu,
                  0xf003fu,
                  0x02000000u,
                  0x82000000u})
            {
                for (const unsigned policy : {0u, 1u, 2u})
                {
                    if (policy == 2 && access != 0x82000000)
                    {
                        continue;
                    }

                    const bool deny = policy != 0;
                    snapshot_fixture f;

                    f.emu.process.primary_token.emplace(std::string(64, 'a'), values);

                    auto descriptor = token_security(policy == 1 ? 1 : 0, policy == 2 ? 0x20000 : 0xf003f);
                    const std::vector<uint8_t> system = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};

                    std::ranges::copy(system, descriptor.begin() + 20);

                    const std::u16string path = u"\\Registry\\Machine\\Software\\Contract";
                    const std::u16string parent_path = u"\\Registry\\Machine\\Software";
                    const std::u16string relative_path = u"Contract\\";
                    registry_profile profile{.user_sid = "S-1-1-0"};

                    profile.keys.push_back({.path = parent_path, .status = 0, .complete_values = true});

                    profile.keys.push_back({
                        .path = path,
                        .status = 0,
                        .complete_values = true,
                        .security = registry_key_security{
                            .token_sha256 = std::string(64, 'a'),
                            .source_sha256 = std::string(64, 'b'),
                            .descriptor = descriptor,
                        },
                    });

                    f.emu.registry = registry_manager{profile};

                    auto parent_key = f.emu.registry.get_key({parent_path});
                    ASSERT_TRUE(parent_key.has_value());

                    const auto parent = f.emu.process.registry_keys.store(std::move(*parent_key));
                    emulator_thread thread{f.emu.memory, f.emu.process, 0, 0, 0x100000, 0, 8, true};

                    f.emu.vcpu(0).active_thread = &thread;

                    f.emu.emu().write_memory(
                        f.memory + 0x800, relative_path.data(), relative_path.size() * sizeof(char16_t)
                    );

                    f.emu.emu().write_memory(
                        f.memory + 0x100,
                        UNICODE_STRING<EmulatorTraits<Emu64>>{
                            .Length = static_cast<USHORT>(relative_path.size() * 2),
                            .MaximumLength = static_cast<USHORT>(relative_path.size() * 2),
                            .Buffer = f.memory + 0x800,
                        }
                    );

                    f.emu.emu().write_memory(
                        f.memory + 0x200,
                        OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>{
                            .Length = 48,
                            .RootDirectory = parent.bits,
                            .ObjectName = f.memory + 0x100,
                            .Attributes = flags,
                        }
                    );

                    if (access & 0x300u)
                    {
                        f.emu.process.is_wow64_process = true;

                        EXPECT_THROW(
                            syscalls::handle_NtOpenKey(
                                f.context(), {f.emu.emu(), f.memory}, access, {f.emu.emu(), f.memory + 0x200}
                            ),
                            std::runtime_error
                        );

                        f.emu.process.is_wow64_process = false;
                    }

                    const auto status = syscalls::handle_NtOpenKey(
                        f.context(), {f.emu.emu(), f.memory}, access, {f.emu.emu(), f.memory + 0x200}
                    );

                    EXPECT_EQ(status, deny ? STATUS_ACCESS_DENIED : STATUS_SUCCESS);

                    const auto opened = f.emu.emu().read_memory<handle>(f.memory);

                    if (deny)
                    {
                        EXPECT_EQ(opened.bits, 0u);
                        EXPECT_EQ(f.emu.process.registry_keys.size(), 1u);
                    }
                    else
                    {
                        ASSERT_NE(f.emu.process.registry_keys.get(opened), nullptr);

                        EXPECT_EQ(
                            f.emu.process.registry_keys.get(opened)->granted_access,
                            (access & 0x02000000) ? 0xf003fu : access & ~0x300u
                        );

                        EXPECT_EQ(syscalls::handle_NtClose(f.context(), opened), STATUS_SUCCESS);
                    }

                    EXPECT_EQ(syscalls::handle_NtClose(f.context(), parent), STATUS_SUCCESS);

                    f.emu.vcpu(0).active_thread = nullptr;
                }
            }
        }
    }

    TEST(TokenSnapshotTest, RegistryCreateWithMissingParentPreservesNativeFailure)
    {
        const std::filesystem::path base{uR"(\Registry\Machine\Software\Owned)"};

        for (const bool relative : {false, true})
        {
            for (const unsigned parent_state : {0u, 1u, 2u})
            {
                snapshot_fixture f;
                registry_profile profile{.user_sid = "S-1-1-0"};

                profile.keys.push_back({.path = base, .complete_values = true});

                if (parent_state != 2)
                {
                    profile.keys.push_back({.path = base / "Missing", .status = parent_state == 0 ? 0xc0000034u : 0u});
                }

                profile.keys.push_back({.path = base / "Missing" / "Leaf", .status = 0xc0000034});
                f.emu.registry = registry_manager{profile};

                auto parent_key = f.emu.registry.get_key({base});
                ASSERT_TRUE(parent_key);

                const auto parent = f.emu.process.registry_keys.store(std::move(*parent_key));

                const auto name = relative ? std::u16string{uR"(Missing\Leaf)"}
                                           : (base / "Missing" / "Leaf").u16string();

                f.emu.emu().write_memory(f.memory + 0x800, name.data(), name.size() * sizeof(char16_t));

                f.emu.emu().write_memory(
                    f.memory + 0x100,
                    UNICODE_STRING<EmulatorTraits<Emu64>>{
                        .Length = static_cast<USHORT>(name.size() * 2),
                        .MaximumLength = static_cast<USHORT>(name.size() * 2),
                        .Buffer = f.memory + 0x800,
                    }
                );

                f.emu.emu().write_memory(
                    f.memory + 0x200,
                    OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>{
                        .Length = 48,
                        .RootDirectory = relative ? parent.bits : 0,
                        .ObjectName = f.memory + 0x100,
                        .Attributes = 0x40,
                    }
                );

                f.emu.emu().write_memory(f.memory, uint64_t{0x7171717171717171});
                f.emu.emu().write_memory(f.memory + 16, ULONG{0x71717171});

                const auto create = [&] {
                    return syscalls::handle_NtCreateKey(
                        f.context(),
                        {f.emu.emu(), f.memory},
                        0x2001f,
                        {f.emu.emu(), f.memory + 0x200},
                        0,
                        {f.emu.emu()},
                        0,
                        {f.emu.emu(), f.memory + 16}
                    );
                };

                if (parent_state == 0)
                {
                    EXPECT_EQ(create(), STATUS_OBJECT_NAME_NOT_FOUND);
                }
                else
                {
                    EXPECT_THROW(create(), std::runtime_error);
                }

                EXPECT_EQ(f.emu.emu().read_memory<handle>(f.memory).bits, 0u);
                EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), 0x71717171u);
                EXPECT_EQ(f.emu.process.registry_keys.size(), 1u);
                EXPECT_EQ(syscalls::handle_NtClose(f.context(), parent), STATUS_SUCCESS);
            }
        }
    }

    namespace
    {
        struct registry_creation_fixture : snapshot_fixture
        {
            const std::filesystem::path path{uR"(\Registry\Machine\Software\Owned)"};
            const std::vector<uint8_t> group{1, 1, 0, 0, 0, 0, 0, 5, 4, 0, 0, 0};
            emulator_thread thread{emu.memory, emu.process, 0, 0, 0x100000, 0, 8, true};
            registry_profile profile{.user_sid = "S-1-1-0"};
            handle parent{};

            explicit registry_creation_fixture(const uint32_t parent_access = 0xf003f, const uint32_t denied = 0)
            {
                auto queries = access_inputs();
                std::vector<uint8_t> integrity(28);

                put(integrity, 0, original_address + 16);
                put(integrity, 8, uint32_t{0x60});

                const std::vector<uint8_t> medium{1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0};
                std::ranges::copy(medium, integrity.begin() + 16);

                queries.push_back({
                    .information_class = 25,
                    .probe_status = 0xc0000023,
                    .original_address = original_address,
                    .bytes = integrity,
                });

                queries.push_back({
                    .information_class = 3,
                    .probe_status = 0xc0000023,
                    .original_address = original_address,
                    .bytes = {0, 0, 0, 0},
                });

                for (const auto kind : {4u, 5u})
                {
                    std::vector<uint8_t> bytes(20);
                    put(bytes, 0, original_address + 8);
                    std::ranges::copy(kind == 4 ? world : group, bytes.begin() + 8);

                    queries.push_back({
                        .information_class = kind,
                        .probe_status = 0xc0000023,
                        .original_address = original_address,
                        .bytes = bytes,
                    });
                }

                emu.process.primary_token.emplace(std::string(64, 'a'), queries);

                auto sd = token_security(0, 0xf003f);
                put(sd, 2, uint16_t{0x9004});

                const std::vector<uint8_t> system{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
                std::ranges::copy(system, sd.begin() + 20);
                sd[53] = 3;

                if (denied)
                {
                    std::vector<uint8_t> deny(sd.begin() + 52, sd.end());
                    deny[0] = 1;
                    put(deny, 4, denied);
                    sd.insert(sd.begin() + 52, deny.begin(), deny.end());
                    put(sd, 46, uint16_t{48});
                    put(sd, 48, uint16_t{2});
                }

                registry_profile_key row{.path = path, .complete_values = true};
                row.value_order.emplace();
                row.subkey_order.emplace();
                row.subkey_information.emplace();

                row.security = registry_key_security{
                    .token_sha256 = std::string(64, 'a'),
                    .source_sha256 = std::string(64, 'b'),
                    .descriptor = sd,
                };

                row.cached_information = std::vector<uint8_t>(40);

                put(*row.cached_information, 0, uint64_t{17});
                put(*row.cached_information, 32, uint32_t{10});

                const auto name = path.u16string();
                row.name_information = std::vector<uint8_t>(4 + name.size() * 2);
                put(*row.name_information, 0, static_cast<uint32_t>(name.size() * 2));
                std::memcpy(row.name_information->data() + 4, name.data(), name.size() * 2);
                profile.keys.push_back(std::move(row));
                emu.registry = registry_manager{profile};
                parent = deletion_handle(*this, path, parent_access);
                emu.vcpu(0).active_thread = &thread;
            }

            ~registry_creation_fixture()
            {
                emu.vcpu(0).active_thread = nullptr;
            }

            NTSTATUS create(
                const std::u16string& name,
                const uint32_t access = 0x20006,
                const bool disposition = true,
                const std::optional<handle> root = std::nullopt
            )
            {
                emu.emu().write_memory(memory + 0x800, name.data(), name.size() * 2);

                emu.emu().write_memory(
                    memory + 0x100,
                    UNICODE_STRING<EmulatorTraits<Emu64>>{
                        .Length = static_cast<USHORT>(name.size() * 2),
                        .MaximumLength = static_cast<USHORT>(name.size() * 2),
                        .Buffer = memory + 0x800,
                    }
                );

                emu.emu().write_memory(
                    memory + 0x200,
                    OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>{
                        .Length = 48,
                        .RootDirectory = root.value_or(parent).bits,
                        .ObjectName = memory + 0x100,
                        .Attributes = 0x40,
                    }
                );

                emu.emu().write_memory(memory, uint64_t{0x7171717171717171});
                emu.emu().write_memory(memory + 16, ULONG{0x71717171});

                return syscalls::handle_NtCreateKey(
                    context(),
                    {emu.emu(), memory},
                    access,
                    {emu.emu(), memory + 0x200},
                    0,
                    {emu.emu()},
                    0,
                    {emu.emu(), disposition ? memory + 16 : 0}
                );
            }

            handle opened()
            {
                return emu.emu().read_memory<handle>(memory);
            }

            NTSTATUS write_value(
                const handle key,
                const std::u16string& name,
                const std::span<const std::byte> bytes,
                const ULONG type = REG_BINARY
            )
            {
                emu.emu().write_memory(memory + 0x800, name.data(), name.size() * 2);

                emu.emu().write_memory(
                    memory + 0x100,
                    UNICODE_STRING<EmulatorTraits<Emu64>>{
                        .Length = static_cast<USHORT>(name.size() * 2),
                        .MaximumLength = static_cast<USHORT>(name.size() * 2),
                        .Buffer = memory + 0x800,
                    }
                );

                if (!bytes.empty())
                {
                    emu.emu().write_memory(memory + 0x1800, bytes.data(), bytes.size());
                }

                return syscalls::handle_NtSetValueKey(
                    context(),
                    key,
                    {emu.emu(), memory + 0x100},
                    0,
                    type,
                    bytes.empty() ? 0 : memory + 0x1800,
                    static_cast<ULONG>(bytes.size())
                );
            }
        };
    }

    TEST(TokenSnapshotTest, RegistryValueWritesPreserveNativeMetadataAndReplacementOrder)
    {
        registry_creation_fixture f;
        ASSERT_EQ(f.create(u"Child", 0xf003f), STATUS_SUCCESS);

        const auto child = f.opened();
        const auto* key = f.emu.process.registry_keys.get(child);
        const auto* parent = f.emu.process.registry_keys.get(f.parent);
        const auto parent_before = f.emu.registry.get_cached_key_information(*parent);
        const std::string name{R"(@%SystemRoot%\System32\ci.dll,-100)"};
        const std::string upper{R"(@%SYSTEMROOT%\SYSTEM32\CI.DLL,-100)"};
        const std::u16string text{u"Isolated User Mode (IUM)\0", 25};
        std::vector<std::byte> bytes(text.size() * 2);

        std::memcpy(bytes.data(), text.data(), bytes.size());

        const auto original = bytes;

        f.emu.registry.set_profile_value(*key, name, REG_SZ, bytes, 100);
        std::ranges::fill(bytes, std::byte{0xcc});

        auto value = f.emu.registry.get_value(*key, upper);
        ASSERT_TRUE(value);
        EXPECT_TRUE(std::ranges::equal(value->data, original));
        EXPECT_EQ(value->name, name);

        const auto first_metadata = f.emu.registry.get_cached_key_information(*key);

        f.emu.registry.set_profile_value(*key, upper, REG_SZ, original, 200);
        EXPECT_EQ(f.emu.registry.get_cached_key_information(*key), first_metadata);

        const std::vector<std::byte> shortened{std::byte{'X'}, std::byte{0}};
        f.emu.registry.set_profile_value(*key, upper, REG_SZ, shortened, 300);

        const auto short_metadata = f.emu.registry.get_cached_key_information(*key);

        f.emu.registry.set_profile_value(*key, upper, REG_SZ, shortened, 400);
        EXPECT_EQ(f.emu.registry.get_cached_key_information(*key), short_metadata);

        f.emu.registry.set_profile_value(*key, upper, REG_BINARY, shortened, 500);

        for (const auto& other : {"Zed", "Alpha", ""})
        {
            f.emu.registry.set_profile_value(*key, other, REG_NONE, {}, 600);
        }

        f.emu.registry.set_profile_value(*key, u16_to_u8(u"\u03a9"), REG_BINARY, shortened, 700);

        const std::vector<std::string> expected{name, "Zed", "Alpha", "", u16_to_u8(u"\u03a9")};
        EXPECT_EQ(f.emu.registry.get_value_count(*key), expected.size());

        for (size_t i = 0; i < expected.size(); ++i)
        {
            value = f.emu.registry.get_value(*key, i);
            ASSERT_TRUE(value);
            EXPECT_EQ(value->name, expected[i]);
        }

        EXPECT_FALSE(f.emu.registry.get_value(*key, expected.size()));

        value = f.emu.registry.get_value(*key, upper);
        ASSERT_TRUE(value);
        EXPECT_EQ(value->type, REG_BINARY);
        EXPECT_TRUE(std::ranges::equal(value->data, shortened));

        KEY_CACHED_INFORMATION info{};
        std::memcpy(&info, f.emu.registry.get_cached_key_information(*key).data(), sizeof(info));

        EXPECT_EQ(info.LastWriteTime.QuadPart, 700);
        EXPECT_EQ(info.Values, 5u);
        EXPECT_EQ(info.MaxValueNameLen, 68u);
        EXPECT_EQ(info.MaxValueDataLen, 50u);
        EXPECT_EQ(info.NameLength, 10u);
        EXPECT_EQ(f.emu.registry.get_cached_key_information(*parent), parent_before);

        for (size_t kind = 0; kind < 2; ++kind)
        {
            uint64_t timestamp{};

            std::memcpy(
                &timestamp, f.emu.registry.get_sub_key_information(*parent, 0, kind)->data(), sizeof(timestamp)
            );

            EXPECT_EQ(timestamp, 700u);
        }

        for (const ULONG type : {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, UINT32_MAX})
        {
            ASSERT_EQ(f.write_value(child, u"Type", shortened, type), STATUS_SUCCESS);
            EXPECT_EQ(f.emu.registry.get_value(*key, "Type")->type, type);
        }
    }

    TEST(TokenSnapshotTest, RegistryValueWritesCheckHandleAccessBeforeCapturingArguments)
    {
        registry_creation_fixture f;
        const std::vector<std::byte> bytes{std::byte{7}};
        const auto* key = f.emu.process.registry_keys.get(f.parent);

        for (const ULONG access : {1u, 2u, 4u, 0x20006u, 0xf003fu})
        {
            const auto h = deletion_handle(f, f.path, access);
            const auto before = f.emu.registry.get_cached_key_information(*key);
            const auto count = f.emu.registry.get_value_count(*key);

            EXPECT_EQ(f.write_value(h, u"Value", bytes), access & 2 ? STATUS_SUCCESS : STATUS_ACCESS_DENIED);

            if (!(access & 2))
            {
                EXPECT_EQ(f.emu.registry.get_cached_key_information(*key), before);
                EXPECT_EQ(f.emu.registry.get_value_count(*key), count);
            }

            EXPECT_EQ(syscalls::handle_NtClose(f.context(), h), STATUS_SUCCESS);
        }

        const auto reader = deletion_handle(f, f.path, 1);
        const auto before = f.emu.registry.get_cached_key_information(*key);

        const auto request = [&](const handle h, const uint64_t name, const uint64_t data) {
            return syscalls::handle_NtSetValueKey(f.context(), h, {f.emu.emu(), name}, 19, REG_BINARY, data, 1);
        };

        EXPECT_EQ(request(reader, 0, 1), STATUS_ACCESS_DENIED);
        EXPECT_EQ(request({}, 0, 1), STATUS_INVALID_HANDLE);
        EXPECT_EQ(request(f.parent, 0, f.memory + 0x1800), STATUS_ACCESS_VIOLATION);
        EXPECT_EQ(request(f.parent, f.memory + 0x100, 1), STATUS_ACCESS_VIOLATION);

        const auto original_name = f.emu.emu().read_memory<UNICODE_STRING<EmulatorTraits<Emu64>>>(f.memory + 0x100);
        auto name = original_name;

        name.Length = 3;
        f.emu.emu().write_memory(f.memory + 0x100, name);

        EXPECT_EQ(request(f.parent, f.memory + 0x100, f.memory + 0x1800), STATUS_INVALID_PARAMETER);
        EXPECT_EQ(request(reader, f.memory + 0x100, 1), STATUS_ACCESS_DENIED);

        name = original_name;
        name.Buffer = 1;
        f.emu.emu().write_memory(f.memory + 0x100, name);

        EXPECT_EQ(request(f.parent, f.memory + 0x100, f.memory + 0x1800), STATUS_DATATYPE_MISALIGNMENT);

        name = original_name;
        name.MaximumLength = 0;
        f.emu.emu().write_memory(f.memory + 0x100, name);

        EXPECT_EQ(request(f.parent, f.memory + 0x100, f.memory + 0x1800), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.registry.get_cached_key_information(*key), before);
        EXPECT_EQ(f.emu.registry.get_value_count(*key), 1u);
        EXPECT_EQ(f.emu.registry.get_value(*key, "Value")->data[0], std::byte{7});

        registry_creation_fixture inherited_deny{0xf003f, 2};
        ASSERT_EQ(inherited_deny.create(u"Child"), STATUS_SUCCESS);

        const auto initial = inherited_deny.opened();
        EXPECT_EQ(inherited_deny.write_value(initial, u"AllowedByGrantedHandle", bytes), STATUS_SUCCESS);
        EXPECT_EQ(inherited_deny.create(u"Child", 2), STATUS_ACCESS_DENIED);
    }

    TEST(TokenSnapshotTest, RegistryValueWritesCopyBuffersAndRespectDeletedKeyGenerations)
    {
        registry_creation_fixture f;
        ASSERT_EQ(f.create(u"Child", 0xf003f), STATUS_SUCCESS);

        const auto writer = f.opened();

        ASSERT_EQ(f.create(u"Child", 1), STATUS_SUCCESS);

        const auto reader = f.opened();
        const auto duplicate = f.emu.process.registry_keys.duplicate(writer);

        ASSERT_TRUE(duplicate);

        const std::vector<std::byte> bytes{std::byte{1}, std::byte{2}, std::byte{3}};
        ASSERT_EQ(f.write_value(writer, u"Lifetime", bytes), STATUS_SUCCESS);

        f.emu.emu().write_memory(f.memory + 0x1800, uint32_t{0xcccccccc});
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), writer), STATUS_SUCCESS);

        EXPECT_EQ(
            syscalls::handle_NtQueryValueKey(
                f.context(),
                reader,
                {f.emu.emu(), f.memory + 0x100},
                KeyValuePartialInformation,
                f.memory + 0x1000,
                128,
                {f.emu.emu(), f.memory + 24}
            ),
            STATUS_SUCCESS
        );

        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 24), 15u);

        const std::array<uint8_t, 3> expected{1, 2, 3};
        EXPECT_EQ((f.emu.emu().read_memory<std::array<uint8_t, 3>>(f.memory + 0x100c)), expected);
        ASSERT_EQ(syscalls::handle_NtDeleteKey(f.context(), *duplicate), STATUS_SUCCESS);
        EXPECT_EQ(f.write_value(reader, u"Lifetime", bytes), STATUS_ACCESS_DENIED);
        EXPECT_EQ(f.write_value(*duplicate, u"Lifetime", bytes), STATUS_KEY_DELETED);

        EXPECT_EQ(
            syscalls::handle_NtSetValueKey(
                f.context(), *duplicate, {f.emu.emu(), f.memory + 0x100}, 0, REG_BINARY, 1, 1
            ),
            STATUS_ACCESS_VIOLATION
        );

        ASSERT_EQ(f.create(u"Child", 0xf003f), STATUS_SUCCESS);

        const auto replacement = f.opened();

        EXPECT_EQ(f.write_value(*duplicate, u"Lifetime", bytes), STATUS_KEY_DELETED);
        EXPECT_EQ(f.emu.registry.get_value_count(*f.emu.process.registry_keys.get(replacement)), 0u);
        EXPECT_FALSE(f.emu.registry.get_value(*f.emu.process.registry_keys.get(replacement), "Lifetime"));

        for (const auto h : {reader, *duplicate, replacement, f.parent})
        {
            EXPECT_EQ(syscalls::handle_NtClose(f.context(), h), STATUS_SUCCESS);
        }

        EXPECT_EQ(f.emu.process.registry_keys.size(), 0u);
    }

    TEST(TokenSnapshotTest, RegistryValueWritesRejectIncompleteCoverageWithoutMutation)
    {
        for (const bool complete : {false, true})
        {
            registry_creation_fixture f;
            auto& row = f.profile.keys[0];

            row.complete_values = complete;
            row.value_order.reset();
            row.cached_information.reset();
            row.values = {{.name = "Keep", .type = REG_BINARY, .data = {std::byte{7}}}};

            f.emu.registry = registry_manager{f.profile};

            const auto* key = f.emu.process.registry_keys.get(f.parent);
            const std::vector<std::byte> changed{std::byte{9}};

            EXPECT_THROW(f.write_value(f.parent, u"Keep", changed), std::runtime_error);
            EXPECT_THROW(f.write_value(f.parent, u"New", changed), std::runtime_error);
            ASSERT_TRUE(f.emu.registry.get_value(*key, "Keep"));
            EXPECT_EQ(f.emu.registry.get_value(*key, "Keep")->data[0], std::byte{7});

            if (complete)
            {
                EXPECT_EQ(f.emu.registry.get_value_count(*key), 1u);
            }
        }
    }

    TEST(TokenSnapshotTest, RegistryCreationUsesParentSecurityAndSeparatesInitialGrantFromReopen)
    {
        for (const uint32_t parent_access : {1u, 2u, 4u, 0x20019u, 0xf003fu})
        {
            for (const uint32_t denied : {0u, 2u, 4u})
            {
                registry_creation_fixture f{parent_access, denied};
                ASSERT_EQ(f.create(u"13c1"), denied == 4 ? STATUS_ACCESS_DENIED : STATUS_SUCCESS);

                if (denied == 4)
                {
                    EXPECT_EQ(f.opened().bits, 0u);
                    EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), 0x71717171u);
                    EXPECT_FALSE(f.emu.registry.get_key({f.path / "13c1"}));
                    EXPECT_EQ(f.emu.registry.get_sub_key_count(*f.emu.process.registry_keys.get(f.parent)), 0u);

                    EXPECT_EQ(
                        f.emu.registry.get_cached_key_information(*f.emu.process.registry_keys.get(f.parent)),
                        *f.profile.keys[0].cached_information
                    );

                    EXPECT_EQ(f.emu.process.registry_keys.size(), 1u);

                    continue;
                }

                const auto initial = f.opened();

                EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), REG_CREATED_NEW_KEY);
                EXPECT_EQ(f.emu.process.registry_keys.get(initial)->granted_access, 0x20006u);

                EXPECT_EQ(
                    syscalls::handle_NtQueryKey(
                        f.context(), initial, KeyCachedInformation, f.memory + 0x1000, 40, {f.emu.emu(), f.memory + 24}
                    ),
                    STATUS_ACCESS_DENIED
                );

                EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 24), 0xccccccccu);

                const auto& inherited =
                    f.emu.registry.key_security(*f.emu.process.registry_keys.get(initial))->descriptor;

                auto expected = f.profile.keys[0].security->descriptor;
                put(expected, 2, uint16_t{0x8004});
                std::ranges::copy(world, expected.begin() + 20);
                std::ranges::copy(f.group, expected.begin() + 32);

                EXPECT_EQ(inherited, expected);
                EXPECT_EQ(f.create(u"13C1"), denied == 2 ? STATUS_ACCESS_DENIED : STATUS_SUCCESS);

                if (denied == 2)
                {
                    EXPECT_EQ(f.opened().bits, 0u);
                    EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), 0x71717171u);
                }
                else
                {
                    EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), REG_OPENED_EXISTING_KEY);
                    EXPECT_EQ(syscalls::handle_NtClose(f.context(), f.opened()), STATUS_SUCCESS);
                }

                ASSERT_EQ(f.create(u"13c1", 0x20019), STATUS_SUCCESS);
                EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), REG_OPENED_EXISTING_KEY);
                EXPECT_EQ(syscalls::handle_NtClose(f.context(), f.opened()), STATUS_SUCCESS);
                EXPECT_EQ(syscalls::handle_NtClose(f.context(), initial), STATUS_SUCCESS);
                EXPECT_EQ(syscalls::handle_NtClose(f.context(), f.parent), STATUS_SUCCESS);
                EXPECT_EQ(f.emu.process.registry_keys.size(), 0u);
            }
        }
    }

    TEST(TokenSnapshotTest, RegistryCreationRecreationPreservesDeletedGenerationsAndNullDisposition)
    {
        registry_creation_fixture f;
        ASSERT_EQ(f.create(u"13c1", 0x20006, false), STATUS_SUCCESS);

        const auto initial = f.opened();

        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), 0x71717171u);

        const auto duplicate = f.emu.process.registry_keys.duplicate(initial);
        ASSERT_TRUE(duplicate);
        ASSERT_EQ(f.create(u"13C1", 0x10000), STATUS_SUCCESS);

        const auto deleter = f.opened();
        const std::weak_ptr<registry_key_lifetime> old = f.emu.process.registry_keys.get(initial)->lifetime;

        ASSERT_EQ(syscalls::handle_NtDeleteKey(f.context(), deleter), STATUS_SUCCESS);
        ASSERT_EQ(f.create(u"13c1", 0x20006, false), STATUS_SUCCESS);

        const auto replacement = f.opened();
        EXPECT_NE(f.emu.process.registry_keys.get(replacement)->lifetime, old.lock());

        for (const auto h : {initial, *duplicate, deleter})
        {
            EXPECT_EQ(
                syscalls::handle_NtQueryKey(
                    f.context(), h, KeyCachedInformation, f.memory + 0x1000, 40, {f.emu.emu(), f.memory + 24}
                ),
                STATUS_KEY_DELETED
            );
        }

        EXPECT_EQ(syscalls::handle_NtDeleteKey(f.context(), deleter), STATUS_SUCCESS);
        EXPECT_TRUE(f.emu.registry.get_key({f.path / "13c1"}));

        for (const auto h : {initial, *duplicate, deleter})
        {
            EXPECT_EQ(syscalls::handle_NtClose(f.context(), h), STATUS_SUCCESS);
        }

        EXPECT_TRUE(old.expired());
        EXPECT_EQ(f.create(u"child", 0x20006, true, initial), STATUS_INVALID_HANDLE);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), 0x71717171u);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), replacement), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), f.parent), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.process.registry_keys.size(), 0u);
    }

    TEST(TokenSnapshotTest, RegistryCreationPreservesMetadataOrderingAndQueryRights)
    {
        registry_creation_fixture f;
        const auto security = *f.profile.keys[0].security;
        const auto* parent = f.emu.process.registry_keys.get(f.parent);

        for (const auto& name : {u"n4", u"n1", u"n131097", u"n2"})
        {
            const auto key = f.emu.registry.create_profile_key(f.path / name, security, 123);
            KEY_CACHED_INFORMATION cached{};
            const auto& raw = f.emu.registry.get_cached_key_information(key);

            std::memcpy(&cached, raw.data(), sizeof(cached));
            EXPECT_EQ(cached.LastWriteTime.QuadPart, 123);
            EXPECT_EQ(cached.SubKeys, 0u);
            EXPECT_EQ(cached.Values, 0u);
            EXPECT_EQ(cached.NameLength, std::u16string_view{name}.size() * 2);

            const auto& name_raw = f.emu.registry.get_key_name_information(key);
            std::u16string full_name((name_raw.size() - 4) / 2, u'\0');

            std::memcpy(full_name.data(), name_raw.data() + 4, name_raw.size() - 4);
            EXPECT_EQ(full_name, (f.path / name).u16string());
        }

        size_t index = 0;

        for (const auto& name : {"n1", "n131097", "n2", "n4"})
        {
            EXPECT_EQ(f.emu.registry.get_sub_key_name(*parent, index), name);

            for (size_t kind = 0; kind < 2; ++kind)
            {
                const auto& raw = *f.emu.registry.get_sub_key_information(*parent, index, kind);
                const auto text = u8_to_u16(name);
                const size_t header = kind == 0 ? 16 : 24;
                std::vector<uint8_t> expected(header + text.size() * 2);

                put(expected, 0, uint64_t{123});
                put(expected, header - 4, static_cast<uint32_t>(text.size() * 2));

                if (kind == 1)
                {
                    put(expected, 12, UINT32_MAX);
                }

                std::memcpy(expected.data() + header, text.data(), text.size() * 2);
                EXPECT_EQ(raw, expected);
            }

            ++index;
        }

        KEY_CACHED_INFORMATION cached{};
        std::memcpy(&cached, f.emu.registry.get_cached_key_information(*parent).data(), sizeof(cached));

        EXPECT_EQ(cached.SubKeys, 4u);
        EXPECT_EQ(cached.MaxNameLen, 14u);
        EXPECT_EQ(cached.LastWriteTime.QuadPart, 123);

        for (const uint32_t access : {1u, 2u, 4u, 0x20006u, 0x20019u, 0xf003fu})
        {
            const auto h = deletion_handle(f, f.path, access);

            f.emu.emu().write_memory(f.memory + 24, ULONG{0x71717171});

            std::array<uint8_t, 40> untouched{};
            untouched.fill(0xcc);
            f.emu.emu().write_memory(f.memory + 0x1000, untouched.data(), untouched.size());

            EXPECT_EQ(
                syscalls::handle_NtQueryKey(
                    f.context(), h, KeyCachedInformation, f.memory + 0x1000, 40, {f.emu.emu(), f.memory + 24}
                ),
                access & 1 ? STATUS_SUCCESS : STATUS_ACCESS_DENIED
            );

            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 24), access & 1 ? 40u : 0x71717171u);

            if (!(access & 1))
            {
                EXPECT_EQ((f.emu.emu().read_memory<std::array<uint8_t, 40>>(f.memory + 0x1000)), untouched);
            }

            EXPECT_EQ(syscalls::handle_NtClose(f.context(), h), STATUS_SUCCESS);
        }
    }

    TEST(TokenSnapshotTest, RegistryCreationRejectsUnqualifiedInheritanceAndIncompleteParentsWithoutMutation)
    {
        for (const unsigned kind : {0u, 1u, 2u, 3u, 4u})
        {
            registry_creation_fixture f;
            auto& row = f.profile.keys[0];

            if (kind == 0)
            {
                row.security->descriptor[53] = 0x12;
            }

            if (kind == 1)
            {
                put(row.security->descriptor, 2, uint16_t{0x9404});
            }

            if (kind == 2)
            {
                row.security->token_sha256 = std::string(64, 'c');
            }

            if (kind == 3)
            {
                row.subkey_order.reset();
            }

            if (kind == 3)
            {
                row.subkey_information.reset();
            }

            if (kind == 4)
            {
                row.security.reset();
            }

            f.profile.keys.push_back({.path = f.path / "13c1", .status = 0xc0000034});
            f.emu.registry = registry_manager{f.profile};

            if (kind <= 1)
            {
                EXPECT_THROW(f.create(u"13c1"), std::invalid_argument);
            }
            else
            {
                EXPECT_THROW(f.create(u"13c1"), std::runtime_error);
            }

            EXPECT_EQ(f.opened().bits, 0u);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 16), 0x71717171u);
            EXPECT_FALSE(f.emu.registry.get_key({f.path / "13c1"}));
            EXPECT_EQ(f.emu.process.registry_keys.size(), 1u);

            EXPECT_EQ(
                f.emu.registry.get_cached_key_information(*f.emu.process.registry_keys.get(f.parent)),
                *f.profile.keys[0].cached_information
            );
        }
    }

    TEST(TokenSnapshotTest, RegistryAbsentAncestorPreservesUnknownBoundariesAndRejectsContradictions)
    {
        const std::filesystem::path missing{uR"(\Registry\Machine\Software\Missing)"};
        const std::filesystem::path known{uR"(\Registry\Machine\Software\Known)"};
        const std::filesystem::path alias{uR"(\Registry\User\MissingAlias)"};
        registry_profile profile{.user_sid = "S-1-1-0"};

        profile.keys.push_back({.path = missing, .status = 0xc0000034});
        profile.keys.push_back({.path = known, .complete_values = true});
        profile.aliases.emplace_back(alias, missing);

        registry_manager registry{profile};
        EXPECT_FALSE(registry.get_key({missing}).has_value());
        EXPECT_FALSE(registry.get_key({missing / "en"}).has_value());
        EXPECT_FALSE(registry.get_key({missing / "en-US" / "Child"}).has_value());
        EXPECT_FALSE(registry.get_key({alias / "en-US"}).has_value());
        EXPECT_TRUE(registry.get_key({known}).has_value());
        EXPECT_THROW(registry.get_key({known / "Unknown"}), std::runtime_error);
        EXPECT_THROW(registry.get_key({uR"(\Registry\Machine\Software\MissingSuffix)"}), std::runtime_error);

        profile.keys.push_back({.path = missing / "Present", .complete_values = true});
        EXPECT_THROW(registry_manager{profile}, std::invalid_argument);
    }

    TEST(TokenSnapshotTest, RegistryNameQueryPreservesCasePartialBytesAndExactLength)
    {
        snapshot_fixture f;
        const std::filesystem::path path{uR"(\Registry\Machine\SYSTEM\CurrentControlSet\Control)"};
        const std::u16string name{uR"(\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control)"};
        const auto bytes = static_cast<ULONG>(name.size() * 2);
        std::vector<uint8_t> raw(4 + bytes);

        std::memcpy(raw.data(), &bytes, 4);
        std::memcpy(raw.data() + 4, name.data(), bytes);

        registry_profile profile{.user_sid = "S-1-1-0"};
        profile.keys.push_back({.path = path, .complete_values = true, .name_information = raw});
        f.emu.registry = registry_manager{profile};

        auto key = f.emu.registry.get_key({path});
        ASSERT_TRUE(key.has_value());

        const auto opened = f.emu.process.registry_keys.store(std::move(*key));
        std::array<uint8_t, 160> sentinel{};

        sentinel.fill(0xcc);

        for (const ULONG size : std::array<ULONG, 11>{0, 1, 3, 4, 5, 7, 8, bytes + 2, bytes + 3, bytes + 4, bytes + 12})
        {
            f.emu.emu().write_memory(f.memory + 0x200, sentinel.data(), sentinel.size());
            f.emu.emu().write_memory<ULONG>(f.memory, 0xcccccccc);

            const auto status = syscalls::handle_NtQueryKey(
                f.context(), opened, KeyNameInformation, f.memory + 0x200, size, {f.emu.emu(), f.memory}
            );

            EXPECT_EQ(
                status,
                size < 4                ? STATUS_BUFFER_TOO_SMALL
                    : size < raw.size() ? STATUS_BUFFER_OVERFLOW
                                        : STATUS_SUCCESS
            );

            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), raw.size());

            auto expected = sentinel;

            if (size >= 4)
            {
                std::copy_n(raw.begin(), std::min<size_t>(size, raw.size()), expected.begin());
            }

            EXPECT_EQ((f.emu.emu().read_memory<std::array<uint8_t, 160>>(f.memory + 0x200)), expected);
        }

        profile.keys.front().name_information.reset();
        f.emu.registry = registry_manager{profile};
        f.emu.emu().write_memory<ULONG>(f.memory, 0xcccccccc);

        EXPECT_THROW(
            syscalls::handle_NtQueryKey(
                f.context(), opened, KeyNameInformation, f.memory + 0x200, 160, {f.emu.emu(), f.memory}
            ),
            std::runtime_error
        );

        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 0xccccccccu);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), opened), STATUS_SUCCESS);

        EXPECT_EQ(
            syscalls::handle_NtQueryKey(
                f.context(), opened, KeyNameInformation, f.memory + 0x200, 160, {f.emu.emu(), f.memory}
            ),
            STATUS_INVALID_HANDLE
        );

        raw.pop_back();
        profile.keys.front().name_information = raw;

        EXPECT_THROW(registry_manager{profile}, std::invalid_argument);
    }

    TEST(TokenSnapshotTest, CachedRegistryQueryPreservesNativeBytesAndShortBufferNonwrites)
    {
        snapshot_fixture f;
        const std::filesystem::path path{uR"(\Registry\Machine\Software\Owned)"};
        KEY_CACHED_INFORMATION info{};

        info.LastWriteTime.QuadPart = 123;
        info.Values = 1;
        info.MaxValueNameLen = 10;
        info.MaxValueDataLen = 2;
        info.NameLength = 10;

        static_assert(sizeof(info) == 40);

        std::vector<uint8_t> raw(sizeof(info));
        std::memcpy(raw.data(), &info, raw.size());

        registry_profile profile{.user_sid = "S-1-1-0"};

        profile.keys.push_back({
            .path = path,
            .complete_values = true,
            .values = {{.name = "Value", .type = 1, .data = {std::byte{0}, std::byte{0}}}},
            .subkey_order = std::vector<std::string>{},
            .cached_information = raw,
        });

        f.emu.registry = registry_manager{profile};

        auto key = f.emu.registry.get_key({path});
        ASSERT_TRUE(key.has_value());

        key->granted_access = 1;

        const auto opened = f.emu.process.registry_keys.store(std::move(*key));
        std::array<uint8_t, 80> sentinel{};

        sentinel.fill(0xcc);

        for (const ULONG size : {0u, 4u, 8u, 16u, 35u, 36u, 39u, 40u, 64u})
        {
            f.emu.emu().write_memory(f.memory + 0x200, sentinel.data(), sentinel.size());
            f.emu.emu().write_memory<ULONG>(f.memory, 0xcccccccc);

            const auto status = syscalls::handle_NtQueryKey(
                f.context(), opened, KeyCachedInformation, f.memory + 0x200, size, {f.emu.emu(), f.memory}
            );

            EXPECT_EQ(status, size < 40 ? STATUS_BUFFER_TOO_SMALL : STATUS_SUCCESS);
            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 40u);

            auto expected = sentinel;

            if (size >= 40)
            {
                std::ranges::copy(raw, expected.begin());
            }

            EXPECT_EQ((f.emu.emu().read_memory<std::array<uint8_t, 80>>(f.memory + 0x200)), expected);
        }

        profile.keys.front().cached_information.reset();

        f.emu.registry = registry_manager{profile};
        f.emu.emu().write_memory(f.memory + 0x200, sentinel.data(), sentinel.size());
        f.emu.emu().write_memory<ULONG>(f.memory, 0xcccccccc);

        EXPECT_THROW(
            syscalls::handle_NtQueryKey(
                f.context(), opened, KeyCachedInformation, f.memory + 0x200, 40, {f.emu.emu(), f.memory}
            ),
            std::runtime_error
        );

        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 0xccccccccu);
        EXPECT_EQ((f.emu.emu().read_memory<std::array<uint8_t, 80>>(f.memory + 0x200)), sentinel);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), opened), STATUS_SUCCESS);

        EXPECT_EQ(
            syscalls::handle_NtQueryKey(
                f.context(), opened, KeyCachedInformation, f.memory + 0x200, 40, {f.emu.emu(), f.memory}
            ),
            STATUS_INVALID_HANDLE
        );

        profile.keys.front().cached_information = std::vector<uint8_t>(39);
        EXPECT_THROW(registry_manager{profile}, std::invalid_argument);

        profile.keys.front().cached_information = raw;
        profile.keys.front().values.clear();

        EXPECT_THROW(registry_manager{profile}, std::invalid_argument);
    }

    TEST(TokenSnapshotTest, ObjectSecurityControlsDuplicationRightsWithoutChangingLegacyInputs)
    {
        snapshot_fixture f;

        EXPECT_EQ(
            syscalls::handle_NtOpenProcessToken(f.context(), CURRENT_PROCESS, 0x2000a, {f.emu.emu(), f.memory + 32}),
            STATUS_NOT_SUPPORTED
        );

        EXPECT_EQ(f.emu.process.token_handles.size(), 0u);

        f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security(1, 2));

        EXPECT_EQ(
            syscalls::handle_NtOpenProcessToken(f.context(), CURRENT_PROCESS, 0x2000a, {f.emu.emu(), f.memory + 32}),
            STATUS_ACCESS_DENIED
        );

        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 32), 0xccccccccccccccccull);
        EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
        EXPECT_TRUE(f.emu.process.primary_token->object_access_allowed(0x20000));
        EXPECT_THROW(f.emu.process.primary_token->object_access_allowed(0x02000000), std::invalid_argument);
    }

    TEST(TokenSnapshotTest, TokenMaximumAccessMatchesNativeDaclAndOwnerResults)
    {
        const std::vector<std::pair<std::vector<access_ace>, uint32_t>> cases{
            {{}, 0x60000},
            {{{.mask = 0xf01ff}}, 0xf01ff},
            {{{.mask = 8}}, 0x60008},
            {{{.type = 1, .mask = 8}, {.mask = 0xf01ff}}, 0xf01f7},
            {{{.mask = 8}, {.type = 1, .mask = 8}, {.mask = 0xf01ff}}, 0xf01ff},
            {{{.type = 1, .mask = 0xf01ff}}, 0x60000},
            {{{.flags = 8, .mask = 0xf01ff}}, 0x60000},
        };

        for (const auto& [aces, expected] : cases)
        {
            snapshot_fixture f;
            f.emu.process.primary_token.emplace(std::string(64, 'a'), maximum_inputs());
            f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security(aces));

            EXPECT_EQ(f.emu.process.primary_token->object_maximum_access(), expected);

            for (const auto extra : {0u, 8u, 0x40000u})
            {
                f.reset();

                const auto status = syscalls::handle_NtOpenProcessToken(
                    f.context(), CURRENT_PROCESS, MAXIMUM_ALLOWED | extra, {f.emu.emu(), f.memory + 32}
                );

                if (extra & ~expected)
                {
                    EXPECT_EQ(status, STATUS_ACCESS_DENIED);
                    EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 32), 0xccccccccccccccccull);
                }
                else
                {
                    ASSERT_EQ(status, STATUS_SUCCESS);

                    const auto token = f.emu.emu().read_memory<handle>(f.memory + 32);
                    EXPECT_EQ(f.emu.process.token_handles.get(token)->access, expected);
                    EXPECT_EQ(f.query(8, 4, token), (expected & 8) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED);
                    EXPECT_EQ(syscalls::handle_NtClose(f.context(), token), STATUS_SUCCESS);
                }

                EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
            }
        }
    }

    TEST(TokenSnapshotTest, TokenMaximumAccessChecksRequiredRightsAndOutputBeforeAllocation)
    {
        snapshot_fixture f;
        f.emu.process.primary_token.emplace(std::string(64, 'a'), maximum_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security());

        for (const auto generic : std::array<ACCESS_MASK, 4>{GENERIC_READ, GENERIC_WRITE, GENERIC_EXECUTE, GENERIC_ALL})
        {
            ASSERT_EQ(
                syscalls::handle_NtOpenProcessToken(
                    f.context(), CURRENT_PROCESS, MAXIMUM_ALLOWED | generic, {f.emu.emu(), f.memory + 32}
                ),
                STATUS_SUCCESS
            );

            const auto token = f.emu.emu().read_memory<handle>(f.memory + 32);
            EXPECT_EQ(f.emu.process.token_handles.get(token)->access, 0xf01ffu);
            EXPECT_EQ(syscalls::handle_NtClose(f.context(), token), STATUS_SUCCESS);
        }

        for (const auto offset : {0u, 1u, 2u, 4u, 7u, 8u})
        {
            f.reset();

            ASSERT_EQ(
                syscalls::handle_NtOpenProcessToken(
                    f.context(), CURRENT_PROCESS, MAXIMUM_ALLOWED, {f.emu.emu(), f.memory + 32 + offset}
                ),
                STATUS_SUCCESS
            );

            const auto token = f.emu.emu().read_memory<handle>(f.memory + 32 + offset);
            EXPECT_EQ(f.emu.process.token_handles.get(token)->access, 0xf01ffu);
            EXPECT_EQ(f.emu.emu().read_memory<uint8_t>(f.memory + 31 + offset), 0xccu);
            EXPECT_EQ(f.emu.emu().read_memory<uint8_t>(f.memory + 40 + offset), 0xccu);
            EXPECT_EQ(syscalls::handle_NtClose(f.context(), token), STATUS_SUCCESS);
        }

        for (const auto extra : {0x200u, 0x100000u, 0x1000000u})
        {
            f.reset();

            EXPECT_EQ(
                syscalls::handle_NtOpenProcessToken(
                    f.context(), CURRENT_PROCESS, MAXIMUM_ALLOWED | extra, {f.emu.emu(), f.memory + 32}
                ),
                extra == ACCESS_SYSTEM_SECURITY ? static_cast<NTSTATUS>(0xc0000061) : STATUS_ACCESS_DENIED
            );

            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 32), 0xccccccccccccccccull);
            EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
        }

        f.emu.process.primary_token.emplace(std::string(64, 'a'), maximum_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security(1, 8));

        for (const auto output : {uint64_t{0}, uint64_t{1}, f.memory + 0x3000 - 4})
        {
            EXPECT_EQ(
                syscalls::handle_NtOpenProcessToken(
                    f.context(), CURRENT_PROCESS, MAXIMUM_ALLOWED | 8, {f.emu.emu(), output}
                ),
                STATUS_ACCESS_VIOLATION
            );

            EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
        }
    }

    TEST(TokenSnapshotTest, TokenMaximumHandlesKeepIndependentGrantsUntilClose)
    {
        snapshot_fixture f;
        f.emu.process.primary_token.emplace(std::string(64, 'a'), maximum_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security());

        ASSERT_EQ(
            syscalls::handle_NtOpenProcessToken(
                f.context(), CURRENT_PROCESS, MAXIMUM_ALLOWED, {f.emu.emu(), f.memory + 32}
            ),
            STATUS_SUCCESS
        );

        const auto first = f.emu.emu().read_memory<handle>(f.memory + 32);

        ASSERT_EQ(
            syscalls::handle_NtOpenProcessTokenEx(f.context(), CURRENT_PROCESS, 8, 0x200, {f.emu.emu(), f.memory + 40}),
            STATUS_SUCCESS
        );

        const auto second = f.emu.emu().read_memory<handle>(f.memory + 40);
        EXPECT_NE(first, second);

        for (const auto& [token, expected] : {std::pair{first, 0xf01ffu}, std::pair{second, 8u}})
        {
            ASSERT_EQ(
                syscalls::handle_NtQueryObject(
                    f.context(),
                    token,
                    ObjectBasicInformation,
                    f.memory + 0x500,
                    sizeof(OBJECT_BASIC_INFORMATION),
                    {f.emu.emu(), f.memory}
                ),
                STATUS_SUCCESS
            );

            EXPECT_EQ(f.emu.emu().read_memory<OBJECT_BASIC_INFORMATION>(f.memory + 0x500).GrantedAccess, expected);
        }

        EXPECT_EQ(syscalls::handle_NtClose(f.context(), first), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), first), STATUS_INVALID_HANDLE);
        EXPECT_EQ(f.query(8, 4, first), STATUS_INVALID_HANDLE);

        f.reset();

        EXPECT_EQ(
            syscalls::handle_NtQueryObject(
                f.context(),
                first,
                ObjectBasicInformation,
                f.memory + 0x500,
                sizeof(OBJECT_BASIC_INFORMATION),
                {f.emu.emu(), f.memory}
            ),
            STATUS_INVALID_HANDLE
        );

        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 0xccccccccu);
        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x500), 0xccccccccccccccccull);
        EXPECT_EQ(f.query(8, 4, second), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), second), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
    }

    TEST(TokenSnapshotTest, TokenMaximumAccessRequiresCapturedSecurityAndPrivileges)
    {
        snapshot_fixture f;

        EXPECT_EQ(
            syscalls::handle_NtOpenProcessToken(
                f.context(), CURRENT_PROCESS, MAXIMUM_ALLOWED, {f.emu.emu(), f.memory + 32}
            ),
            STATUS_NOT_SUPPORTED
        );

        f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security());

        EXPECT_THROW(f.emu.process.primary_token->object_maximum_access(), std::invalid_argument);

        auto values = maximum_inputs();
        auto& privileges = values.back().bytes;

        privileges.resize(16);

        put(privileges, 0, uint32_t{1});
        put(privileges, 4, uint64_t{9});
        put(privileges, 12, uint32_t{2});

        f.emu.process.primary_token.emplace(std::string(64, 'a'), values);
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security());

        EXPECT_THROW(f.emu.process.primary_token->object_maximum_access(), std::invalid_argument);

        f.emu.process.primary_token.emplace(std::string(64, 'a'), maximum_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security(0, 0x100000));

        EXPECT_THROW(f.emu.process.primary_token->object_maximum_access(), std::invalid_argument);

        f.emu.process.primary_token.emplace(std::string(64, 'a'), maximum_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security());

        emulator_thread thread{f.emu.memory};
        auto* const previous = f.emu.vcpu(0).active_thread;

        f.emu.vcpu(0).active_thread = &thread;

        const auto restore = utils::finally([&] { f.emu.vcpu(0).active_thread = previous; });

        for (const auto level : {SecurityIdentification, SecurityImpersonation})
        {
            thread.captured_impersonation_level = level;

            EXPECT_EQ(
                syscalls::handle_NtOpenProcessToken(
                    f.context(), CURRENT_PROCESS, MAXIMUM_ALLOWED, {f.emu.emu(), f.memory + 32}
                ),
                STATUS_NOT_SUPPORTED
            );
        }

        EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 32), 0xccccccccccccccccull);
    }

    TEST(TokenSnapshotTest, UserModeKernelHandleAttributePreservesTokenAccessAndOwnership)
    {
        constexpr ULONG kernel_handle_attribute = 0x200;
        snapshot_fixture f;

        f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security());

        for (const ACCESS_MASK access : {2u, 8u, 0x2000au})
        {
            ASSERT_EQ(
                syscalls::handle_NtOpenProcessTokenEx(
                    f.context(), CURRENT_PROCESS, access, kernel_handle_attribute, {f.emu.emu(), f.memory + 32}
                ),
                STATUS_SUCCESS
            );

            const auto token = f.emu.emu().read_memory<handle>(f.memory + 32);

            ASSERT_EQ(f.emu.process.token_handles.size(), 1u);
            EXPECT_EQ(f.emu.process.token_handles.get(token)->access, access);
            EXPECT_EQ(syscalls::handle_NtClose(f.context(), token), STATUS_SUCCESS);
            EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
        }

        f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'c'), token_security(1, 2));
        f.emu.emu().write_memory<uint64_t>(f.memory + 32, 0xccccccccccccccccull);

        EXPECT_EQ(
            syscalls::handle_NtOpenProcessTokenEx(
                f.context(), CURRENT_PROCESS, 2, kernel_handle_attribute, {f.emu.emu(), f.memory + 32}
            ),
            STATUS_ACCESS_DENIED
        );

        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 32), 0xccccccccccccccccull);
        EXPECT_EQ(f.emu.process.token_handles.size(), 0u);

        EXPECT_EQ(
            syscalls::handle_NtOpenProcessTokenEx(f.context(), CURRENT_PROCESS, 8, 0x202, {f.emu.emu(), f.memory + 32}),
            STATUS_NOT_SUPPORTED
        );

        EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
    }

    TEST(TokenSnapshotTest, SelfImpersonationSurvivesHandleClosureAndRevertsPerThread)
    {
        for (const auto level : {SecurityIdentification, SecurityImpersonation})
        {
            snapshot_fixture f;
            f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs());
            f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security());

            emulator_thread thread{f.emu.memory, f.emu.process, 0, 0, 0x100000, 0, 8, true};
            emulator_thread other{f.emu.memory, f.emu.process, 0, 0, 0x100000, 0, 12, false};
            auto* previous = f.emu.vcpu(0).active_thread;
            const auto restore = utils::finally([&] { f.emu.vcpu(0).active_thread = previous; });

            f.emu.vcpu(0).active_thread = &thread;

            ASSERT_EQ(
                syscalls::handle_NtOpenProcessToken(f.context(), CURRENT_PROCESS, 2, {f.emu.emu(), f.memory + 32}),
                STATUS_SUCCESS
            );

            const auto source = f.emu.emu().read_memory<handle>(f.memory + 32);
            ASSERT_EQ(duplicate_identification(f, source, 0xc, level, 0x200), STATUS_SUCCESS);

            const auto duplicate = f.emu.emu().read_memory<handle>(f.memory + 40);

            ASSERT_EQ(
                syscalls::handle_NtSetInformationThread(
                    f.context(), CURRENT_THREAD, ThreadImpersonationToken, f.memory + 40, 8
                ),
                STATUS_SUCCESS
            );

            EXPECT_EQ(thread.teb64->read().IsImpersonating, 1u);
            EXPECT_EQ(f.query(9, 4, CURRENT_THREAD_EFFECTIVE_TOKEN), STATUS_SUCCESS);
            EXPECT_EQ(f.emu.emu().read_memory<uint32_t>(f.memory + 0x1000), level);
            EXPECT_EQ(syscalls::handle_NtClose(f.context(), duplicate), STATUS_SUCCESS);

            EXPECT_EQ(
                syscalls::handle_NtOpenThreadToken(f.context(), CURRENT_THREAD, 8, FALSE, {f.emu.emu(), f.memory + 48}),
                level == SecurityIdentification ? static_cast<NTSTATUS>(0xC00000A5) : STATUS_SUCCESS
            );

            if (level == SecurityImpersonation)
            {
                EXPECT_EQ(
                    syscalls::handle_NtClose(f.context(), f.emu.emu().read_memory<handle>(f.memory + 48)),
                    STATUS_SUCCESS
                );
            }

            ASSERT_EQ(
                syscalls::handle_NtOpenThreadToken(f.context(), CURRENT_THREAD, 8, TRUE, {f.emu.emu(), f.memory + 48}),
                STATUS_SUCCESS
            );

            const auto reopened = f.emu.emu().read_memory<handle>(f.memory + 48);
            EXPECT_EQ(f.query(9, 4, reopened), STATUS_SUCCESS);
            EXPECT_EQ(f.emu.emu().read_memory<uint32_t>(f.memory + 0x1000), level);

            f.emu.vcpu(0).active_thread = &other;

            EXPECT_EQ(
                syscalls::handle_NtOpenThreadToken(f.context(), CURRENT_THREAD, 8, TRUE, {f.emu.emu(), f.memory + 56}),
                STATUS_NO_TOKEN
            );

            f.emu.vcpu(0).active_thread = &thread;

            utils::buffer_serializer state;
            EXPECT_THROW(thread.serialize_object(state), std::runtime_error);

            f.emu.emu().write_memory<uint64_t>(f.memory + 40, 0);

            EXPECT_EQ(
                syscalls::handle_NtSetInformationThread(
                    f.context(), CURRENT_THREAD, ThreadImpersonationToken, f.memory + 40, 8
                ),
                STATUS_SUCCESS
            );

            EXPECT_EQ(thread.teb64->read().IsImpersonating, 0u);

            EXPECT_EQ(
                syscalls::handle_NtOpenThreadToken(f.context(), CURRENT_THREAD, 8, TRUE, {f.emu.emu(), f.memory + 56}),
                STATUS_NO_TOKEN
            );

            EXPECT_EQ(f.query(9, 4, reopened), STATUS_SUCCESS);
            EXPECT_EQ(syscalls::handle_NtClose(f.context(), reopened), STATUS_SUCCESS);
            EXPECT_EQ(syscalls::handle_NtClose(f.context(), source), STATUS_SUCCESS);
            EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
        }
    }

    TEST(TokenSnapshotTest, IdentificationTokenMatchesNativeAccessDecisionAndOwnsItsLifetime)
    {
        snapshot_fixture f;
        f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security());

        ASSERT_EQ(
            syscalls::handle_NtOpenProcessToken(f.context(), CURRENT_PROCESS, 0x2000a, {f.emu.emu(), f.memory + 32}),
            STATUS_SUCCESS
        );

        const auto source = f.emu.emu().read_memory<handle>(f.memory + 32);
        ASSERT_EQ(duplicate_identification(f, source), STATUS_SUCCESS);

        const auto duplicate = f.emu.emu().read_memory<handle>(f.memory + 40);
        EXPECT_NE(source, duplicate);
        EXPECT_EQ(f.query(8, 4, duplicate), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.emu().read_memory<uint32_t>(f.memory + 0x1000), 2u);
        EXPECT_EQ(f.query(9, 4, duplicate), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.emu().read_memory<uint32_t>(f.memory + 0x1000), 1u);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), source), STATUS_SUCCESS);

        f.reset();

        const std::vector<uint8_t> system{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
        ASSERT_EQ(f.access({{.mask = 1, .sid = system}}, 1, 64, duplicate), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), 0u);
        EXPECT_EQ(f.emu.emu().read_memory<NTSTATUS>(f.memory + 16), STATUS_ACCESS_DENIED);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 64u);
        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x200), 0u);
        EXPECT_EQ(f.emu.emu().read_memory<uint32_t>(f.memory + 0x208), 0xccccccccu);

        f.reset();
        EXPECT_EQ(f.access({{.mask = 1}}, 1, 0, duplicate), STATUS_BUFFER_TOO_SMALL);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 20u);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), 0xccccccccu);
        EXPECT_EQ(f.access({{.mask = 1}}, 1, 64, duplicate), STATUS_SUCCESS);
        EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory + 8), 1u);
        EXPECT_EQ(f.emu.emu().read_memory<NTSTATUS>(f.memory + 16), STATUS_SUCCESS);
        EXPECT_EQ(syscalls::handle_NtClose(f.context(), duplicate), STATUS_SUCCESS);
        EXPECT_EQ(f.query(8, 4, duplicate), STATUS_INVALID_HANDLE);
        EXPECT_EQ(f.emu.process.token_handles.size(), 0u);
    }

    TEST(TokenSnapshotTest, TokenDuplicateRequiresSourceRightsAndWritableOutput)
    {
        snapshot_fixture f;
        f.emu.process.primary_token.emplace(std::string(64, 'a'), access_inputs());
        f.emu.process.primary_token->set_object_security(std::string(64, 'b'), token_security());

        ASSERT_EQ(
            syscalls::handle_NtOpenProcessToken(f.context(), CURRENT_PROCESS, 8, {f.emu.emu(), f.memory + 32}),
            STATUS_SUCCESS
        );

        const auto query = f.emu.emu().read_memory<handle>(f.memory + 32);
        EXPECT_EQ(duplicate_identification(f, query), STATUS_ACCESS_DENIED);
        EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 40), 0xccccccccccccccccull);

        ASSERT_EQ(
            syscalls::handle_NtOpenProcessToken(f.context(), CURRENT_PROCESS, 0x2000a, {f.emu.emu(), f.memory + 32}),
            STATUS_SUCCESS
        );

        const auto source = f.emu.emu().read_memory<handle>(f.memory + 32);

        EXPECT_EQ(
            syscalls::handle_NtDuplicateToken(
                f.context(),
                source,
                0x2000c,
                {f.emu.emu(), f.memory + 0x300},
                FALSE,
                TokenImpersonation,
                {f.emu.emu(), nullptr}
            ),
            STATUS_ACCESS_VIOLATION
        );

        EXPECT_EQ(f.emu.process.token_handles.size(), 2u);
    }

    TEST(TokenSnapshotTest, AttributeAbsenceRequiresAnExactCapturedQuery)
    {
        snapshot_fixture f;
        auto& profile = *f.emu.process.primary_token;

        EXPECT_FALSE(profile.attribute_query_missing({u"fixture/absent"}));
        EXPECT_THROW(profile.set_attribute_errors("bad", {{u"fixture/absent"}}), std::invalid_argument);
        EXPECT_TRUE(profile.attribute_errors_source().empty());

        profile.set_attribute_errors(std::string(64, 'b'), {{u"fixture/absent"}});
        EXPECT_TRUE(profile.attribute_query_missing({u"fixture/absent"}));
        EXPECT_FALSE(profile.attribute_query_missing({u"fixture/absent", u"other"}));
        EXPECT_THROW(profile.set_attribute_errors(std::string(64, 'c'), {{u"other"}}), std::invalid_argument);

        const std::u16string name = u"fixture/absent";
        UNICODE_STRING<EmulatorTraits<Emu64>> descriptor{};

        descriptor.Length = static_cast<USHORT>(name.size() * 2);
        descriptor.MaximumLength = descriptor.Length;
        descriptor.Buffer = f.memory + 0x200;

        f.emu.emu().write_memory(f.memory + 0x100, descriptor);
        f.emu.emu().write_memory(f.memory + 0x200, name.data(), name.size() * 2);

        for (const ULONG capacity : {0u, 1u, 16u, 128u, 4096u})
        {
            f.emu.emu().write_memory(f.memory, ULONG{0xCCCCCCCC});

            EXPECT_EQ(
                syscalls::handle_NtQuerySecurityAttributesToken(
                    f.context(),
                    CURRENT_PROCESS_TOKEN,
                    {f.emu.emu(), f.memory + 0x100},
                    1,
                    f.memory + 0x1000,
                    capacity,
                    {f.emu.emu(), f.memory}
                ),
                STATUS_NOT_FOUND
            );

            EXPECT_EQ(f.emu.emu().read_memory<ULONG>(f.memory), 0u);
            EXPECT_EQ(f.emu.emu().read_memory<uint64_t>(f.memory + 0x1000), 0xCCCCCCCCCCCCCCCCull);
        }

        EXPECT_EQ(
            syscalls::handle_NtQuerySecurityAttributesToken(
                f.context(),
                CURRENT_PROCESS_TOKEN,
                {f.emu.emu(), f.memory + 0x100},
                0,
                f.memory + 0x1000,
                4096,
                {f.emu.emu(), f.memory}
            ),
            STATUS_NOT_SUPPORTED
        );
    }
}
