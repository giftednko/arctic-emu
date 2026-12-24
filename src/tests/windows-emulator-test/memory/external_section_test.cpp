#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtClose(const syscall_context&, handle);

    NTSTATUS handle_NtMapViewOfSection(
        const syscall_context&,
        handle,
        handle,
        emulator_object<uint64_t>,
        uint64_t,
        uint64_t,
        emulator_object<LARGE_INTEGER>,
        emulator_object<uint64_t>,
        SECTION_INHERIT,
        ULONG,
        ULONG
    );

    NTSTATUS handle_NtCreateSection(
        const syscall_context&,
        emulator_object<handle>,
        ACCESS_MASK,
        emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>>,
        emulator_object<ULARGE_INTEGER>,
        ULONG,
        ULONG,
        handle
    );
}

namespace sogen::test
{
    TEST(ExternalSectionTest, ForeignFilePreservesArgumentsAndOwnerOutput)
    {
        auto emu = create_sample_emulator();
        const auto output = emu.memory.allocate_memory(0x1000, memory_permission::read_write);
        const syscall_context context{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        handle foreign{};

        foreign.h = 0xF11E000000000123ULL;

        const auto create = [&]() {
            return syscalls::handle_NtCreateSection(
                context,
                {emu.emu(), output},
                0xF0005,
                {emu.emu(), nullptr},
                {emu.emu(), nullptr},
                PAGE_READONLY,
                SEC_COMMIT,
                foreign
            );
        };

        emu.emu().write_memory<uint64_t>(output, 0xCCCCCCCCCCCCCCCCULL);
        EXPECT_EQ(create(), STATUS_INVALID_PARAMETER);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(output), 0xCCCCCCCCCCCCCCCCULL);

        emu.callbacks.on_external_section = [&](std::string_view action,
                                                const std::array<uint64_t, 10>& arguments) -> std::optional<uint32_t> {
            EXPECT_EQ(action, "NtCreateSection");

            const std::array<uint64_t, 10> expected{output, 0xF0005, 0, 0, PAGE_READONLY, SEC_COMMIT, foreign.h};
            EXPECT_EQ(arguments, expected);

            emu.emu().write_memory<uint64_t>(output, 0xE100000000000456ULL);

            return STATUS_SUCCESS;
        };

        EXPECT_EQ(create(), STATUS_SUCCESS);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(output), 0xE100000000000456ULL);
        EXPECT_EQ(emu.process.sections.size(), 0u);
    }

    TEST(ExternalSectionTest, ImageMappingRetainsActualFileAfterHandleCloseAndReuse)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const auto output = emu.memory.allocate_memory(0x1000, memory_permission::read_write);
        const syscall_context context{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        const auto initial_files = emu.process.files.size();
        const auto initial_sections = emu.process.sections.size();

        const auto open = [&]() {
            file value{};
            value.name = u"C:\\missing-path\\held-image.exe";

            const auto& image_path = emu.mod_manager.executable->module_path;

            value.handle = guest_file{
                emu.file_sys,
                windows_path{value.name},
                u"rb",
                emu.file_sys.open(image_path, u"rb").file,
            };

            return emu.process.files.store(std::move(value));
        };

        const auto file_handle = open();
        auto* original = emu.process.files.get(file_handle);

        ASSERT_TRUE(original && original->is_file());
        ASSERT_FALSE(emu.file_sys.stat(windows_path{original->name}).has_value());

        const std::weak_ptr<file> owner = emu.process.files.reference(file_handle);
        std::array<handle, 2> sections{};

        for (auto& section_handle : sections)
        {
            ASSERT_EQ(
                STATUS_SUCCESS,
                syscalls::handle_NtCreateSection(
                    context,
                    {emu.emu(), output},
                    0xF0005,
                    {emu.emu(), nullptr},
                    {emu.emu(), nullptr},
                    PAGE_READONLY,
                    SEC_IMAGE,
                    file_handle
                )
            );

            section_handle = emu.emu().read_memory<handle>(output);

            const auto* section = emu.process.sections.get(section_handle);
            ASSERT_TRUE(section && section->cached_image_info);
            ASSERT_EQ(section->backing_file.get(), original);
        }

        {
            // Restoring reopens files by path, so the snapshot holds a file whose path still exists.
            const auto& image_path = emu.mod_manager.executable->module_path;
            handle_store<handle_types::file, file, true> files;
            file image{};

            image.name = image_path.u16string();
            image.handle = guest_file{emu.file_sys, image_path, u"rb", emu.file_sys.open(image_path, u"rb").file};

            const auto image_handle = files.store(std::move(image));
            section image_section{};

            image_section.backing_file = files.reference(image_handle);

            utils::buffer_serializer saved;
            saved.write(files);
            saved.write(image_section);

            utils::buffer_deserializer reader(saved.get_buffer());
            reader.register_factory<file_system_wrapper>([&] { return file_system_wrapper{emu.file_sys}; });

            handle_store<handle_types::file, file, true> restored_files;
            section restored_section;

            reader.read(restored_files);
            reader.read(restored_section);

            ASSERT_EQ(restored_section.backing_file.get(), restored_files.get(image_handle));

            const std::weak_ptr<file> restored_owner = restored_section.backing_file;

            ASSERT_TRUE(restored_files.erase(image_handle));

            restored_section.backing_file.reset();
            EXPECT_TRUE(restored_owner.expired());
        }

        ASSERT_EQ(STATUS_SUCCESS, syscalls::handle_NtClose(context, file_handle));
        EXPECT_EQ(emu.process.files.get(file_handle), nullptr);
        ASSERT_EQ(STATUS_INVALID_HANDLE, syscalls::handle_NtClose(context, file_handle));

        const auto replacement = open();
        ASSERT_EQ(replacement.h, file_handle.h);
        ASSERT_NE(emu.process.files.get(replacement), original);
        ASSERT_EQ(STATUS_SUCCESS, syscalls::handle_NtClose(context, replacement));

        size_t notifications = 0;

        emu.callbacks.on_module_load.add([&](mapped_module& image) {
            EXPECT_EQ(image.backing_file.get(), original);
            EXPECT_EQ(image.backing_file->ref_count, 0u);
            EXPECT_TRUE(image.backing_file->is_file());

            ++notifications;
        });

        std::array<uint64_t, 2> views{};

        for (size_t i = 0; i < sections.size(); ++i)
        {
            emu.emu().write_memory<uint64_t>(output + 8, 0);
            emu.emu().write_memory<uint64_t>(output + 16, 0);

            const auto status = syscalls::handle_NtMapViewOfSection(
                context,
                sections[i],
                CURRENT_PROCESS,
                {emu.emu(), output + 8},
                0,
                0,
                {emu.emu(), nullptr},
                {emu.emu(), output + 16},
                ViewUnmap,
                0,
                PAGE_READONLY
            );

            ASSERT_TRUE(NT_SUCCESS(status));

            views[i] = emu.emu().read_memory<uint64_t>(output + 8);
            EXPECT_EQ(emu.emu().read_memory<uint16_t>(views[i]), 0x5A4Du);
            ASSERT_EQ(STATUS_SUCCESS, syscalls::handle_NtClose(context, sections[i]));
        }

        EXPECT_EQ(notifications, 2u);
        EXPECT_FALSE(owner.expired());
        ASSERT_TRUE(emu.mod_manager.unmap(views[0]));
        EXPECT_FALSE(owner.expired());
        ASSERT_TRUE(emu.mod_manager.unmap(views[1]));
        EXPECT_TRUE(owner.expired());
        EXPECT_EQ(emu.process.files.size(), initial_files);
        EXPECT_EQ(emu.process.sections.size(), initial_sections);
    }

    TEST(ExternalSectionTest, DataViewGenerationRejectsReplacedLifetime)
    {
        auto emu = create_sample_emulator();
        auto& memory = emu.memory;

        const auto base = memory.allocate_memory(
            0x2000, memory_permission::read, false, 0, memory_region_kind::file_section_view
        );

        const auto generation = memory.get_data_view_generation(base);
        ASSERT_NE(generation, 0u);
        EXPECT_EQ(memory.get_data_view_generation(base + 0x1fff), generation);
        EXPECT_EQ(memory.get_allocation_generation(base), 0u);
        EXPECT_EQ(memory.get_image_view_generation(base), 0u);
        ASSERT_TRUE(memory.release_memory(base, 0));
        EXPECT_EQ(memory.get_data_view_generation(base), 0u);

        ASSERT_TRUE(
            memory.allocate_memory(base, 0x2000, memory_permission::read, false, memory_region_kind::file_section_view)
        );

        EXPECT_GT(memory.get_data_view_generation(base), generation);
    }
}
