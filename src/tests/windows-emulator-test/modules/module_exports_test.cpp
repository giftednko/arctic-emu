#include "../std_include.hpp"

#include "module/module_mapping.hpp"
#include <syscalls/syscall_utils.hpp>
#include <utils/io.hpp>

namespace sogen::test
{
    namespace
    {
        // profapi.dll exports every function by ordinal only.
        constexpr auto ordinal_only_module = R"(C:\Windows\System32\profapi.dll)";

        mapped_module& map_ordinal_only_module(windows_emulator& emu)
        {
            auto* mod = emu.mod_manager.map_module(ordinal_only_module, emu.log);

            if (!mod)
            {
                throw std::runtime_error("Failed to map profapi.dll");
            }

            return *mod;
        }

        IMAGE_EXPORT_DIRECTORY read_export_directory(const memory_manager& memory, const mapped_module& mod)
        {
            const auto dos_header = memory.read_memory<PEDosHeader_t>(mod.image_base);
            const auto nt_headers = memory.read_memory<PENTHeaders_t<uint64_t>>(mod.image_base + dos_header.e_lfanew);
            const auto& entry = nt_headers.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

            return memory.read_memory<IMAGE_EXPORT_DIRECTORY>(mod.image_base + entry.VirtualAddress);
        }

        size_t count_used_export_slots(
            const memory_manager& memory,
            const mapped_module& mod,
            const IMAGE_EXPORT_DIRECTORY& directory
        )
        {
            size_t used_slots = 0;

            for (DWORD slot = 0; slot < directory.NumberOfFunctions; ++slot)
            {
                const auto rva = memory.read_memory<DWORD>(
                    mod.image_base + directory.AddressOfFunctions + slot * sizeof(DWORD)
                );

                if (rva != 0)
                {
                    ++used_slots;
                }
            }

            return used_slots;
        }
    }

    TEST(ModuleExportsTest, OrdinalOnlyExportsAreCollected)
    {
        auto emu = create_empty_emulator();
        const auto& mod = map_ordinal_only_module(emu);

        const auto directory = read_export_directory(emu.memory, mod);
        ASSERT_EQ(directory.NumberOfNames, 0u);
        ASSERT_GT(directory.NumberOfFunctions, 0u);

        ASSERT_EQ(mod.exports.size(), count_used_export_slots(emu.memory, mod, directory));

        for (const auto& symbol : mod.exports)
        {
            EXPECT_EQ(symbol.name, "#" + std::to_string(symbol.ordinal));
            EXPECT_GE(symbol.ordinal, directory.Base);
            EXPECT_LT(symbol.ordinal, directory.Base + directory.NumberOfFunctions);
            EXPECT_EQ(symbol.address, mod.image_base + symbol.rva);
            EXPECT_EQ(mod.find_export(symbol.name), symbol.address);
            EXPECT_TRUE(mod.address_names.contains(symbol.address));
        }
    }

    TEST(ModuleExportsTest, MemoryMappedModuleCollectsSameExportsAsFileMappedModule)
    {
        auto emu = create_empty_emulator();
        const auto& file_mapped = map_ordinal_only_module(emu);

        ASSERT_FALSE(file_mapped.exports.empty());

        const auto memory_mapped = map_module_from_memory<uint64_t>(
            emu.memory, file_mapped.image_base, file_mapped.size_of_image, file_mapped.module_path
        );

        ASSERT_EQ(memory_mapped.exports.size(), file_mapped.exports.size());

        for (size_t i = 0; i < file_mapped.exports.size(); ++i)
        {
            const auto& expected = file_mapped.exports[i];
            const auto& actual = memory_mapped.exports[i];

            EXPECT_EQ(actual.name, expected.name);
            EXPECT_EQ(actual.ordinal, expected.ordinal);
            EXPECT_EQ(actual.rva, expected.rva);
            EXPECT_EQ(actual.address, expected.address);
        }

        EXPECT_EQ(memory_mapped.address_names, file_mapped.address_names);
    }

    TEST(InitialImageTest, Native64NotifiesOnlyExecutableAndNtdllBeforeFirstInstruction)
    {
        std::vector<std::string> loads{};
        emulator_callbacks callbacks{};

        callbacks.on_module_load.add([&](const mapped_module& mod) { loads.push_back(mod.name); });

        auto emu = create_sample_emulator(emulator_settings{.use_relative_time = true}, {}, std::move(callbacks));
        emu.setup_process_if_necessary();

        ASSERT_FALSE(emu.process.is_wow64_process);
        ASSERT_EQ(loads.size(), 2u);
        EXPECT_EQ(loads[0], "test-sample.exe");
        EXPECT_EQ(loads[1], "ntdll.dll");
        EXPECT_EQ(emu.mod_manager.modules().size(), 2u);
        EXPECT_EQ(emu.mod_manager.win32u, nullptr);

        emu.save_snapshot();

        auto* later = emu.mod_manager.map_module(R"(C:\Windows\System32\win32u.dll)", emu.log);
        ASSERT_NE(later, nullptr);
        EXPECT_EQ(emu.mod_manager.win32u, later);
        EXPECT_EQ(loads.size(), 3u);
        EXPECT_EQ(loads.back(), "win32u.dll");
        EXPECT_FALSE(later->is_static);

        const auto later_base = later->image_base;
        EXPECT_TRUE(emu.mod_manager.unmap(later_base));
        EXPECT_EQ(emu.mod_manager.win32u, nullptr);
        EXPECT_EQ(emu.mod_manager.find_by_address(later_base), nullptr);

        emu.restore_snapshot();
        EXPECT_EQ(emu.mod_manager.modules().size(), 2u);
        EXPECT_EQ(emu.mod_manager.win32u, nullptr);
    }

    TEST(InitialImageTest, OfflineProviderHasSameSyscallTableAsMappedWin32u)
    {
        auto emu = create_sample_emulator();
        emu.setup_process_if_necessary();

        const windows_path path{R"(C:\Windows\System32\win32u.dll)"};
        const auto offline = read_pe64_image(emu.file_sys.read_file(path));
        const auto expected = find_syscalls(offline.exports, offline.bytes);

        EXPECT_GT(expected.size(), 100u);
        EXPECT_EQ(emu.mod_manager.modules().size(), 2u);

        const auto* mapped = emu.mod_manager.map_module(path, emu.log);
        ASSERT_NE(mapped, nullptr);

        const auto mapped_bytes = emu.emu().read_memory(mapped->image_base, static_cast<size_t>(mapped->size_of_image));
        EXPECT_EQ(find_syscalls(mapped->exports, mapped_bytes), expected);

        utils::buffer_serializer snapshot{};
        emu.serialize(snapshot);

        ASSERT_TRUE(emu.mod_manager.unmap(mapped->image_base));

        utils::buffer_deserializer restore{snapshot};
        emu.deserialize(restore);

        ASSERT_NE(emu.mod_manager.win32u, nullptr);
        EXPECT_EQ(emu.mod_manager.win32u->name, "win32u.dll");
    }
} // namespace sogen::test
