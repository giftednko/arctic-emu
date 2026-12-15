#include "emulation_test_utils.hpp"
#include <syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtFreeVirtualMemory(const syscall_context&, handle, emulator_object<uint64_t>, emulator_object<uint64_t>, uint32_t);
}

namespace sogen::test
{
    namespace
    {
        struct native_free_case
        {
            const char* name;
            uint64_t input_offset;
            uint64_t input_size;
            uint32_t flags;
            NTSTATUS status;
            uint64_t output_offset;
            uint64_t output_size;
            std::array<uint32_t, 4> states;
        };

        // Native Windows 22631 / ntdll 10.0.22621.7582, C854 repeated owned controls.
        constexpr auto native_cases = std::array{
            native_free_case{.name = "release_zero",
                             .input_offset = 0x0,
                             .input_size = 0x0,
                             .flags = 0x8000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x4000,
                             .states = {0x10000, 0x10000, 0x10000, 0x10000}},
            native_free_case{.name = "release_full_nonzero",
                             .input_offset = 0x0,
                             .input_size = 0x4000,
                             .flags = 0x8000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x4000,
                             .states = {0x10000, 0x10000, 0x10000, 0x10000}},
            native_free_case{.name = "release_part_nonzero",
                             .input_offset = 0x0,
                             .input_size = 0x1000,
                             .flags = 0x8000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x1000,
                             .states = {0x10000, 0x1000, 0x1000, 0x1000}},
            native_free_case{.name = "release_byte_nonzero",
                             .input_offset = 0x0,
                             .input_size = 0x1,
                             .flags = 0x8000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x1000,
                             .states = {0x10000, 0x1000, 0x1000, 0x1000}},
            native_free_case{.name = "release_base_plus_one",
                             .input_offset = 0x1,
                             .input_size = 0x0,
                             .flags = 0x8000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x4000,
                             .states = {0x10000, 0x10000, 0x10000, 0x10000}},
            native_free_case{.name = "release_interior_zero",
                             .input_offset = 0x1000,
                             .input_size = 0x0,
                             .flags = 0x8000,
                             .status = 0xc000009f,
                             .output_offset = 0x1000,
                             .output_size = 0x0,
                             .states = {0x1000, 0x1000, 0x1000, 0x1000}},
            native_free_case{.name = "release_interior_page",
                             .input_offset = 0x1000,
                             .input_size = 0x1000,
                             .flags = 0x8000,
                             .status = 0x0,
                             .output_offset = 0x1000,
                             .output_size = 0x1000,
                             .states = {0x1000, 0x10000, 0x1000, 0x1000}},
            native_free_case{.name = "release_cross_page",
                             .input_offset = 0xfff,
                             .input_size = 0x2,
                             .flags = 0x8000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x2000,
                             .states = {0x10000, 0x10000, 0x1000, 0x1000}},
            native_free_case{.name = "decommit_full",
                             .input_offset = 0x0,
                             .input_size = 0x4000,
                             .flags = 0x4000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x4000,
                             .states = {0x2000, 0x2000, 0x2000, 0x2000}},
            native_free_case{.name = "decommit_zero",
                             .input_offset = 0x0,
                             .input_size = 0x0,
                             .flags = 0x4000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x0,
                             .states = {0x2000, 0x2000, 0x2000, 0x2000}},
            native_free_case{.name = "decommit_interior_zero",
                             .input_offset = 0x1000,
                             .input_size = 0x0,
                             .flags = 0x4000,
                             .status = 0xc000009f,
                             .output_offset = 0x1000,
                             .output_size = 0x0,
                             .states = {0x1000, 0x1000, 0x1000, 0x1000}},
            native_free_case{.name = "decommit_cross_page",
                             .input_offset = 0xfff,
                             .input_size = 0x2,
                             .flags = 0x4000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x2000,
                             .states = {0x2000, 0x2000, 0x1000, 0x1000}},
            native_free_case{.name = "free_flags_zero",
                             .input_offset = 0x0,
                             .input_size = 0x0,
                             .flags = 0x0,
                             .status = 0xc00000f2,
                             .output_offset = 0x0,
                             .output_size = 0x0,
                             .states = {0x1000, 0x1000, 0x1000, 0x1000}},
            native_free_case{.name = "combined_free_flags",
                             .input_offset = 0x0,
                             .input_size = 0x0,
                             .flags = 0xc000,
                             .status = 0xc00000f2,
                             .output_offset = 0x0,
                             .output_size = 0x0,
                             .states = {0x1000, 0x1000, 0x1000, 0x1000}},
            native_free_case{.name = "decommit_base_plus_one",
                             .input_offset = 0x1,
                             .input_size = 0x0,
                             .flags = 0x4000,
                             .status = 0x0,
                             .output_offset = 0x0,
                             .output_size = 0x0,
                             .states = {0x2000, 0x2000, 0x2000, 0x2000}},
            native_free_case{.name = "decommit_last_byte",
                             .input_offset = 0x3fff,
                             .input_size = 0x1,
                             .flags = 0x4000,
                             .status = 0x0,
                             .output_offset = 0x3000,
                             .output_size = 0x1000,
                             .states = {0x1000, 0x1000, 0x1000, 0x2000}},
            native_free_case{.name = "release_last_byte",
                             .input_offset = 0x3fff,
                             .input_size = 0x1,
                             .flags = 0x8000,
                             .status = 0x0,
                             .output_offset = 0x3000,
                             .output_size = 0x1000,
                             .states = {0x1000, 0x1000, 0x1000, 0x10000}},
            native_free_case{.name = "decommit_interior_byte",
                             .input_offset = 0x1001,
                             .input_size = 0x1,
                             .flags = 0x4000,
                             .status = 0x0,
                             .output_offset = 0x1000,
                             .output_size = 0x1000,
                             .states = {0x1000, 0x2000, 0x1000, 0x1000}},
            native_free_case{.name = "combined_free_flags_full",
                             .input_offset = 0x0,
                             .input_size = 0x4000,
                             .flags = 0xc000,
                             .status = 0xc00000f2,
                             .output_offset = 0x0,
                             .output_size = 0x4000,
                             .states = {0x1000, 0x1000, 0x1000, 0x1000}},
        };

        class NativeFreeContractTest : public testing::TestWithParam<native_free_case>
        {
        };
    }

    TEST_P(NativeFreeContractTest, MatchesNativeStatusOutputsAndRetainedPages)
    {
        const auto& control = GetParam();
        auto emu = create_empty_emulator();
        auto& memory = emu.memory;
        const auto arguments = memory.allocate_memory(0x1000, memory_permission::read_write);
        const auto base = memory.allocate_memory(0x4000, memory_permission::read_write);
        ASSERT_NE(arguments, 0u);
        ASSERT_NE(base, 0u);
        for (size_t page = 0; page < 4; ++page)
        {
            emu.emu().write_memory<uint8_t>(base + page * 0x1000, static_cast<uint8_t>(0x41 + page));
        }
        emu.emu().write_memory<uint64_t>(arguments, base + control.input_offset);
        emu.emu().write_memory<uint64_t>(arguments + 8, control.input_size);
        const syscall_context context{.win_emu = emu, .emu = emu.vcpu(0).cpu, .vcpu = emu.vcpu(0), .proc = emu.process};
        const auto result = syscalls::handle_NtFreeVirtualMemory(context, CURRENT_PROCESS, {emu.emu(), arguments},
                                                                 {emu.emu(), arguments + 8}, control.flags);
        EXPECT_EQ(result, control.status);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(arguments), base + control.output_offset);
        EXPECT_EQ(emu.emu().read_memory<uint64_t>(arguments + 8), control.output_size);
        for (size_t page = 0; page < 4; ++page)
        {
            SCOPED_TRACE(page);
            const auto address = base + page * 0x1000;
            const auto region = memory.get_region_info(address);
            auto state = MEM_FREE;
            if (region.is_reserved)
            {
                state = MEM_RESERVE;
            }
            if (region.is_committed)
            {
                state = MEM_COMMIT;
            }
            EXPECT_EQ(state, control.states[page]);
            if (control.states[page] == MEM_COMMIT && region.is_committed)
            {
                EXPECT_EQ(emu.emu().read_memory<uint8_t>(address), 0x41 + page);
            }
        }
    }

    INSTANTIATE_TEST_SUITE_P(Windows22631, NativeFreeContractTest, testing::ValuesIn(native_cases),
                             [](const testing::TestParamInfo<native_free_case>& info) { return info.param.name; });
}
