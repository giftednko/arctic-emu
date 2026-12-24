#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>

namespace sogen::syscalls
{
    NTSTATUS handle_NtAllocateVirtualMemory(
        const syscall_context& c,
        handle process_handle,
        emulator_object<uint64_t> base_address,
        uint64_t zero_bits,
        emulator_object<uint64_t> bytes_to_allocate,
        uint32_t allocation_type,
        uint32_t page_protection
    );

    NTSTATUS handle_NtAllocateVirtualMemoryEx(
        const syscall_context& c,
        handle process_handle,
        emulator_object<uint64_t> base_address,
        emulator_object<uint64_t> bytes_to_allocate,
        uint32_t allocation_type,
        uint32_t page_protection,
        emulator_object<MEM_EXTENDED_PARAMETER64> extended_parameters,
        ULONG extended_parameter_count
    );

    NTSTATUS handle_NtQueryVirtualMemory(
        const syscall_context& c,
        handle process_handle,
        uint64_t base_address,
        uint32_t info_class,
        uint64_t memory_information,
        uint64_t memory_information_length,
        emulator_object<uint64_t> return_length
    );

    NTSTATUS handle_NtCreateSection(
        const syscall_context& c,
        emulator_object<handle> section_handle,
        ACCESS_MASK desired_access,
        emulator_object<OBJECT_ATTRIBUTES<EmulatorTraits<Emu64>>> object_attributes,
        emulator_object<ULARGE_INTEGER> maximum_size,
        ULONG section_page_protection,
        ULONG allocation_attributes,
        handle file_handle
    );

    NTSTATUS handle_NtMapViewOfSection(
        const syscall_context& c,
        handle section_handle,
        handle process_handle,
        emulator_object<uint64_t> base_address,
        EMULATOR_CAST(EmulatorTraits<Emu64>::ULONG_PTR, ULONG_PTR) zero_bits,
        EMULATOR_CAST(EmulatorTraits<Emu64>::SIZE_T, SIZE_T) commit_size,
        emulator_object<LARGE_INTEGER> section_offset,
        emulator_object<EMULATOR_CAST(EmulatorTraits<Emu64>::SIZE_T, SIZE_T)> view_size,
        SECTION_INHERIT inherit_disposition,
        ULONG allocation_type,
        ULONG win32_protect
    );

    NTSTATUS handle_NtMapViewOfSectionEx(
        const syscall_context& c,
        handle section_handle,
        handle process_handle,
        emulator_object<uint64_t> base_address,
        emulator_object<LARGE_INTEGER> section_offset,
        emulator_object<EMULATOR_CAST(EmulatorTraits<Emu64>::SIZE_T, SIZE_T)> view_size,
        ULONG allocation_type,
        ULONG page_protection,
        uint64_t extended_parameters,
        ULONG extended_parameter_count
    );

    NTSTATUS handle_NtUnmapViewOfSection(const syscall_context& c, handle process_handle, uint64_t base_address);

    NTSTATUS handle_NtQuerySystemInformation(
        const syscall_context& c,
        uint32_t info_class,
        uint64_t system_information,
        uint32_t system_information_length,
        emulator_object<uint32_t> return_length
    );
}

// Every expected value was measured with NtAllocateVirtualMemory(Ex), NtQueryVirtualMemory, NtMapViewOfSection(Ex) and
// GetSystemInfo on Windows 11 26200.
namespace sogen::test
{
    namespace
    {
        constexpr uint64_t far_away = 0x0000'0200'0000'0000;

        struct allocation
        {
            NTSTATUS status{};
            uint64_t base{};
            uint64_t size{};
        };

        class AllocationPlacementTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                emulator_interfaces interfaces{};
                interfaces.ui = std::make_unique<null_ui_backend>();
                interfaces.audio = std::make_unique<null_audio_backend>();
                interfaces.console = std::make_unique<null_console_backend>();

                this->emu = std::make_unique<windows_emulator>(
                    create_x86_64_emulator_from_environment(),
                    emulator_settings{
                        .disable_logging = true,
                        .emulation_root = get_emulator_root(),
                        .load_registry = false,
                    },
                    emulator_callbacks{},
                    std::move(interfaces)
                );

                this->storage = this->emu->memory.allocate_memory(0x1000, memory_permission::read_write);
            }

            syscall_context context() const
            {
                return {
                    .win_emu = *this->emu,
                    .emu = this->emu->vcpu(0).cpu,
                    .vcpu = this->emu->vcpu(0),
                    .proc = this->emu->process,
                };
            }

            allocation allocate(
                const uint64_t base,
                const uint64_t size,
                const uint32_t type,
                const uint64_t zero_bits = 0,
                const uint32_t protection = PAGE_READWRITE
            )
            {
                const emulator_object<uint64_t> base_address{this->emu->memory, this->storage};
                const emulator_object<uint64_t> bytes{this->emu->memory, this->storage + 8};

                base_address.write(base);
                bytes.write(size);

                const auto status = syscalls::handle_NtAllocateVirtualMemory(
                    this->context(), CURRENT_PROCESS, base_address, zero_bits, bytes, type, protection
                );

                return {.status = status, .base = base_address.read(), .size = bytes.read()};
            }

            allocation allocate_within(
                const uint64_t size,
                const uint32_t type,
                const MEM_ADDRESS_REQUIREMENTS64& requirements
            )
            {
                const emulator_object<uint64_t> base_address{this->emu->memory, this->storage};
                const emulator_object<uint64_t> bytes{this->emu->memory, this->storage + 8};

                const emulator_object<MEM_ADDRESS_REQUIREMENTS64> address_requirements{
                    this->emu->memory,
                    this->storage + 0x10,
                };

                const emulator_object<MEM_EXTENDED_PARAMETER64> parameter{this->emu->memory, this->storage + 0x40};

                base_address.write(0);
                bytes.write(size);
                address_requirements.write(requirements);

                MEM_EXTENDED_PARAMETER64 address_parameter{};
                address_parameter.Type = MemExtendedParameterAddressRequirements;
                address_parameter.Pointer = address_requirements.value();
                parameter.write(address_parameter);

                const auto status = syscalls::handle_NtAllocateVirtualMemoryEx(
                    this->context(), CURRENT_PROCESS, base_address, bytes, type, PAGE_READWRITE, parameter, 1
                );

                return {.status = status, .base = base_address.read(), .size = bytes.read()};
            }

            void release(const uint64_t base) const
            {
                ASSERT_TRUE(this->emu->memory.release_memory(base, 0)) << std::hex << base;
            }

            EMU_MEMORY_BASIC_INFORMATION64 query(const uint64_t address)
            {
                const auto information = this->storage + 0x100;

                EXPECT_EQ(
                    syscalls::handle_NtQueryVirtualMemory(
                        this->context(),
                        CURRENT_PROCESS,
                        address,
                        MemoryBasicInformation,
                        information,
                        sizeof(EMU_MEMORY_BASIC_INFORMATION64),
                        {this->emu->memory}
                    ),
                    STATUS_SUCCESS
                );

                return this->emu->memory.read_memory<EMU_MEMORY_BASIC_INFORMATION64>(information);
            }

            handle create_section(const uint64_t size)
            {
                const emulator_object<handle> section{this->emu->memory, this->storage + 0x200};
                const emulator_object<ULARGE_INTEGER> maximum_size{this->emu->memory, this->storage + 0x208};

                maximum_size.write(ULARGE_INTEGER{.QuadPart = size});

                EXPECT_EQ(
                    syscalls::handle_NtCreateSection(
                        this->context(), section, 0, {this->emu->memory}, maximum_size, PAGE_READWRITE, SEC_COMMIT, {}
                    ),
                    STATUS_SUCCESS
                );

                return section.read();
            }

            allocation map_view(
                const handle section,
                const uint64_t base,
                const uint32_t type,
                const uint64_t zero_bits = 0
            )
            {
                const emulator_object<uint64_t> base_address{this->emu->memory, this->storage};
                const emulator_object<uint64_t> bytes{this->emu->memory, this->storage + 8};

                base_address.write(base);
                bytes.write(0);

                const auto status = syscalls::handle_NtMapViewOfSection(
                    this->context(),
                    section,
                    CURRENT_PROCESS,
                    base_address,
                    zero_bits,
                    0,
                    {this->emu->memory},
                    bytes,
                    ViewUnmap,
                    type,
                    PAGE_READWRITE
                );

                return {.status = status, .base = base_address.read(), .size = bytes.read()};
            }

            // With no requirements, NtMapViewOfSectionEx gets no extended parameter at all.
            allocation map_view_within(
                const handle section,
                const uint32_t type,
                const std::optional<MEM_ADDRESS_REQUIREMENTS64>& requirements,
                const uint64_t base = 0
            )
            {
                const emulator_object<uint64_t> base_address{this->emu->memory, this->storage};
                const emulator_object<uint64_t> bytes{this->emu->memory, this->storage + 8};

                const emulator_object<MEM_ADDRESS_REQUIREMENTS64> address_requirements{
                    this->emu->memory,
                    this->storage + 0x10,
                };

                const emulator_object<MEM_EXTENDED_PARAMETER64> parameter{this->emu->memory, this->storage + 0x40};

                base_address.write(base);
                bytes.write(0);

                if (requirements)
                {
                    address_requirements.write(*requirements);

                    MEM_EXTENDED_PARAMETER64 address_parameter{};
                    address_parameter.Type = MemExtendedParameterAddressRequirements;
                    address_parameter.Pointer = address_requirements.value();
                    parameter.write(address_parameter);
                }

                const auto status = syscalls::handle_NtMapViewOfSectionEx(
                    this->context(),
                    section,
                    CURRENT_PROCESS,
                    base_address,
                    {this->emu->memory},
                    bytes,
                    type,
                    PAGE_READWRITE,
                    requirements ? parameter.value() : 0,
                    requirements ? 1 : 0
                );

                return {.status = status, .base = base_address.read(), .size = bytes.read()};
            }

            void unmap(const uint64_t base)
            {
                ASSERT_EQ(syscalls::handle_NtUnmapViewOfSection(this->context(), CURRENT_PROCESS, base), STATUS_SUCCESS)
                    << std::hex << base;
            }

            std::unique_ptr<windows_emulator> emu;
            uint64_t storage{};
        };
    }

    TEST_F(AllocationPlacementTest, ReservationStartsAtTheAllocationGranularityBelowTheBase)
    {
        const struct
        {
            uint64_t offset;
            uint64_t size;
            uint64_t expected_offset;
            uint64_t expected_size;
        } requests[] = {
            {.offset = 0x1800, .size = 0x1000, .expected_offset = 0, .expected_size = 0x3000},
            {.offset = 0x3000, .size = 0x1000, .expected_offset = 0, .expected_size = 0x4000},
            {.offset = 0xFFF, .size = 2, .expected_offset = 0, .expected_size = 0x2000},
            {.offset = 0x11800, .size = 0x1000, .expected_offset = 0x10000, .expected_size = 0x3000},
        };

        for (const auto& request : requests)
        {
            const auto reserved = this->allocate(far_away + request.offset, request.size, MEM_RESERVE);
            ASSERT_EQ(reserved.status, STATUS_SUCCESS) << std::hex << request.offset;
            EXPECT_EQ(reserved.base, far_away + request.expected_offset) << std::hex << request.offset;
            EXPECT_EQ(reserved.size, request.expected_size) << std::hex << request.offset;
            EXPECT_EQ(this->emu->memory.get_region_info(reserved.base).allocation_length, request.expected_size);

            this->release(reserved.base);
        }
    }

    TEST_F(AllocationPlacementTest, CommitStartsAtThePageBelowTheBaseAndCoversEveryTouchedPage)
    {
        ASSERT_EQ(this->allocate(far_away, 0x10000, MEM_RESERVE).status, STATUS_SUCCESS);

        const auto committed = this->allocate(far_away + 0x1800, 0x1000, MEM_COMMIT);
        ASSERT_EQ(committed.status, STATUS_SUCCESS);
        EXPECT_EQ(committed.base, far_away + 0x1000);
        EXPECT_EQ(committed.size, 0x2000u);
        EXPECT_FALSE(this->emu->memory.get_region_info(far_away).is_committed);

        const auto pages = this->emu->memory.get_region_info(far_away + 0x1000);
        EXPECT_TRUE(pages.is_committed);
        EXPECT_EQ(pages.length, 0x2000u);
        EXPECT_FALSE(this->emu->memory.get_region_info(far_away + 0x3000).is_committed);

        const auto straddling = this->allocate(far_away + 0x4FFF, 2, MEM_COMMIT);
        ASSERT_EQ(straddling.status, STATUS_SUCCESS);
        EXPECT_EQ(straddling.base, far_away + 0x4000);
        EXPECT_EQ(straddling.size, 0x2000u);
    }

    TEST_F(AllocationPlacementTest, ReserveAndCommitCommitsTheWholeRoundedRegion)
    {
        const auto allocated = this->allocate(far_away + 0x1800, 0x1000, MEM_RESERVE | MEM_COMMIT);
        ASSERT_EQ(allocated.status, STATUS_SUCCESS);
        EXPECT_EQ(allocated.base, far_away);
        EXPECT_EQ(allocated.size, 0x3000u);

        const auto region = this->emu->memory.get_region_info(far_away);
        EXPECT_TRUE(region.is_committed);
        EXPECT_EQ(region.length, 0x3000u);
    }

    TEST_F(AllocationPlacementTest, ReservationRoundedOntoAnAllocationConflicts)
    {
        ASSERT_EQ(this->allocate(far_away, 0x1000, MEM_RESERVE).status, STATUS_SUCCESS);

        const auto over = this->allocate(far_away + 0x1000, 0x1000, MEM_RESERVE);
        EXPECT_EQ(over.status, STATUS_CONFLICTING_ADDRESSES);
        EXPECT_EQ(over.base, far_away + 0x1000);
        EXPECT_EQ(over.size, 0x1000u);
        EXPECT_EQ(this->emu->memory.get_region_info(far_away).allocation_length, 0x1000u);

        EXPECT_EQ(this->allocate(far_away + 0x10000, 0x1000, MEM_RESERVE).status, STATUS_SUCCESS);
    }

    TEST_F(AllocationPlacementTest, CommitReachingPastTheReservationConflicts)
    {
        ASSERT_EQ(this->allocate(far_away, 0x10000, MEM_RESERVE).status, STATUS_SUCCESS);

        const auto past_end = this->allocate(far_away + 0x7800, 0x9000, MEM_COMMIT);
        EXPECT_EQ(past_end.status, STATUS_CONFLICTING_ADDRESSES);
        EXPECT_EQ(past_end.base, far_away + 0x7800);
        EXPECT_EQ(past_end.size, 0x9000u);
        EXPECT_FALSE(this->emu->memory.get_region_info(far_away + 0x7000).is_committed);
    }

    TEST_F(AllocationPlacementTest, BasesInTheFirst64KiBConflict)
    {
        for (const uint64_t base : {uint64_t{1}, uint64_t{0x1800}, uint64_t{0xF000}})
        {
            for (const uint32_t type : {uint32_t{MEM_RESERVE}, uint32_t{MEM_COMMIT}})
            {
                const auto allocated = this->allocate(base, 0x2000, type);
                EXPECT_EQ(allocated.status, STATUS_CONFLICTING_ADDRESSES) << std::hex << base << ' ' << type;
                EXPECT_EQ(allocated.base, base) << std::hex << base << ' ' << type;
            }

            EXPECT_FALSE(this->emu->memory.get_region_info(base).is_reserved) << std::hex << base;
        }
    }

    TEST_F(AllocationPlacementTest, TopDownPlacesEachAllocationBelowThePrevious)
    {
        const auto first = this->allocate(0, 0x10000, MEM_RESERVE | MEM_TOP_DOWN);
        ASSERT_EQ(first.status, STATUS_SUCCESS);

        const auto second = this->allocate(0, 0x1000, MEM_RESERVE | MEM_TOP_DOWN);
        ASSERT_EQ(second.status, STATUS_SUCCESS);
        EXPECT_EQ(second.base, first.base - 0x10000);

        const auto committed = this->allocate(0, 0x1000, MEM_COMMIT | MEM_TOP_DOWN);
        ASSERT_EQ(committed.status, STATUS_SUCCESS);
        EXPECT_EQ(committed.base, second.base - 0x10000);
        EXPECT_TRUE(this->emu->memory.get_region_info(committed.base).is_committed);

        const auto unaligned_size = this->allocate(0, 0x12345, MEM_RESERVE | MEM_COMMIT | MEM_TOP_DOWN);
        ASSERT_EQ(unaligned_size.status, STATUS_SUCCESS);
        EXPECT_EQ(unaligned_size.size, 0x13000u);
        EXPECT_EQ(unaligned_size.base, align_down(committed.base - 0x13000, ALLOCATION_GRANULARITY));
    }

    TEST_F(AllocationPlacementTest, TopDownStartsWhereWindowsStartsTheSearchOfAProcess)
    {
        // MiInitializeProcessTopDownEntropy starts it below 0x7FF600000000, less up to 4 GiB of randomness.
        for (const uint64_t highest : {uint64_t{0}, uint64_t{0x7FFF'FFFE'FFFF}})
        {
            const auto allocated = this->allocate_within(
                0x10000, MEM_RESERVE | MEM_TOP_DOWN, {.HighestEndingAddress = highest}
            );

            ASSERT_EQ(allocated.status, STATUS_SUCCESS) << std::hex << highest;
            EXPECT_LE(allocated.base + allocated.size, 0x7FF6'0000'0000u) << std::hex << highest;
            EXPECT_GE(allocated.base, 0x7FF5'0000'0000u) << std::hex << highest;

            this->release(allocated.base);
        }
    }

    TEST_F(AllocationPlacementTest, TopDownWithinRequirementsAboveTheStartBeginsAtTheirTop)
    {
        const auto bounded = this->allocate_within(
            0x10000,
            MEM_RESERVE | MEM_TOP_DOWN,
            {.LowestStartingAddress = 0x7FF7'0000'0000, .HighestEndingAddress = 0x7FF7'FFFF'FFFF}
        );

        ASSERT_EQ(bounded.status, STATUS_SUCCESS);
        EXPECT_EQ(bounded.base, 0x7FF7'FFFF'0000u);

        this->release(bounded.base);

        const auto lowest_above = this->allocate_within(
            0x10000, MEM_RESERVE | MEM_TOP_DOWN, {.LowestStartingAddress = 0x7FF6'0000'0000}
        );

        ASSERT_EQ(lowest_above.status, STATUS_SUCCESS);
        EXPECT_EQ(lowest_above.base, 0x7FFF'FFFE'0000u);
    }

    TEST_F(AllocationPlacementTest, TopDownStartsBelowTheZeroBitsLimit)
    {
        const struct
        {
            uint64_t zero_bits;
            uint64_t expected_base;
        } limits[] = {
            {.zero_bits = 1, .expected_base = 0x7FFF0000},
            {.zero_bits = 0x7FFEFFFF, .expected_base = 0x7FFF0000},
            {.zero_bits = 0xFFFFFFFF, .expected_base = 0xFFFF0000},
            {.zero_bits = 0x1AAAAAAA, .expected_base = 0x1FFF0000},
            {.zero_bits = 0x3FFFFFFFFF, .expected_base = 0x3FFFFF0000},
        };

        for (const auto& limit : limits)
        {
            const auto allocated = this->allocate(0, 0x10000, MEM_RESERVE | MEM_TOP_DOWN, limit.zero_bits);
            ASSERT_EQ(allocated.status, STATUS_SUCCESS) << std::hex << limit.zero_bits;
            EXPECT_EQ(allocated.base, limit.expected_base) << std::hex << limit.zero_bits;

            this->release(allocated.base);
        }
    }

    TEST_F(AllocationPlacementTest, TopDownStaysWithinTheAddressRequirements)
    {
        const auto bounded = this->allocate_within(
            0x10000,
            MEM_RESERVE | MEM_TOP_DOWN,
            {.LowestStartingAddress = 0x10000000, .HighestEndingAddress = 0x2FFFFFFF}
        );

        ASSERT_EQ(bounded.status, STATUS_SUCCESS);
        EXPECT_EQ(bounded.base, 0x2FFF0000u);

        this->release(bounded.base);

        const auto aligned = this->allocate_within(
            0x10000,
            MEM_RESERVE | MEM_TOP_DOWN,
            {.LowestStartingAddress = 0x10000000, .HighestEndingAddress = 0x2FFFFFFF, .Alignment = 0x100000}
        );

        ASSERT_EQ(aligned.status, STATUS_SUCCESS);
        EXPECT_EQ(aligned.base, 0x2FF00000u);

        this->release(aligned.base);

        const auto bottom_up = this->allocate_within(
            0x10000, MEM_RESERVE, {.LowestStartingAddress = 0x10000000, .HighestEndingAddress = 0x2FFFFFFF}
        );

        ASSERT_EQ(bottom_up.status, STATUS_SUCCESS);
        EXPECT_EQ(bottom_up.base, 0x10000000u);

        this->release(bottom_up.base);

        ASSERT_EQ(this->allocate(0x2FF00000, 0x100000, MEM_RESERVE).status, STATUS_SUCCESS);

        const auto below_the_taken_top = this->allocate_within(
            0x10000,
            MEM_RESERVE | MEM_TOP_DOWN,
            {.LowestStartingAddress = 0x10000000, .HighestEndingAddress = 0x2FFFFFFF}
        );

        ASSERT_EQ(below_the_taken_top.status, STATUS_SUCCESS);
        EXPECT_EQ(below_the_taken_top.base, 0x2FEF0000u);
    }

    TEST_F(AllocationPlacementTest, TopDownIsIgnoredWhenTheBaseIsGiven)
    {
        const auto allocated = this->allocate(far_away + 0x30000, 0x1000, MEM_RESERVE | MEM_TOP_DOWN);
        ASSERT_EQ(allocated.status, STATUS_SUCCESS);
        EXPECT_EQ(allocated.base, far_away + 0x30000);
        EXPECT_EQ(allocated.size, 0x1000u);
    }

    TEST_F(AllocationPlacementTest, RangeWithoutRoomAnswersNoMemory)
    {
        ASSERT_EQ(this->allocate(0x2FF00000, 0x100000, MEM_RESERVE).status, STATUS_SUCCESS);

        for (const uint32_t type : {uint32_t{MEM_RESERVE}, uint32_t{MEM_RESERVE | MEM_TOP_DOWN}})
        {
            const auto full = this->allocate_within(
                0x10000, type, {.LowestStartingAddress = 0x2FF00000, .HighestEndingAddress = 0x2FFFFFFF}
            );

            EXPECT_EQ(full.status, STATUS_NO_MEMORY) << std::hex << type;
            EXPECT_EQ(full.base, 0u) << std::hex << type;
            EXPECT_EQ(full.size, 0x10000u) << std::hex << type;
        }
    }

    TEST_F(AllocationPlacementTest, CommitWhereNothingIsReservedConflicts)
    {
        const auto nothing_reserved = this->allocate(far_away, 0x1000, MEM_COMMIT);
        EXPECT_EQ(nothing_reserved.status, STATUS_CONFLICTING_ADDRESSES);
        EXPECT_EQ(nothing_reserved.base, far_away);
        EXPECT_EQ(nothing_reserved.size, 0x1000u);
        EXPECT_FALSE(this->emu->memory.get_region_info(far_away).is_reserved);

        ASSERT_EQ(this->allocate(far_away, 0x10000, MEM_RESERVE).status, STATUS_SUCCESS);
        ASSERT_EQ(this->allocate(far_away + 0x10000, 0x10000, MEM_RESERVE).status, STATUS_SUCCESS);

        const auto across_both = this->allocate(far_away + 0xF000, 0x2000, MEM_COMMIT);
        EXPECT_EQ(across_both.status, STATUS_CONFLICTING_ADDRESSES);
        EXPECT_EQ(across_both.base, far_away + 0xF000);
        EXPECT_FALSE(this->emu->memory.get_region_info(far_away + 0xF000).is_committed);
        EXPECT_FALSE(this->emu->memory.get_region_info(far_away + 0x10000).is_committed);
    }

    TEST_F(AllocationPlacementTest, CommitWithoutABaseReservesAndCommits)
    {
        const auto committed = this->allocate(0, 0x1000, MEM_COMMIT);
        ASSERT_EQ(committed.status, STATUS_SUCCESS);
        EXPECT_NE(committed.base, 0u);
        EXPECT_EQ(committed.size, 0x1000u);

        const auto region = this->emu->memory.get_region_info(committed.base);
        EXPECT_TRUE(region.is_committed);
        EXPECT_EQ(region.kind, memory_region_kind::private_allocation);
    }

    TEST_F(AllocationPlacementTest, CommitInAnImageOrAFileViewIsAlreadyCommitted)
    {
        for (const auto kind : {memory_region_kind::section_image, memory_region_kind::file_section_view})
        {
            ASSERT_TRUE(
                this->emu->memory.allocate_memory(far_away, 0x2000, memory_permission::read_write, false, kind)
            );

            for (const uint32_t protection : {uint32_t{PAGE_READWRITE}, uint32_t{PAGE_READONLY}})
            {
                for (const uint64_t page : {far_away, far_away + 0x1000})
                {
                    const auto committed = this->allocate(page, 0x1000, MEM_COMMIT, 0, protection);
                    EXPECT_EQ(committed.status, STATUS_ALREADY_COMMITTED) << std::hex << page << ' ' << protection;
                    EXPECT_EQ(committed.base, page);
                }
            }

            EXPECT_EQ(
                this->emu->memory.get_region_info(far_away).permissions,
                nt_memory_permission{memory_permission::read_write}
            );

            this->release(far_away);
        }
    }

    TEST_F(AllocationPlacementTest, CommitInAViewOfAReservedSectionStaysInsideTheView)
    {
        ASSERT_TRUE(this->emu->memory.allocate_memory(
            far_away, 0x10000, memory_permission::read_write, true, memory_region_kind::pagefile_section_view
        ));

        const auto page = this->allocate(far_away + 0x1000, 0x1000, MEM_COMMIT);
        ASSERT_EQ(page.status, STATUS_SUCCESS);
        EXPECT_EQ(page.base, far_away + 0x1000);
        EXPECT_TRUE(this->emu->memory.get_region_info(far_away + 0x1000).is_committed);

        EXPECT_EQ(this->allocate(far_away + 0xF000, 0x2000, MEM_COMMIT).status, STATUS_CONFLICTING_ADDRESSES);
        EXPECT_FALSE(this->emu->memory.get_region_info(far_away + 0xF000).is_committed);
    }

    TEST_F(AllocationPlacementTest, QueryNamesNoProtectionForReservedPages)
    {
        ASSERT_EQ(this->allocate(far_away, 0x10000, MEM_RESERVE, 0, PAGE_EXECUTE_READWRITE).status, STATUS_SUCCESS);

        const auto reservation = this->query(far_away);
        EXPECT_EQ(reservation.RegionSize, 0x10000);
        EXPECT_EQ(reservation.State, static_cast<DWORD>(MEM_RESERVE));
        EXPECT_EQ(reservation.Protect, 0u);
        EXPECT_EQ(reservation.AllocationProtect, static_cast<DWORD>(PAGE_EXECUTE_READWRITE));
        EXPECT_EQ(reservation.Type, static_cast<DWORD>(MEM_PRIVATE));

        ASSERT_EQ(this->allocate(far_away + 0x2000, 0x1000, MEM_COMMIT, 0, PAGE_READONLY).status, STATUS_SUCCESS);

        const auto page = this->query(far_away + 0x2000);
        EXPECT_EQ(page.RegionSize, 0x1000);
        EXPECT_EQ(page.State, static_cast<DWORD>(MEM_COMMIT));
        EXPECT_EQ(page.Protect, static_cast<DWORD>(PAGE_READONLY));
        EXPECT_EQ(page.AllocationProtect, static_cast<DWORD>(PAGE_EXECUTE_READWRITE));

        const auto after = this->query(far_away + 0x3000);
        EXPECT_EQ(after.RegionSize, 0xD000);
        EXPECT_EQ(after.State, static_cast<DWORD>(MEM_RESERVE));
        EXPECT_EQ(after.Protect, 0u);
        EXPECT_EQ(after.AllocationProtect, static_cast<DWORD>(PAGE_EXECUTE_READWRITE));

        ASSERT_TRUE(this->emu->memory.decommit_memory(far_away + 0x2000, 0x1000));

        const auto decommitted = this->query(far_away + 0x2000);
        EXPECT_EQ(decommitted.RegionSize, 0xE000);
        EXPECT_EQ(decommitted.State, static_cast<DWORD>(MEM_RESERVE));
        EXPECT_EQ(decommitted.Protect, 0u);

        this->release(far_away);

        const auto free = this->query(far_away);
        EXPECT_EQ(free.State, static_cast<DWORD>(MEM_FREE));
        EXPECT_EQ(free.Protect, static_cast<DWORD>(PAGE_NOACCESS));
        EXPECT_EQ(free.AllocationProtect, 0u);
        EXPECT_EQ(free.Type, 0u);
    }

    TEST_F(AllocationPlacementTest, QueryNamesNoProtectionForTheReservedPagesOfAView)
    {
        ASSERT_TRUE(this->emu->memory.allocate_memory(
            far_away, 0x10000, memory_permission::read_write, true, memory_region_kind::pagefile_section_view
        ));

        const auto view = this->query(far_away);
        EXPECT_EQ(view.RegionSize, 0x10000);
        EXPECT_EQ(view.State, static_cast<DWORD>(MEM_RESERVE));
        EXPECT_EQ(view.Protect, 0u);
        EXPECT_EQ(view.AllocationProtect, static_cast<DWORD>(PAGE_READWRITE));
        EXPECT_EQ(view.Type, static_cast<DWORD>(MEM_MAPPED));
    }

    TEST_F(AllocationPlacementTest, BaseOrSizeBeyondTheUserHalfIsAnInvalidParameter)
    {
        const struct
        {
            uint64_t base;
            uint64_t size;
        } requests[] = {
            {.base = 0x10000, .size = 0x7FFF'FFFF'0000},
            {.base = 0x10000, .size = 0x8000'0000'0000},
            {.base = 0x10000, .size = 0xFFFF'FFFF'FFFF'F000},
            {.base = 0x7FFF'FFFE'0000, .size = 0x10001},
            {.base = 0x7FFF'FFFE'F800, .size = 0x801},
            {.base = 0x7FFF'FFFE'FFFF, .size = 0x800},
            {.base = 0x7FFF'FFFF'0000, .size = 0x800},
            {.base = 0x7FFF'FFFF'FFFF, .size = 0x800},
            {.base = 0x8000'0000'0000, .size = 0x800},
            {.base = 0xFFFF'8000'0000'0000, .size = 0x800},
        };

        for (const auto& request : requests)
        {
            for (const uint32_t type : {uint32_t{MEM_RESERVE}, uint32_t{MEM_COMMIT}})
            {
                const auto refused = this->allocate(request.base, request.size, type);

                EXPECT_EQ(refused.status, STATUS_INVALID_PARAMETER)
                    << std::hex << request.base << ' ' << request.size << ' ' << type;

                EXPECT_EQ(refused.base, request.base);
                EXPECT_EQ(refused.size, request.size);
            }
        }

        for (const uint64_t size :
             {uint64_t{0x8000'0000'0000}, uint64_t{0xFFFF'FFFF'FFFF'F000}, uint64_t{0xFFFF'FFFF'FFFF'FFFF}})
        {
            EXPECT_EQ(this->allocate(0, size, MEM_RESERVE).status, STATUS_INVALID_PARAMETER) << std::hex << size;
        }
    }

    TEST_F(AllocationPlacementTest, RangesEndingAtTheTopOfTheUserHalfAreAllowed)
    {
        const auto last = this->allocate(0x7FFF'FFFE'0000, 0x10000, MEM_RESERVE);
        ASSERT_EQ(last.status, STATUS_SUCCESS);
        EXPECT_EQ(last.base, 0x7FFF'FFFE'0000u);
        EXPECT_EQ(last.size, 0x10000u);

        this->release(last.base);

        const auto rounded = this->allocate(0x7FFF'FFFE'F800, 0x800, MEM_RESERVE);
        ASSERT_EQ(rounded.status, STATUS_SUCCESS);
        EXPECT_EQ(rounded.base, 0x7FFF'FFFE'0000u);
        EXPECT_EQ(rounded.size, 0x10000u);

        this->release(rounded.base);

        EXPECT_EQ(this->allocate(0x7FFF'FFFE'0000, 0x10000, MEM_COMMIT).status, STATUS_CONFLICTING_ADDRESSES);
        EXPECT_EQ(this->allocate(0x7FFF'FFFE'F800, 0x800, MEM_COMMIT).status, STATUS_CONFLICTING_ADDRESSES);
    }

    TEST_F(AllocationPlacementTest, SizeThatNoFreeRangeCouldHoldConflicts)
    {
        // Every process has KUSER_SHARED_DATA there, so no range below 2 GiB is as large as all of it.
        ASSERT_EQ(this->allocate(0x7FFE0000, 0x1000, MEM_RESERVE).status, STATUS_SUCCESS);

        const struct
        {
            uint64_t size;
            uint32_t type;
            uint64_t zero_bits;
            NTSTATUS expected;
        } requests[] = {
            {.size = 0x7FFF'FFFF'0000, .type = MEM_RESERVE, .zero_bits = 0, .expected = STATUS_CONFLICTING_ADDRESSES},
            {
                .size = 0x7FFF'FFFF'0000,
                .type = MEM_RESERVE | MEM_TOP_DOWN,
                .zero_bits = 0,
                .expected = STATUS_CONFLICTING_ADDRESSES,
            },
            {.size = 0x7FFF'FFFE'0000, .type = MEM_RESERVE, .zero_bits = 0, .expected = STATUS_NO_MEMORY},
            {.size = 0x8000'0000, .type = MEM_RESERVE, .zero_bits = 1, .expected = STATUS_CONFLICTING_ADDRESSES},
            {.size = 0x7FFF'0000, .type = MEM_RESERVE, .zero_bits = 1, .expected = STATUS_NO_MEMORY},
        };

        for (const auto& request : requests)
        {
            const auto refused = this->allocate(0, request.size, request.type, request.zero_bits);

            EXPECT_EQ(refused.status, request.expected)
                << std::hex << request.size << ' ' << request.type << ' ' << request.zero_bits;

            EXPECT_EQ(refused.base, 0u);
            EXPECT_EQ(refused.size, request.size);
        }
    }

    TEST_F(AllocationPlacementTest, AddressRequirementsWithoutRoomForTheSize)
    {
        constexpr MEM_ADDRESS_REQUIREMENTS64 window{
            .LowestStartingAddress = 0x2FF00000,
            .HighestEndingAddress = 0x2FFFFFFF,
        };

        for (const uint32_t type : {uint32_t{MEM_RESERVE}, uint32_t{MEM_RESERVE | MEM_TOP_DOWN}})
        {
            const auto too_large = this->allocate_within(0x200000, type, window);
            EXPECT_EQ(too_large.status, STATUS_INVALID_PARAMETER) << std::hex << type;
            EXPECT_EQ(too_large.base, 0u);
            EXPECT_EQ(too_large.size, 0x200000u);
        }

        ASSERT_EQ(this->allocate(0x2FF00000, 0x100000, MEM_RESERVE).status, STATUS_SUCCESS);

        const auto taken = this->allocate_within(0x100000, MEM_RESERVE, window);
        EXPECT_EQ(taken.status, STATUS_CONFLICTING_ADDRESSES);
        EXPECT_EQ(taken.base, 0u);
        EXPECT_EQ(taken.size, 0x100000u);

        this->release(0x2FF00000);

        const auto free = this->allocate_within(0x100000, MEM_RESERVE, window);
        ASSERT_EQ(free.status, STATUS_SUCCESS);
        EXPECT_EQ(free.base, 0x2FF00000u);
    }

    TEST_F(AllocationPlacementTest, TopDownViewGoesWhereATopDownAllocationWould)
    {
        const auto section = this->create_section(0x10000);
        const auto allocation = this->allocate(0, 0x10000, MEM_RESERVE | MEM_TOP_DOWN);

        ASSERT_EQ(allocation.status, STATUS_SUCCESS);

        this->release(allocation.base);

        const auto view = this->map_view(section, 0, MEM_TOP_DOWN);
        ASSERT_EQ(view.status, STATUS_SUCCESS);
        EXPECT_EQ(view.base, allocation.base);
        EXPECT_EQ(view.size, 0x10000u);

        const auto second = this->map_view(section, 0, MEM_TOP_DOWN);
        ASSERT_EQ(second.status, STATUS_SUCCESS);
        EXPECT_EQ(second.base, view.base - 0x10000);

        this->unmap(view.base);
        this->unmap(second.base);

        const auto ex = this->map_view_within(section, MEM_TOP_DOWN, std::nullopt);
        ASSERT_EQ(ex.status, STATUS_SUCCESS);
        EXPECT_EQ(ex.base, allocation.base);

        this->unmap(ex.base);

        const auto at_a_base = this->map_view(section, far_away + 0x40000, MEM_TOP_DOWN);
        ASSERT_EQ(at_a_base.status, STATUS_SUCCESS);
        EXPECT_EQ(at_a_base.base, far_away + 0x40000);
    }

    TEST_F(AllocationPlacementTest, TopDownViewStartsBelowTheZeroBitsLimit)
    {
        const auto section = this->create_section(0x10000);

        for (const auto& [zero_bits, expected_base] :
             {std::pair{uint64_t{1}, uint64_t{0x7FFF0000}}, std::pair{uint64_t{0xFFFFFFFF}, uint64_t{0xFFFF0000}}})
        {
            const auto view = this->map_view(section, 0, MEM_TOP_DOWN, zero_bits);
            ASSERT_EQ(view.status, STATUS_SUCCESS) << std::hex << zero_bits;
            EXPECT_EQ(view.base, expected_base) << std::hex << zero_bits;

            this->unmap(view.base);
        }

        // KUSER_SHARED_DATA is at 0x7FFE0000 in every process, so 128 KiB end below it.
        ASSERT_EQ(this->allocate(0x7FFE0000, 0x1000, MEM_RESERVE).status, STATUS_SUCCESS);

        const auto larger = this->map_view(this->create_section(0x20000), 0, MEM_TOP_DOWN, 1);
        ASSERT_EQ(larger.status, STATUS_SUCCESS);
        EXPECT_EQ(larger.base, 0x7FFC0000u);
        EXPECT_EQ(larger.size, 0x20000u);
    }

    TEST_F(AllocationPlacementTest, ViewStaysWithinTheAddressRequirements)
    {
        const auto section = this->create_section(0x10000);

        constexpr MEM_ADDRESS_REQUIREMENTS64 window{
            .LowestStartingAddress = 0x10000000,
            .HighestEndingAddress = 0x2FFFFFFF,
        };

        const auto top_down = this->map_view_within(section, MEM_TOP_DOWN, window);
        ASSERT_EQ(top_down.status, STATUS_SUCCESS);
        EXPECT_EQ(top_down.base, 0x2FFF0000u);
        EXPECT_EQ(top_down.size, 0x10000u);

        this->unmap(top_down.base);

        const auto bottom_up = this->map_view_within(section, 0, window);
        ASSERT_EQ(bottom_up.status, STATUS_SUCCESS);
        EXPECT_EQ(bottom_up.base, 0x10000000u);

        this->unmap(bottom_up.base);

        const auto above_the_start = this->map_view_within(
            section,
            MEM_TOP_DOWN,
            MEM_ADDRESS_REQUIREMENTS64{
                .LowestStartingAddress = 0x7FF7'0000'0000,
                .HighestEndingAddress = 0x7FF7'FFFF'FFFF,
            }
        );

        ASSERT_EQ(above_the_start.status, STATUS_SUCCESS);
        EXPECT_EQ(above_the_start.base, 0x7FF7'FFFF'0000u);

        this->unmap(above_the_start.base);

        const auto at_a_base = this->map_view_within(section, 0, MEM_ADDRESS_REQUIREMENTS64{}, far_away);
        ASSERT_EQ(at_a_base.status, STATUS_SUCCESS);
        EXPECT_EQ(at_a_base.base, far_away);
    }

    TEST_F(AllocationPlacementTest, ViewAddressRequirementsAreCheckedAndTakeNoAlignment)
    {
        const auto section = this->create_section(0x10000);

        const struct
        {
            uint32_t type;
            MEM_ADDRESS_REQUIREMENTS64 requirements;
            uint64_t base;
        } requests[] = {
            {
                .type = MEM_TOP_DOWN,
                .requirements =
                    {.LowestStartingAddress = 0x10000000, .HighestEndingAddress = 0x2FFFFFFF, .Alignment = 0x100000},
                .base = 0,
            },
            {
                .type = MEM_TOP_DOWN,
                .requirements =
                    {.LowestStartingAddress = 0x10000000, .HighestEndingAddress = 0x2FFFFFFF, .Alignment = 0x10000},
                .base = 0,
            },
            {
                .type = 0,
                .requirements =
                    {.LowestStartingAddress = 0x10000000, .HighestEndingAddress = 0x2FFFFFFF, .Alignment = 0x10000},
                .base = 0,
            },
            {.type = 0, .requirements = {.Alignment = 0x100000}, .base = 0},
            {
                .type = 0,
                .requirements = {.LowestStartingAddress = 0x10001000, .HighestEndingAddress = 0x2FFFFFFF},
                .base = 0,
            },
            {
                .type = 0,
                .requirements = {.LowestStartingAddress = 0x10000000, .HighestEndingAddress = 0x2FFF0000},
                .base = 0,
            },
            {
                .type = 0,
                .requirements = {.LowestStartingAddress = 0x10000000, .HighestEndingAddress = 0x2FFFFFFF},
                .base = far_away,
            },
        };

        for (const auto& request : requests)
        {
            const auto refused = this->map_view_within(section, request.type, request.requirements, request.base);

            EXPECT_EQ(refused.status, STATUS_INVALID_PARAMETER)
                << std::hex << request.requirements.LowestStartingAddress << ' ' << request.requirements.Alignment
                << ' ' << request.base;

            EXPECT_EQ(refused.base, request.base);
            EXPECT_EQ(refused.size, 0u);
        }

        EXPECT_FALSE(this->emu->memory.get_region_info(far_away).is_reserved);
    }

    TEST_F(AllocationPlacementTest, ViewWithoutRoomInItsRangeAnswersNoMemory)
    {
        const auto large_section = this->create_section(0x20000);

        const auto too_large = this->map_view_within(
            large_section,
            0,
            MEM_ADDRESS_REQUIREMENTS64{.LowestStartingAddress = 0x2FF00000, .HighestEndingAddress = 0x2FF0FFFF}
        );

        EXPECT_EQ(too_large.status, STATUS_NO_MEMORY);
        EXPECT_EQ(too_large.base, 0u);
        EXPECT_EQ(too_large.size, 0u);

        const auto section = this->create_section(0x10000);

        ASSERT_EQ(this->allocate(0x2FF00000, 0x100000, MEM_RESERVE).status, STATUS_SUCCESS);

        for (const uint64_t highest : {uint64_t{0x2FF0FFFF}, uint64_t{0x2FFFFFFF}})
        {
            for (const uint32_t type : {uint32_t{0}, uint32_t{MEM_TOP_DOWN}})
            {
                const auto taken = this->map_view_within(
                    section,
                    type,
                    MEM_ADDRESS_REQUIREMENTS64{.LowestStartingAddress = 0x2FF00000, .HighestEndingAddress = highest}
                );

                EXPECT_EQ(taken.status, STATUS_NO_MEMORY) << std::hex << highest << ' ' << type;
                EXPECT_EQ(taken.base, 0u);
            }
        }
    }

    TEST_F(AllocationPlacementTest, Wow64ProcessIsToldTheHighestAddressOfItsExecutable)
    {
        mapped_module executable{};
        this->emu->mod_manager.executable = &executable;
        this->emu->process.is_wow64_process = true;

        const auto highest_address = [&] {
            const auto information = this->storage + 0x100;

            EXPECT_EQ(
                syscalls::handle_NtQuerySystemInformation(
                    this->context(),
                    SystemEmulationBasicInformation,
                    information,
                    sizeof(SYSTEM_BASIC_INFORMATION64),
                    {this->emu->memory}
                ),
                STATUS_SUCCESS
            );

            return this->emu->memory.read_memory<SYSTEM_BASIC_INFORMATION64>(information).MaximumUserModeAddress;
        };

        // GetSystemInfo of 32-bit code, built without and with /LARGEADDRESSAWARE.
        executable.characteristics = 0x0102; // IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE
        EXPECT_EQ(highest_address(), 0x7FFEFFFFu);

        executable.characteristics |= IMAGE_FILE_LARGE_ADDRESS_AWARE;
        EXPECT_EQ(highest_address(), 0xFFFEFFFFu);

        this->emu->process.is_wow64_process = false;
        this->emu->mod_manager.executable = nullptr;
    }
}
