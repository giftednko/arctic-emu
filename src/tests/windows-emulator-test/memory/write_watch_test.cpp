#include "../emulation_test_utils.hpp"
#include <syscalls/syscall_utils.hpp>

#include <vector>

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

    NTSTATUS handle_NtFreeVirtualMemory(
        const syscall_context& c,
        handle process_handle,
        emulator_object<uint64_t> base_address,
        emulator_object<uint64_t> bytes_to_allocate,
        uint32_t free_type
    );

    NTSTATUS handle_NtProtectVirtualMemory(
        const syscall_context& c,
        handle process_handle,
        emulator_object<uint64_t> base_address,
        emulator_object<uint64_t> bytes_to_protect,
        uint32_t protection,
        emulator_object<uint32_t> old_protection
    );

    NTSTATUS handle_NtReadVirtualMemory(
        const syscall_context& c,
        handle process,
        emulator_pointer address,
        emulator_pointer buffer,
        uint64_t size,
        emulator_object<uint64_t> transferred
    );

    NTSTATUS handle_NtGetWriteWatch(
        const syscall_context& c,
        handle process_handle,
        ULONG flags,
        uint64_t base_address,
        uint64_t region_size,
        uint64_t addresses,
        emulator_object<uint64_t> count,
        emulator_object<ULONG> granularity
    );

    NTSTATUS handle_NtResetWriteWatch(
        const syscall_context& c,
        handle process_handle,
        uint64_t base_address,
        uint64_t region_size
    );
}

namespace sogen::test
{
    namespace
    {
        constexpr uint64_t page_size = 0x1000;
        constexpr uint64_t region_pages = 16;
        constexpr ULONG write_watch_reset = 1;
        constexpr uint64_t capacity = 64;

        // What NtGetWriteWatch answered: the pages as offsets into the region, in pages.
        struct written_pages
        {
            NTSTATUS status{};
            std::vector<uint64_t> pages{};
            ULONG granularity{};
        };

        // The statuses are the ones a Windows 11 machine gives for the same calls.
        class WriteWatchTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                this->machine = std::make_unique<empty_machine>();
                this->emu = &this->machine->emu;

                // The arguments of the calls: two numbers at the start, the addresses of written pages after them.
                this->storage = this->emu->memory.allocate_memory(page_size, memory_permission::read_write);
            }

            bool is_supported() const
            {
                return this->emu->memory.supports_write_watch();
            }

            static syscall_context context(windows_emulator& win_emu)
            {
                return {
                    .win_emu = win_emu,
                    .emu = win_emu.vcpu(0).cpu,
                    .vcpu = win_emu.vcpu(0),
                    .proc = win_emu.process,
                };
            }

            syscall_context context()
            {
                return context(*this->emu);
            }

            NTSTATUS allocate(uint64_t& base, const uint64_t size, const uint32_t type, const uint32_t protection)
            {
                const emulator_object<uint64_t> address{this->emu->memory, this->storage};
                const emulator_object<uint64_t> bytes{this->emu->memory, this->storage + 8};

                address.write(base);
                bytes.write(size);

                const auto status = syscalls::handle_NtAllocateVirtualMemory(
                    this->context(), CURRENT_PROCESS, address, 0, bytes, type, protection
                );

                base = address.read();

                return status;
            }

            uint64_t watch(const uint32_t protection = PAGE_READWRITE)
            {
                uint64_t base{};

                EXPECT_EQ(
                    STATUS_SUCCESS,
                    this->allocate(
                        base, region_pages * page_size, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, protection
                    )
                );

                return base;
            }

            NTSTATUS free(const uint64_t base, const uint64_t size, const uint32_t type)
            {
                const emulator_object<uint64_t> address{this->emu->memory, this->storage};
                const emulator_object<uint64_t> bytes{this->emu->memory, this->storage + 8};

                address.write(base);
                bytes.write(size);

                return syscalls::handle_NtFreeVirtualMemory(this->context(), CURRENT_PROCESS, address, bytes, type);
            }

            NTSTATUS protect(const uint64_t base, const uint64_t size, const uint32_t protection)
            {
                const emulator_object<uint64_t> address{this->emu->memory, this->storage};
                const emulator_object<uint64_t> bytes{this->emu->memory, this->storage + 8};

                address.write(base);
                bytes.write(size);

                return syscalls::handle_NtProtectVirtualMemory(
                    this->context(),
                    CURRENT_PROCESS,
                    address,
                    bytes,
                    protection,
                    {this->emu->memory, this->storage + 16}
                );
            }

            static written_pages written(
                windows_emulator& win_emu,
                const uint64_t storage,
                const uint64_t base,
                const uint64_t size,
                const ULONG flags = 0,
                const uint64_t room = capacity,
                const handle process = CURRENT_PROCESS,
                const uint64_t origin = 0
            )
            {
                const emulator_object<uint64_t> count{win_emu.memory, storage};
                const emulator_object<ULONG> granularity{win_emu.memory, storage + 8};
                const auto addresses = storage + 0x100;

                count.write(room);
                granularity.write(0xDEAD);

                written_pages result{};

                result.status = syscalls::handle_NtGetWriteWatch(
                    context(win_emu), process, flags, base, size, addresses, count, granularity
                );

                result.granularity = granularity.read();

                if (result.status == STATUS_SUCCESS)
                {
                    for (uint64_t i = 0; i < count.read(); ++i)
                    {
                        const auto page = win_emu.memory.read_memory<uint64_t>(addresses + i * sizeof(uint64_t));
                        result.pages.push_back((page - (origin ? origin : base)) / page_size);
                    }
                }

                return result;
            }

            written_pages written(const uint64_t base, const ULONG flags = 0, const uint64_t room = capacity)
            {
                return written(*this->emu, this->storage, base, region_pages * page_size, flags, room);
            }

            std::vector<uint64_t> pages(const uint64_t base, const ULONG flags = 0)
            {
                const auto result = this->written(base, flags);
                EXPECT_EQ(STATUS_SUCCESS, result.status);
                EXPECT_EQ(page_size, result.granularity);

                return result.pages;
            }

            // A write of the emulator, as when a system call returns something into the program's memory.
            void write(const uint64_t address, const uint64_t size = 1)
            {
                const std::vector<uint8_t> data(static_cast<size_t>(size), 0x5A);
                this->emu->memory.write_memory(address, data.data(), data.size());
            }

            // An emulator cannot be moved to where it is kept, so it is made there.
            struct empty_machine
            {
                windows_emulator emu{create_empty_emulator()};
            };

            std::unique_ptr<empty_machine> machine{};
            windows_emulator* emu{};
            uint64_t storage{};
        };

        using page_list = std::vector<uint64_t>;
    }

    TEST_F(WriteWatchTest, MemoryIsWatchedFromItsReservation)
    {
        if (!this->is_supported())
        {
            GTEST_SKIP() << "The backend does not watch writes";
        }

        for (const auto protection : {PAGE_READWRITE, PAGE_READONLY, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS})
        {
            uint64_t base{};

            EXPECT_EQ(
                STATUS_SUCCESS,
                this->allocate(base, region_pages * page_size, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, protection)
            );

            EXPECT_TRUE(this->emu->memory.is_write_watched(base, region_pages * page_size));
            EXPECT_EQ(STATUS_SUCCESS, this->free(base, 0, MEM_RELEASE));
        }

        uint64_t reserved{};

        EXPECT_EQ(
            STATUS_SUCCESS,
            this->allocate(reserved, region_pages * page_size, MEM_RESERVE | MEM_WRITE_WATCH, PAGE_READWRITE)
        );

        EXPECT_TRUE(this->pages(reserved).empty());
        EXPECT_EQ(STATUS_SUCCESS, this->free(reserved, 0, MEM_RELEASE));

        // Not later, and not without a reservation of its own.
        const auto regions = this->emu->memory.get_reserved_regions().size();
        uint64_t base{};

        EXPECT_EQ(
            STATUS_INVALID_PARAMETER,
            this->allocate(base, region_pages * page_size, MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE)
        );

        EXPECT_EQ(
            STATUS_INVALID_PARAMETER, this->allocate(base, region_pages * page_size, MEM_WRITE_WATCH, PAGE_READWRITE)
        );

        EXPECT_EQ(0u, base);
        EXPECT_EQ(regions, this->emu->memory.get_reserved_regions().size());

        uint64_t plain{};
        ASSERT_EQ(STATUS_SUCCESS, this->allocate(plain, region_pages * page_size, MEM_RESERVE, PAGE_READWRITE));

        auto inside = plain;

        EXPECT_EQ(
            STATUS_INVALID_PARAMETER,
            this->allocate(inside, 4 * page_size, MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE)
        );

        EXPECT_FALSE(this->emu->memory.is_write_watched(plain, page_size));
        EXPECT_EQ(STATUS_INVALID_PARAMETER_1, this->written(plain).status);
    }

    TEST_F(WriteWatchTest, WhatTheSystemWritesIsWritten)
    {
        if (!this->is_supported())
        {
            GTEST_SKIP() << "The backend does not watch writes";
        }

        const auto base = this->watch();
        EXPECT_TRUE(this->pages(base).empty());

        this->write(base + 5 * page_size + 7);
        this->write(base + 2 * page_size);
        this->write(base + 2 * page_size + 9);

        EXPECT_EQ((page_list{2, 5}), this->pages(base));

        // Asking does not change the answer.
        EXPECT_EQ((page_list{2, 5}), this->pages(base));

        // A write that crosses into the next page is a write to both.
        this->write(base + 9 * page_size - 1, 2);
        EXPECT_EQ((page_list{2, 5, 8, 9}), this->pages(base));

        // The copy a system call makes for the program, into pages 11 and 12.
        const emulator_object<uint64_t> transferred{this->emu->memory, this->storage + 0x80};

        EXPECT_EQ(
            STATUS_SUCCESS,
            syscalls::handle_NtReadVirtualMemory(
                this->context(), CURRENT_PROCESS, this->storage, base + 12 * page_size - 8, 16, transferred
            )
        );

        EXPECT_EQ(16u, transferred.read());
        EXPECT_EQ((page_list{2, 5, 8, 9, 11, 12}), this->pages(base));

        // A call that fails before it copies anything writes nothing.
        EXPECT_EQ(
            STATUS_SUCCESS,
            syscalls::handle_NtResetWriteWatch(this->context(), CURRENT_PROCESS, base, region_pages * page_size)
        );

        handle nothing{};
        nothing.bits = 0x1234;

        EXPECT_EQ(
            STATUS_INVALID_HANDLE,
            syscalls::handle_NtReadVirtualMemory(
                this->context(), nothing, this->storage, base + page_size, 16, transferred
            )
        );

        EXPECT_TRUE(this->pages(base).empty());
    }

    TEST_F(WriteWatchTest, AResetTakesThePagesItReturns)
    {
        if (!this->is_supported())
        {
            GTEST_SKIP() << "The backend does not watch writes";
        }

        const auto base = this->watch();

        for (const auto page : page_list{0, 1, 2, 7})
        {
            this->write(base + page * page_size);
        }

        // With room for one page it is the lowest, and the others stay written.
        auto result = this->written(base, write_watch_reset, 1);
        EXPECT_EQ(STATUS_SUCCESS, result.status);
        EXPECT_EQ((page_list{0}), result.pages);
        EXPECT_EQ((page_list{1, 2, 7}), this->pages(base));

        // A part of the region, with an address and a size inside pages.
        result = written(
            *this->emu, this->storage, base + 2 * page_size + 5, 10, write_watch_reset, capacity, CURRENT_PROCESS, base
        );

        EXPECT_EQ(STATUS_SUCCESS, result.status);
        EXPECT_EQ((page_list{2}), result.pages);
        EXPECT_EQ((page_list{1, 7}), this->pages(base));

        EXPECT_EQ((page_list{1, 7}), this->pages(base, write_watch_reset));
        EXPECT_TRUE(this->pages(base).empty());

        // A page that was reset is written by the next write to it.
        this->write(base + 7 * page_size + 100);
        EXPECT_EQ((page_list{7}), this->pages(base));

        EXPECT_EQ(
            STATUS_SUCCESS,
            syscalls::handle_NtResetWriteWatch(this->context(), CURRENT_PROCESS, base + 7 * page_size, page_size)
        );

        EXPECT_TRUE(this->pages(base).empty());
    }

    TEST_F(WriteWatchTest, ArgumentsFailAsOnWindows)
    {
        if (!this->is_supported())
        {
            GTEST_SKIP() << "The backend does not watch writes";
        }

        const auto base = this->watch();
        const auto size = region_pages * page_size;

        this->write(base);

        const auto query = [&](const uint64_t address,
                               const uint64_t length,
                               const ULONG flags = 0,
                               const uint64_t room = capacity,
                               const handle process = CURRENT_PROCESS) {
            return written(*this->emu, this->storage, address, length, flags, room, process);
        };

        // Nothing is written back when the call fails.
        auto result = query(base, size, 0, 0);
        EXPECT_EQ(STATUS_INVALID_PARAMETER_5, result.status);
        EXPECT_EQ(0xDEADu, result.granularity);
        EXPECT_EQ(STATUS_INVALID_PARAMETER_4, query(base, 0).status);
        EXPECT_EQ(STATUS_INVALID_PARAMETER_2, query(base, size, 2).status);
        EXPECT_EQ(STATUS_INVALID_PARAMETER_2, query(base, size, 3).status);
        EXPECT_EQ(STATUS_INVALID_PARAMETER_1, query(base + 8 * page_size, size).status);
        EXPECT_EQ(STATUS_INVALID_PARAMETER_1, query(0, 4 * page_size).status);
        EXPECT_EQ(STATUS_INVALID_PARAMETER_1, query(this->storage, page_size).status);
        EXPECT_EQ(capacity, this->emu->memory.read_memory<uint64_t>(this->storage));

        handle nothing{};
        nothing.bits = 0x1234;

        EXPECT_EQ(STATUS_INVALID_HANDLE, query(base, page_size, 0, 4, nothing).status);
        EXPECT_EQ(STATUS_INVALID_HANDLE, syscalls::handle_NtResetWriteWatch(this->context(), nothing, base, page_size));

        // The pointers are probed before anything else is looked at.
        const emulator_object<uint64_t> count{this->emu->memory, this->storage};
        const emulator_object<ULONG> granularity{this->emu->memory, this->storage + 8};

        count.write(4);

        EXPECT_EQ(
            STATUS_ACCESS_VIOLATION,
            syscalls::handle_NtGetWriteWatch(
                this->context(),
                CURRENT_PROCESS,
                0,
                base,
                page_size,
                this->storage + 0x100,
                {this->emu->memory},
                granularity
            )
        );

        EXPECT_EQ(
            STATUS_ACCESS_VIOLATION,
            syscalls::handle_NtGetWriteWatch(
                this->context(), CURRENT_PROCESS, 0, base, page_size, this->storage + 0x100, count, {this->emu->memory}
            )
        );

        EXPECT_EQ(
            STATUS_ACCESS_VIOLATION,
            syscalls::handle_NtGetWriteWatch(
                this->context(), CURRENT_PROCESS, 0, base, page_size, 0, count, granularity
            )
        );

        EXPECT_EQ(
            STATUS_INVALID_PARAMETER_3, syscalls::handle_NtResetWriteWatch(this->context(), CURRENT_PROCESS, base, 0)
        );

        EXPECT_EQ(
            STATUS_INVALID_PARAMETER_1,
            syscalls::handle_NtResetWriteWatch(this->context(), CURRENT_PROCESS, base + 8 * page_size, size)
        );

        EXPECT_EQ(
            STATUS_INVALID_PARAMETER_1,
            syscalls::handle_NtResetWriteWatch(this->context(), CURRENT_PROCESS, this->storage, page_size)
        );

        // None of them reset anything.
        EXPECT_EQ((page_list{0}), this->pages(base));
    }

    TEST_F(WriteWatchTest, ProtectingIsNotWritingAndDecommittingForgets)
    {
        if (!this->is_supported())
        {
            GTEST_SKIP() << "The backend does not watch writes";
        }

        const auto base = this->watch();
        EXPECT_EQ(STATUS_SUCCESS, this->protect(base + 12 * page_size, page_size, PAGE_READONLY));
        EXPECT_EQ(STATUS_SUCCESS, this->protect(base + 12 * page_size, page_size, PAGE_READWRITE));
        EXPECT_TRUE(this->pages(base).empty());

        // The pages around the one whose protection changed are watched as before.
        this->write(base + 11 * page_size);
        this->write(base + 13 * page_size);

        EXPECT_EQ((page_list{11, 13}), this->pages(base));

        this->write(base + 14 * page_size);
        EXPECT_EQ(STATUS_SUCCESS, this->free(base + 14 * page_size, page_size, MEM_DECOMMIT));
        EXPECT_EQ((page_list{11, 13}), this->pages(base));

        // Committed again the page is new: not written, and written by the next write.
        auto page = base + 14 * page_size;
        EXPECT_EQ(STATUS_SUCCESS, this->allocate(page, page_size, MEM_COMMIT, PAGE_READWRITE));
        EXPECT_EQ((page_list{11, 13}), this->pages(base));

        this->write(base + 14 * page_size);
        EXPECT_EQ((page_list{11, 13, 14}), this->pages(base));

        EXPECT_EQ(STATUS_SUCCESS, this->free(base, 0, MEM_RELEASE));
        EXPECT_FALSE(this->emu->memory.is_write_watched(base, page_size));
        EXPECT_EQ(STATUS_INVALID_PARAMETER_1, this->written(base).status);
    }

    TEST_F(WriteWatchTest, LargeRegionsCostNoMoreThanOthers)
    {
        if (!this->is_supported())
        {
            GTEST_SKIP() << "The backend does not watch writes";
        }

        // A quarter of a gigabyte is one mapping, not one for each page: this would take minutes otherwise.
        constexpr uint64_t large_pages = 0x10000;
        uint64_t base{};

        ASSERT_EQ(
            STATUS_SUCCESS,
            this->allocate(base, large_pages * page_size, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE)
        );

        for (uint64_t page = 0; page < large_pages; page += 0x100)
        {
            this->write(base + page * page_size);
        }

        const auto addresses = this->emu->memory.allocate_memory(
            0x200 * sizeof(uint64_t), memory_permission::read_write
        );

        const emulator_object<uint64_t> count{this->emu->memory, this->storage};
        count.write(0x200);

        EXPECT_EQ(
            STATUS_SUCCESS,
            syscalls::handle_NtGetWriteWatch(
                this->context(),
                CURRENT_PROCESS,
                write_watch_reset,
                base,
                large_pages * page_size,
                addresses,
                count,
                {this->emu->memory, this->storage + 8}
            )
        );

        EXPECT_EQ(0x100u, count.read());

        EXPECT_EQ(
            base + 0xFF00 * page_size, this->emu->memory.read_memory<uint64_t>(addresses + 0xFF * sizeof(uint64_t))
        );

        EXPECT_EQ(STATUS_SUCCESS, this->free(base, 0, MEM_RELEASE));
    }

    TEST_F(WriteWatchTest, ASavedStateKeepsWhatWasWritten)
    {
        if (!this->is_supported())
        {
            GTEST_SKIP() << "The backend does not watch writes";
        }

        const auto base = this->watch();
        this->write(base + 2 * page_size);
        this->write(base + 5 * page_size);

        EXPECT_EQ((page_list{2, 5}), this->pages(base, write_watch_reset));

        this->write(base + 5 * page_size);
        this->write(base + 9 * page_size);

        utils::buffer_serializer state{};
        this->emu->serialize(state);

        auto restored = create_empty_emulator();
        utils::buffer_deserializer reader{state};

        restored.deserialize(reader);

        // Putting the memory back wrote none of it.
        const auto size = region_pages * page_size;
        ASSERT_TRUE(restored.memory.is_write_watched(base, size));
        EXPECT_EQ((page_list{5, 9}), written(restored, this->storage, base, size).pages);
        EXPECT_EQ(0x5A, restored.memory.read_memory<uint8_t>(base + 2 * page_size));

        // And the pages are watched as they were: page 2 is clean, page 3 was never touched.
        const uint8_t value = 1;
        restored.memory.write_memory(base + 2 * page_size, &value, sizeof(value));
        restored.memory.write_memory(base + 3 * page_size, &value, sizeof(value));

        EXPECT_EQ((page_list{2, 3, 5, 9}), written(restored, this->storage, base, size).pages);
    }
}
