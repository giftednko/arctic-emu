#include "disk_builder.hpp"
#include "firmware_run.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <iterator>
#include <span>

// The machine starts from the file a virtual machine keeps its disk in: made here by the Virtual Hard Disk Image Format Specification
// 1.0 and by MS-VHDX, with the blocks of the disk in the file from the last to the first.

namespace sogen::test
{
    namespace
    {
        constexpr size_t kilobyte = 0x400;
        constexpr size_t megabyte = 0x100000;

        template <typename T>
        void put(bytes& data, const size_t offset, const T value)
        {
            std::memcpy(data.data() + offset, &value, sizeof(T));
        }

        template <typename T>
        void put_swapped(bytes& data, const size_t offset, const T value)
        {
            for (size_t i = 0; i < sizeof(T); ++i)
            {
                data[offset + i] = static_cast<uint8_t>(value >> (8 * (sizeof(T) - 1 - i)));
            }
        }

        void put_text(bytes& data, const size_t offset, const std::string_view text)
        {
            std::memcpy(data.data() + offset, text.data(), text.size());
        }

        bool is_empty(const std::span<const uint8_t> data)
        {
            return std::ranges::all_of(data, [](const uint8_t value) { return value == 0; });
        }

        // The bytes of a block of the disk, the last of which may be shorter.
        std::span<const uint8_t> block_of(const bytes& disk, const size_t index, const size_t size)
        {
            return std::span{disk}.subspan(index * size, std::min(size, disk.size() - index * size));
        }

        // --[ VHD ]---------------------------------------------------------------------------------------------------------

        void put_sum(bytes& data, const size_t first, const size_t size, const size_t sum_at)
        {
            uint32_t sum{};
            for (size_t i = 0; i < size; ++i)
            {
                sum += data[first + i];
            }
            put_swapped<uint32_t>(data, first + sum_at, ~sum);
        }

        constexpr uint32_t fixed = 2;
        constexpr uint32_t dynamic = 3;
        constexpr uint32_t differencing = 4;

        bytes make_footer(const bytes& disk, const uint32_t kind)
        {
            bytes footer(512);
            put_text(footer, 0, "conectix");
            put_swapped<uint32_t>(footer, 8, 2);
            put_swapped<uint32_t>(footer, 12, 0x00010000);
            put_swapped<uint64_t>(footer, 16, kind == fixed ? ~uint64_t{} : 512);
            put_swapped<uint64_t>(footer, 40, disk.size());
            put_swapped<uint64_t>(footer, 48, disk.size());
            put_swapped<uint32_t>(footer, 60, kind);
            put_sum(footer, 0, footer.size(), 64);
            return footer;
        }

        bytes make_fixed_vhd(const bytes& disk)
        {
            auto file = disk;
            const auto footer = make_footer(disk, fixed);
            file.insert(file.end(), footer.begin(), footer.end());
            return file;
        }

        // A disk that grows. A block has a sector of bits in front that say which of its sectors were ever written.
        bytes make_dynamic_vhd(const bytes& disk, const uint32_t kind = dynamic)
        {
            constexpr size_t block_bytes = 512 * kilobyte;
            constexpr size_t table_at = 3 * 512;
            constexpr size_t data_at = 4 * 512;
            const auto blocks = (disk.size() + block_bytes - 1) / block_bytes;
            const auto footer = make_footer(disk, kind);
            bytes file(data_at);
            std::ranges::copy(footer, file.begin());
            put_text(file, 512, "cxsparse");
            put_swapped<uint64_t>(file, 512 + 8, ~uint64_t{});
            put_swapped<uint64_t>(file, 512 + 16, table_at);
            put_swapped<uint32_t>(file, 512 + 24, 0x00010000);
            put_swapped<uint32_t>(file, 512 + 28, static_cast<uint32_t>(blocks));
            put_swapped<uint32_t>(file, 512 + 32, block_bytes);
            put_sum(file, 512, 1024, 36);
            std::fill_n(file.begin() + table_at, 512, uint8_t{0xFF});
            for (auto index = blocks; index-- > 0;)
            {
                const auto content = block_of(disk, index, block_bytes);
                if (is_empty(content))
                {
                    continue;
                }
                const auto at = file.size();
                put_swapped<uint32_t>(file, table_at + index * 4, static_cast<uint32_t>(at / 512));
                file.resize(at + 512 + block_bytes, uint8_t{0xDB});
                std::fill_n(file.begin() + static_cast<ptrdiff_t>(at), 512, uint8_t{});
                for (size_t sector = 0; sector < content.size() / 512; ++sector)
                {
                    const auto data = content.subspan(sector * 512, 512);
                    if (!is_empty(data))
                    {
                        file[at + sector / 8] |= static_cast<uint8_t>(0x80 >> (sector % 8));
                        std::ranges::copy(data, file.begin() + static_cast<ptrdiff_t>(at + 512 + sector * 512));
                    }
                }
            }
            file.insert(file.end(), footer.begin(), footer.end());
            return file;
        }

        // --[ VHDX ]--------------------------------------------------------------------------------------------------------

        using id = std::array<uint8_t, 16>;

        constexpr id block_table{0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08};
        constexpr id metadata{0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E};
        constexpr id file_parameters{0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B};
        constexpr id disk_size{0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8};
        constexpr id logical_sector{0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F};

        void put_crc32c(bytes& data, const size_t first, const size_t size)
        {
            put<uint32_t>(data, first + 4, 0);
            uint32_t value = 0xFFFFFFFF;
            for (size_t i = 0; i < size; ++i)
            {
                value ^= data[first + i];
                for (int bit = 0; bit < 8; ++bit)
                {
                    value = (value >> 1) ^ ((value & 1) != 0 ? 0x82F63B78 : 0);
                }
            }
            put<uint32_t>(data, first + 4, ~value);
        }

        struct vhdx_options
        {
            uint32_t flags{};
            uint32_t sector_size = 512;
            bool has_log{};
            bool first_header_damaged{};
            bool second_header_damaged{};
        };

        bytes make_vhdx(const bytes& disk, const vhdx_options& options = {})
        {
            constexpr size_t metadata_at = 2 * megabyte;
            constexpr size_t table_at = 3 * megabyte;
            constexpr size_t data_at = 4 * megabyte;
            bytes file(data_at);
            put_text(file, 0, "vhdxfile");

            // The first header is the older one, and its log is not that of the disk any more.
            const auto put_header = [&](const size_t at, const uint64_t number, const bool has_log, const bool damaged) {
                put_text(file, at, "head");
                put<uint64_t>(file, at + 8, number);
                file[at + 48] = has_log ? 1 : 0;
                put<uint16_t>(file, at + 66, 1);
                put<uint32_t>(file, at + 68, megabyte);
                put<uint64_t>(file, at + 72, megabyte);
                put_crc32c(file, at, 4 * kilobyte);
                file[at + 100] = damaged ? 1 : 0;
            };
            put_header(64 * kilobyte, 7, !options.second_header_damaged, options.first_header_damaged);
            put_header(128 * kilobyte, 8, options.has_log, options.second_header_damaged);

            const auto put_id = [&](const size_t at, const id& value) {
                std::ranges::copy(value, file.begin() + static_cast<ptrdiff_t>(at));
            };
            for (const auto at : {192 * kilobyte, 256 * kilobyte})
            {
                put_text(file, at, "regi");
                put<uint32_t>(file, at + 8, 2);
                put_id(at + 16, block_table);
                put<uint64_t>(file, at + 32, table_at);
                put<uint32_t>(file, at + 40, megabyte);
                put_id(at + 48, metadata);
                put<uint64_t>(file, at + 64, metadata_at);
                put<uint32_t>(file, at + 72, megabyte);
                put_crc32c(file, at, 64 * kilobyte);
            }

            put_text(file, metadata_at, "metadata");
            put<uint16_t>(file, metadata_at + 10, 3);
            const auto put_item = [&](const size_t index, const id& name, const uint32_t size) {
                const auto at = metadata_at + index * 32;
                put_id(at, name);
                put<uint32_t>(file, at + 16, static_cast<uint32_t>(64 * kilobyte + index * 8));
                put<uint32_t>(file, at + 20, size);
                return metadata_at + 64 * kilobyte + index * 8;
            };
            const auto parameters = put_item(1, file_parameters, 8);
            put<uint32_t>(file, parameters, megabyte);
            put<uint32_t>(file, parameters + 4, options.flags);
            put<uint64_t>(file, put_item(2, disk_size, 8), disk.size());
            put<uint32_t>(file, put_item(3, logical_sector, 4), options.sector_size);

            constexpr uint64_t is_zero = 2;
            constexpr uint64_t is_there = 6;
            for (auto index = (disk.size() + megabyte - 1) / megabyte; index-- > 0;)
            {
                const auto content = block_of(disk, index, megabyte);
                const auto at = file.size();
                put<uint64_t>(file, table_at + index * 8, is_empty(content) ? index % 2 * is_zero : at | is_there);
                if (!is_empty(content))
                {
                    file.resize(at + megabyte, uint8_t{0xDB});
                    std::ranges::copy(content, file.begin() + static_cast<ptrdiff_t>(at));
                }
            }
            return file;
        }

        // --[ The machine ]-------------------------------------------------------------------------------------------------

        bytes make_start_disk(const std::string_view program)
        {
            std::ifstream stream{get_partition() / program, std::ios::binary};
            return make_disk(table::guid, make_volume(16, {std::istreambuf_iterator{stream}, {}}));
        }

        uefi_settings settings_for_disk(const std::filesystem::path& file)
        {
            uefi_settings settings{};
            settings.disk_image = file;
            settings.instruction_limit = 2'000'000'000;
            return settings;
        }

        std::string failure_of(const std::filesystem::path& file, const bytes& data)
        {
            write_file(file, data);
            EXPECT_TRUE(is_disk_image(file)) << "whoever starts from it is told what is wrong with it";
            try
            {
                run_firmware(settings_for_disk(file));
            }
            catch (const std::exception& e)
            {
                return e.what();
            }
            return {};
        }

        class VirtualDiskTest : public testing::Test
        {
          protected:
            void SetUp() override
            {
                if (!has_samples())
                {
                    GTEST_SKIP() << "The EFI samples are not built";
                }
                this->disk_ = make_start_disk("efi-test-files.efi");
            }

            void expect_starts(const bytes& data)
            {
                write_file(this->file_, data);
                EXPECT_TRUE(is_disk_image(this->file_));
                auto settings = settings_for_disk(this->file_);
                settings.clock_start = 1797507200;
                const auto run = run_firmware_and_keep_all(settings);
                expect_all_passed(run, 19);
                if (this->after_.empty())
                {
                    write_file(this->file_, this->disk_);
                    this->after_ = run_firmware_and_keep_all(settings).disk;
                }
                EXPECT_TRUE(run.disk == this->after_) << "the disk is another one than out of a file that is the disk itself";
            }

            void expect_refused(const bytes& data, const std::string_view reason)
            {
                const auto failure = failure_of(this->file_, data);
                EXPECT_NE(failure.find(reason), std::string::npos) << failure;
            }

            bytes disk_{};

          private:
            temporary_directory directory_{"arctic-virtual-disk"};
            std::filesystem::path file_{directory_.path() / "machine.disk"};
            std::vector<std::byte> after_{};
        };
    }

    TEST_F(VirtualDiskTest, TheMachineStartsFromAVhd)
    {
        expect_starts(make_fixed_vhd(this->disk_));
        auto grown = make_dynamic_vhd(this->disk_);
        ASSERT_LT(grown.size(), this->disk_.size());
        expect_starts(grown);
        // The copy of the footer counts where the footer is damaged.
        grown.back() ^= 1;
        expect_starts(grown);
    }

    TEST_F(VirtualDiskTest, TheMachineStartsFromAVhdx)
    {
        expect_starts(make_vhdx(this->disk_));
        expect_starts(make_vhdx(this->disk_, {.first_header_damaged = true}));
        expect_starts(make_vhdx(this->disk_, {.second_header_damaged = true}));
    }

    TEST_F(VirtualDiskTest, AFileThatIsNotTheWholeDiskIsRefusedWithItsReason)
    {
        expect_refused(make_dynamic_vhd(this->disk_, differencing), "differs from another one");
        expect_refused(make_vhdx(this->disk_, {.flags = 2}), "differs from another one");
        expect_refused(make_vhdx(this->disk_, {.has_log = true}), "in its log");
        expect_refused(make_vhdx(this->disk_, {.sector_size = 4096}), "4096 bytes");
        expect_refused(make_vhdx(this->disk_, {.first_header_damaged = true, .second_header_damaged = true}), "copy of its header");

        auto cut = make_vhdx(this->disk_);
        cut.resize(cut.size() - megabyte);
        expect_refused(cut, "cut off");
        cut.resize(3 * megabyte + 1);
        expect_refused(cut, "is damaged");

        auto damaged = make_dynamic_vhd(this->disk_);
        damaged[512 + 30] ^= 1;
        expect_refused(damaged, "header of its table");
        damaged = make_dynamic_vhd(this->disk_);
        damaged[100] = damaged.back() = 1;
        expect_refused(damaged, "copy of its footer");
    }
}
