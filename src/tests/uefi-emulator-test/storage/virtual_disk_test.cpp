#include "disk_builder.hpp"
#include "../firmware_run.hpp"
#include "virtual_disk_builder.hpp"

#include <gtest/gtest.h>

#include <fstream>
#include <iterator>

// The machine starts from the file a virtual machine keeps its disk in.

namespace sogen::test
{
    namespace
    {
        constexpr size_t megabyte = 0x100000;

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

                EXPECT_TRUE(run.disk == this->after_)
                    << "the disk is another one than out of a file that is the disk itself";
            }

            void expect_refused(const bytes& data, const std::string_view reason)
            {
                const auto failure = failure_of(this->file_, data);
                EXPECT_NE(failure.find(reason), std::string::npos) << failure;
            }

            std::filesystem::path beside(const std::string_view name) const
            {
                return this->directory_.path() / name;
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

    TEST_F(VirtualDiskTest, TheMachineStartsFromAVdi)
    {
        const auto file = make_vdi(this->disk_);
        expect_starts(file);
        expect_refused(make_vdi(this->disk_, true), "differs from another one");
        expect_refused({file.begin(), file.end() - 512}, "cut off");
    }

    TEST_F(VirtualDiskTest, TheMachineStartsFromAQcow2)
    {
        expect_starts(make_qcow2(this->disk_));

        // The counts of its references are not up to date, which is nothing to whoever only reads.
        expect_starts(make_qcow2(this->disk_, {.features = 1}));

        expect_refused(make_qcow2(this->disk_, {.has_parent = true}), "differs from another one");
        expect_refused(make_qcow2(this->disk_, {.is_encrypted = true}), "encrypted");
        expect_refused(make_qcow2(this->disk_, {.is_compressed = true}), "compressed");
        expect_refused(make_qcow2(this->disk_, {.features = 4}), "in another file");
        expect_refused(make_qcow2(this->disk_, {.features = 2}), "is damaged");
    }

    TEST_F(VirtualDiskTest, TheMachineStartsFromAVmdk)
    {
        const auto line = "RW " + std::to_string(this->disk_.size() / 512) + " SPARSE \"the name it had.vmdk\"\n";
        expect_starts(make_sparse_vmdk(this->disk_, make_vmdk_text(line)));

        expect_refused(make_sparse_vmdk(this->disk_, make_vmdk_text(line, true)), "differs from another one");
        expect_refused(make_sparse_vmdk(this->disk_, make_vmdk_text(line), true), "compressed");
        expect_refused(make_sparse_vmdk(this->disk_), "name the file that lists the parts");
    }

    TEST_F(VirtualDiskTest, TheMachineStartsFromTheFilesAVmdkNames)
    {
        // The table of the partitions from the middle of a file, the zeros behind it from none, and the rest from one
        // that grows.
        constexpr size_t table_sectors = 40;
        constexpr size_t zero_sectors = 1001;
        constexpr size_t rest_at = (table_sectors + zero_sectors) * 512;
        constexpr size_t flat_at = 5 * 512;

        bytes flat(flat_at + table_sectors * 512, 0xDB);
        std::copy_n(this->disk_.begin(), table_sectors * 512, flat.begin() + flat_at);
        write_file(this->beside("disk-flat.vmdk"), flat);
        write_file(this->beside("disk-s001.vmdk"), make_sparse_vmdk(std::span{this->disk_}.subspan(rest_at)));

        const auto lines = [&](const std::string& name) {
            const auto text = make_vmdk_text(
                "RW " + std::to_string(table_sectors) + " FLAT \"disk-flat.vmdk\" 5\r\nRW "
                + std::to_string(zero_sectors) + " ZERO\r\nRW " + std::to_string((this->disk_.size() - rest_at) / 512)
                + " SPARSE \"" + name + "\"\r\n"
            );

            return bytes{text.begin(), text.end()};
        };

        expect_starts(lines("disk-s001.vmdk"));
        expect_refused(lines("disk-s002.vmdk"), "is not there");

        for (const auto* name : {"../disk-s001.vmdk", "C:disk-s001.vmdk", "a\\disk-s001.vmdk", "..", ""})
        {
            expect_refused(lines(name), "outside of its own directory");
        }
    }

    TEST_F(VirtualDiskTest, AFileThatIsNotTheWholeDiskIsRefusedWithItsReason)
    {
        expect_refused(make_dynamic_vhd(this->disk_, true), "differs from another one");
        expect_refused(make_vhdx(this->disk_, {.flags = 2}), "differs from another one");
        expect_refused(make_vhdx(this->disk_, {.has_log = true}), "in its log");
        expect_refused(make_vhdx(this->disk_, {.sector_size = 4096}), "4096 bytes");

        expect_refused(
            make_vhdx(this->disk_, {.first_header_damaged = true, .second_header_damaged = true}), "copy of its header"
        );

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
