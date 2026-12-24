#include "../tables/uefi_acpi.hpp"
#include "../console/uefi_display_adapter.hpp"
#include "../state/uefi_fingerprint.hpp"
#include "../uefi_internal.hpp"

// What the firmware leaves a system of the start itself: when each part of it was reached, and the picture it showed
// meanwhile.
namespace sogen
{
    namespace
    {
        namespace fpdt = uefi::acpi::fpdt;
        namespace bgrt = uefi::acpi::bgrt;
        namespace bitmap = uefi::bitmap;

        struct picture
        {
            uint32_t width{};
            uint32_t height{};
            uint16_t bits{};
            uint32_t pixels{};

            // The lines of a bitmap are filled up to four bytes, and the lowest is the first.
            size_t line_size() const
            {
                return (size_t{this->width} * this->bits / 8 + 3) & ~size_t{3};
            }
        };

        // The table takes a picture of 24 or 32 bits for a pixel that is not packed (ACPI 6.5, 5.2.23.4).
        picture read_picture(const std::vector<std::byte>& file, const std::string& name)
        {
            const auto field = [&]<typename T>(const size_t place, T value) {
                if (place + sizeof(value) > file.size())
                {
                    throw std::runtime_error(name + " is cut short");
                }

                std::memcpy(&value, file.data() + place, sizeof(value));

                return value;
            };

            const picture found{
                .width = field(bitmap::width, uint32_t{}),
                .height = field(bitmap::height, uint32_t{}),
                .bits = field(bitmap::bits_per_pixel, uint16_t{}),
                .pixels = field(bitmap::pixels, uint32_t{}),
            };

            constexpr uint32_t most = 0x4000;
            const auto is_plain = found.bits == 24 || found.bits == 32;

            if (field(bitmap::signature, uint16_t{}) != bitmap::signature_value || !is_plain
                || field(bitmap::compression, uint32_t{}) != 0 || found.width == 0 || found.width > most
                || found.height == 0 || found.height > most)
            {
                throw std::runtime_error(
                    name + " is no bitmap of 24 or 32 bits for a pixel, unpacked and with the lowest line first"
                );
            }

            if (found.pixels > file.size() || file.size() - found.pixels < found.line_size() * found.height)
            {
                throw std::runtime_error(name + " is cut short");
            }

            return found;
        }
    }

    void uefi_emulator::impl::add_firmware_table(uefi::acpi::table bytes, const uint64_t place)
    {
        uefi::acpi::seal(bytes);
        this->emu.write_memory(place, bytes.data(), bytes.size());

        auto described = this->read_root_tables();
        described.push_back(place);
        this->write_root_tables(described);
    }

    void uefi_emulator::impl::build_performance_table()
    {
        // The times are written while the machine starts, and are read by a system long after that.
        const auto record = this->allocate_pages(uefi::reserved_memory, 1);
        uefi::acpi::table times(fpdt::times::size);

        uefi::acpi::put_text(times, 0, "FBPT");
        uefi::acpi::put(times, fpdt::times::length, static_cast<uint32_t>(times.size()));
        uefi::acpi::put(times, fpdt::times::record_type, fpdt::times::basic_record);

        times[fpdt::times::record_length] = static_cast<uint8_t>(fpdt::times::size - fpdt::times::record_type);
        times[fpdt::times::record_revision] = fpdt::times::basic_revision;
        this->emu.write_memory(record, times.data(), times.size());
        this->boot_times = record;
        this->first_moment = this->machine_time();

        auto table = uefi::acpi::description_table("FPDT", fpdt::size, fpdt::revision);
        uefi::acpi::put(table, fpdt::record_type, fpdt::pointer_to_times);
        table[fpdt::record_length] = static_cast<uint8_t>(fpdt::size - fpdt::record_type);
        table[fpdt::record_revision] = 1;
        uefi::acpi::put(table, fpdt::address, record);

        const auto place = this->allocate_firmware(table.size(), uefi::acpi_reclaim_memory);
        this->add_firmware_table(std::move(table), place);
    }

    void uefi_emulator::impl::note_boot_time(const uint64_t field)
    {
        this->write<uint64_t>(this->boot_times + field, this->machine_time() - this->first_moment);
    }

    void uefi_emulator::impl::show_logo()
    {
        if (this->settings.boot_logo.empty())
        {
            return;
        }

        const auto file = uefi::read_file(this->settings.boot_logo);
        const auto name = utf8_path_string(this->settings.boot_logo);
        const auto logo = read_picture(file, name);
        uefi::fingerprint content{};

        content.add(std::span<const std::byte>{file});
        this->logo_fingerprint = content.value();

        const auto [width, height] = this->display_size();

        if (logo.width > width || logo.height > height)
        {
            throw std::runtime_error(name + " is larger than the display");
        }

        // The middle of the picture is where the golden section divides the height, as Windows draws its own.
        const auto left = (width - logo.width) / 2;
        const auto middle = height * 382 / 1000;
        const auto top = middle > logo.height / 2 ? middle - logo.height / 2 : 0;
        std::vector<uint32_t> line(logo.width);

        for (uint32_t y = 0; y < logo.height; ++y)
        {
            const auto* source = file.data() + logo.pixels + (logo.height - 1 - y) * logo.line_size();

            for (uint32_t x = 0; x < logo.width; ++x)
            {
                constexpr size_t colors = 3;

                line[x] = 0;
                std::memcpy(&line[x], source + size_t{x} * logo.bits / 8, colors);
            }

            const auto place = (uint64_t{top + y} * width + left) * uefi::graphics::bytes_per_pixel;
            std::memcpy(this->adapter->memory().data() + place, line.data(), line.size() * sizeof(line[0]));
        }

        const auto image = this->allocate_firmware(file.size(), uefi::boot_services_data);
        this->emu.write_memory(image, file.data(), file.size());

        auto table = uefi::acpi::description_table("BGRT", bgrt::size, 1);
        uefi::acpi::put(table, bgrt::version, uint16_t{1});
        table[bgrt::status] = bgrt::is_displayed;

        uefi::acpi::put(table, bgrt::image_address, image);
        uefi::acpi::put(table, bgrt::image_left, left);
        uefi::acpi::put(table, bgrt::image_top, top);

        this->logo_table = this->allocate_firmware(table.size(), uefi::acpi_reclaim_memory);
        this->add_firmware_table(std::move(table), this->logo_table);
    }

    // A system that finds the picture on the display leaves it there, so it has to know when something else is.
    void uefi_emulator::impl::forget_logo()
    {
        const auto place = std::exchange(this->logo_table, 0);

        if (place == 0)
        {
            return;
        }

        uefi::acpi::table bytes(bgrt::size);
        this->emu.read_memory(place, bytes.data(), bytes.size());
        bytes[bgrt::status] = 0;
        uefi::acpi::seal(bytes);
        this->emu.write_memory(place, bytes.data(), bytes.size());
    }
}
