#include "uefi_display_adapter.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>
#include <array>

// The machine's display: an adapter on the PCI bus (uefi_display_adapter.hpp), and the firmware's Graphics Output
// Protocol on it (UEFI 2.10, 12.9). A boot program draws through the protocol or into the frame buffer; a system takes
// the frame buffer over as the firmware left it, with the mode the boot program set last.

namespace sogen
{
    namespace
    {
        namespace gop = uefi::graphics;

        constexpr std::array<uefi_display_size, 11> display_modes{
            {
                {.width = 640, .height = 480},
                {.width = 800, .height = 600},
                {.width = 1024, .height = 768},
                {.width = 1280, .height = 1024},
                {.width = 1280, .height = 720},
                {.width = 1280, .height = 800},
                {.width = 1366, .height = 768},
                {.width = 1440, .height = 900},
                {.width = 1600, .height = 900},
                {.width = 1680, .height = 1050},
                {.width = 1920, .height = 1080},
            },
        };

        // What the display tells of itself (VESA Enhanced EDID 1.4): a digital display whose native picture is the one
        // the firmware starts with, at 96 pixels an inch, and which has the other modes of the firmware as well.
        std::array<uint8_t, 128> describe_display(const uefi_display_size& native)
        {
            constexpr auto centimeters = [](const uint32_t pixels) {
                return static_cast<uint8_t>(pixels * 254 / 9600);
            };

            std::array<uint8_t, 128> data{
                0x00,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0x00, // the header
                0x06,
                0x43,
                0x01,
                0x00,
                0x01,
                0x00,
                0x00,
                0x00, // the maker "ARC", the product and the serial number
                0x00,
                0x23,
                0x01,
                0x04, // made in 2025; the version of the data
                0xA5,
                0x00,
                0x00,
                0x78,
                0x06, // DisplayPort, eight bits a color, the size, gamma 2.2, sRGB
                0xEE,
                0x91,
                0xA3,
                0x54,
                0x4C,
                0x99,
                0x26,
                0x0F,
                0x50,
                0x54,
                0x21,
                0x08,
                0x00, // 640 by 480, 800 by 600 and 1024 by 768
                // 1280 by 1024, 720 and 800, 1440 by 900, 1600 by 900, 1680 by 1050 and 1920 by 1080; all at 60 Hz
                0x81,
                0x80,
                0x81,
                0xC0,
                0x81,
                0x00,
                0x95,
                0x00,
                0xA9,
                0xC0,
                0xB3,
                0x00,
                0xD1,
                0xC0,
                0x01,
                0x01
            };

            data[21] = centimeters(native.width);
            data[22] = centimeters(native.height);

            // The timing is the one VESA's formula with reduced blanking gives (Coordinated Video Timings 1.1).
            constexpr uint32_t blank_width = 160;
            constexpr uint32_t sync_width = 32;
            constexpr uint32_t sync_offset = 48;
            constexpr uint32_t lines_before_sync = 3;
            constexpr uint32_t least_lines_behind_sync = 6;
            constexpr uint64_t frame_time = 1'000'000'000 / 60;
            constexpr uint64_t least_blank_time = 460'000;
            constexpr uint64_t clock_step = 250'000;

            const auto is_shaped = [&](const uint32_t width, const uint32_t height) {
                return native.width * height / width == native.height || native.width * height == native.height * width;
            };

            const uint32_t sync_lines = is_shaped(4, 3) ? 4
                : is_shaped(16, 9)                      ? 5
                : is_shaped(16, 10)                     ? 6
                : is_shaped(5, 4)                       ? 7
                                                        : 10;

            const auto blank_lines = std::max<uint32_t>(
                static_cast<uint32_t>(least_blank_time * native.height / (frame_time - least_blank_time)) + 1,
                lines_before_sync + sync_lines + least_lines_behind_sync
            );

            const auto clock = uint64_t{60} * (native.width + blank_width) * (native.height + blank_lines) / clock_step
                * clock_step / 10'000;

            const auto width_in_millimeters = native.width * 254 / 960;
            const auto height_in_millimeters = native.height * 254 / 960;

            const auto high = [](const uint32_t first, const uint32_t second) {
                return static_cast<uint8_t>((first >> 8) << 4 | (second >> 8));
            };

            const std::array<uint8_t, 18> timing{
                static_cast<uint8_t>(clock),
                static_cast<uint8_t>(clock >> 8),
                static_cast<uint8_t>(native.width),
                static_cast<uint8_t>(blank_width),
                high(native.width, blank_width),
                static_cast<uint8_t>(native.height),
                static_cast<uint8_t>(blank_lines),
                high(native.height, blank_lines),
                static_cast<uint8_t>(sync_offset),
                static_cast<uint8_t>(sync_width),
                static_cast<uint8_t>(lines_before_sync << 4 | sync_lines),
                0,
                static_cast<uint8_t>(width_in_millimeters),
                static_cast<uint8_t>(height_in_millimeters),
                high(width_in_millimeters, height_in_millimeters),
                0,
                0,
                // Separate sync signals, the horizontal one positive.
                0x1A,
            };

            std::ranges::copy(timing, data.begin() + 54);

            constexpr std::array<uint8_t, 18> name{
                0,
                0,
                0,
                0xFC,
                0,
                'A',
                'r',
                'c',
                't',
                'i',
                'c',
                '\n',
                ' ',
                ' ',
                ' ',
                ' ',
                ' ',
                ' ',
            };

            // From 50 to 75 pictures and from 30 to 80 thousand lines a second, at most 150 MHz
            constexpr std::array<uint8_t, 18> range{
                0,
                0,
                0,
                0xFD,
                0,
                50,
                75,
                30,
                80,
                15,
                1,
                '\n',
                ' ',
                ' ',
                ' ',
                ' ',
                ' ',
                ' ',
            };

            constexpr std::array<uint8_t, 4> nothing{0, 0, 0, 0x10};

            std::ranges::copy(name, data.begin() + 72);
            std::ranges::copy(range, data.begin() + 90);
            std::ranges::copy(nothing, data.begin() + 108);

            uint8_t sum{};

            for (const auto byte : data)
            {
                sum = static_cast<uint8_t>(sum + byte);
            }

            data.back() = static_cast<uint8_t>(0x100 - sum);

            return data;
        }
    }

    uefi_display_size parse_uefi_display_size(const std::string_view text)
    {
        std::string known{};

        for (const auto& mode : display_modes)
        {
            const auto name = std::to_string(mode.width) + "x" + std::to_string(mode.height);

            if (name == text)
            {
                return mode;
            }

            known += (known.empty() ? "" : ", ") + name;
        }

        throw std::runtime_error("The display has no size " + std::string{text} + "; it has " + known);
    }

    void uefi_emulator::impl::write_mode_information(const uint64_t information, const uint32_t mode)
    {
        const auto& [width, height] = display_modes.at(mode);

        this->write<uint32_t>(information + gop::info_version, 0);
        this->write<uint32_t>(information + gop::info_width, width);
        this->write<uint32_t>(information + gop::info_height, height);
        this->write<uint32_t>(information + gop::info_pixel_format, gop::blue_green_red);

        for (uint64_t mask = 0; mask < 4; ++mask)
        {
            this->write<uint32_t>(information + gop::info_pixel_masks + mask * sizeof(uint32_t), 0);
        }

        this->write<uint32_t>(information + gop::info_pixels_per_line, width);
    }

    uefi_display_size uefi_emulator::impl::display_size() const
    {
        return display_modes.at(this->display_mode);
    }

    void uefi_emulator::impl::set_display_mode(const uint32_t mode)
    {
        this->forget_logo();

        const auto& [width, height] = display_modes.at(mode);

        this->display_mode = mode;
        this->write_mode_information(this->graphics_information, mode);

        this->write<uint32_t>(this->graphics_mode + gop::mode_max_mode, static_cast<uint32_t>(display_modes.size()));
        this->write<uint32_t>(this->graphics_mode + gop::mode_mode, mode);
        this->write<uint64_t>(this->graphics_mode + gop::mode_info, this->graphics_information);
        this->write<uint64_t>(this->graphics_mode + gop::mode_size_of_info, gop::info_size);
        this->write<uint64_t>(this->graphics_mode + gop::mode_frame_buffer, this->device_memory_base);

        this->write<uint64_t>(
            this->graphics_mode + gop::mode_frame_buffer_size, uint64_t{width} * height * gop::bytes_per_pixel
        );

        // A mode begins with a black screen.
        this->adapter->show({.width = width, .height = height});
        std::ranges::fill(this->adapter->memory(), uint8_t{0});
        this->text_cursor.reset();
    }

    void uefi_emulator::impl::note_protocol_user(const uefi::guid& protocol, const std::string& user)
    {
        if (protocol == uefi::guids::graphics_output && this->display_users.insert(user).second)
        {
            this->log.info("UEFI: %s has the graphics output\n", user.c_str());
        }
        else if (protocol == uefi::guids::simple_pointer)
        {
            this->start_pointer();
        }
    }

    void uefi_emulator::impl::build_graphics()
    {
        this->graphics_protocol = this->allocate_firmware(gop::size);
        this->graphics_mode = this->allocate_firmware(gop::mode_size);
        this->graphics_information = this->allocate_firmware(gop::info_size);

        std::map<std::string_view, handler> graphics{};

        graphics["QueryMode"] = [this](call& c) {
            if (c.arg<uint32_t>(1) >= display_modes.size() || c.arg(2) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }

            // The information is the caller's to free.
            const auto information = this->allocate_pool(uefi::boot_services_data, gop::info_size);

            if (information == 0)
            {
                return uefi::out_of_resources;
            }

            this->write_mode_information(information, c.arg<uint32_t>(1));
            this->write<uint64_t>(c.arg(2), gop::info_size);
            this->write<uint64_t>(c.arg(3), information);

            return uefi::success;
        };

        graphics["SetMode"] = [this](call& c) {
            if (c.arg<uint32_t>(1) >= display_modes.size())
            {
                return uefi::unsupported;
            }

            this->set_display_mode(c.arg<uint32_t>(1));

            const auto& [width, height] = display_modes.at(this->display_mode);
            this->log.info("UEFI: %s set the display to %u by %u pixels\n", c.caller().c_str(), width, height);

            return uefi::success;
        };

        graphics["Blt"] = [this](call& c) {
            const auto buffer = c.arg(1);
            const auto operation = c.arg<uint32_t>(2);
            const auto source_x = c.arg(3);
            const auto source_y = c.arg(4);
            const auto x = c.arg(5);
            const auto y = c.arg(6);
            const auto width = c.arg(7);
            const auto height = c.arg(8);
            const auto& [screen_width, screen_height] = display_modes.at(this->display_mode);
            const auto reads_video = operation == gop::video_to_buffer || operation == gop::video_to_video;
            const auto writes_video = operation != gop::video_to_buffer;

            const auto fits = [&](const uint64_t left, const uint64_t top) {
                return left <= screen_width && width <= screen_width - left && top <= screen_height
                    && height <= screen_height - top;
            };

            if (operation > gop::video_to_video || width == 0 || height == 0
                || (operation != gop::video_to_video && buffer == 0) || (reads_video && !fits(source_x, source_y))
                || (writes_video && !fits(x, y)))
            {
                return uefi::invalid_parameter;
            }

            // A row of the caller's buffer is as long as the caller says, or as the rectangle is wide.
            const auto row_size = width * gop::bytes_per_pixel;
            const auto stride = c.arg(9) != 0 ? c.arg(9) : row_size;

            const auto on_screen = [&](const uint64_t left, const uint64_t top) {
                return this->adapter->memory().data() + (top * screen_width + left) * gop::bytes_per_pixel;
            };

            const auto in_buffer = [&](const uint64_t left, const uint64_t top) {
                return buffer + top * stride + left * gop::bytes_per_pixel;
            };

            // What is drawn is read whole before any of it is written: a rectangle can be moved onto itself.
            std::vector<std::byte> pixels(static_cast<size_t>(row_size * height));

            if (operation == gop::fill)
            {
                std::array<std::byte, gop::bytes_per_pixel> pixel{};

                if (!this->try_read_memory(buffer, pixel.data(), pixel.size()))
                {
                    return uefi::invalid_parameter;
                }

                for (size_t at = 0; at < pixels.size(); at += pixel.size())
                {
                    std::ranges::copy(pixel, pixels.begin() + static_cast<ptrdiff_t>(at));
                }
            }

            for (uint64_t line = 0; line < height && operation != gop::fill; ++line)
            {
                auto* row = pixels.data() + line * row_size;

                if (reads_video)
                {
                    std::memcpy(row, on_screen(source_x, source_y + line), static_cast<size_t>(row_size));
                }
                else if (!this->try_read_memory(
                             in_buffer(source_x, source_y + line), row, static_cast<size_t>(row_size)
                         ))
                {
                    return uefi::invalid_parameter;
                }
            }

            for (uint64_t line = 0; line < height; ++line)
            {
                const auto* row = pixels.data() + line * row_size;

                if (writes_video)
                {
                    std::memcpy(on_screen(x, y + line), row, static_cast<size_t>(row_size));
                }
                else if (!this->try_write_memory(in_buffer(x, y + line), row, static_cast<size_t>(row_size)))
                {
                    return uefi::invalid_parameter;
                }
            }

            return uefi::success;
        };

        this->fill_table(this->graphics_protocol, 0, "GraphicsOutput", gop::names, graphics);
        this->write<uint64_t>(this->graphics_protocol + gop::mode, this->graphics_mode);

        const auto native = std::ranges::find(display_modes, this->settings.display);

        if (native == display_modes.end())
        {
            throw std::runtime_error("The display does not have the size it is to start with");
        }

        this->set_display_mode(static_cast<uint32_t>(native - display_modes.begin()));
        this->fit_text_modes();

        // PciRoot(0x0)/Pci(0x2,0x0)/AcpiAdr(0x80010100): the output of a display adapter, as a PC's firmware names it.
        std::vector<uint8_t> path{};

        constexpr std::array<uint8_t, 8> root{0xD0, 0x41, 0x03, 0x0A, 0x00, 0x00, 0x00, 0x00};
        constexpr std::array<uint8_t, 2> place{0x00, display_adapter::pci_device};
        constexpr std::array<uint8_t, 4> output{0x00, 0x01, 0x01, 0x80};
        constexpr uint8_t subtype_address = 0x03;

        uefi::put_node(path, uefi::device_path::type_acpi, uefi::device_path::subtype_acpi, root);
        uefi::put_node(path, uefi::device_path::type_hardware, uefi::device_path::subtype_pci, place);
        uefi::put_node(path, uefi::device_path::type_acpi, subtype_address, output);
        uefi::put_node(path, uefi::device_path::type_end, uefi::device_path::subtype_end_entire, {});

        const auto device_path = this->allocate_firmware(path.size());
        this->emu.write_memory(device_path, path.data(), path.size());

        // The display is a device of its own, and the console the firmware writes text to is on it.
        auto& display = this->display_handle;
        this->install_protocol(display, uefi::guids::device_path, device_path);
        this->install_protocol(display, uefi::guids::simple_text_output, this->console_out);
        this->install_protocol(display, uefi::guids::graphics_output, this->graphics_protocol);

        const auto description = describe_display(this->settings.display);
        const auto description_place = this->allocate_firmware(description.size());

        this->write(description_place, description);

        for (const auto& id : {uefi::guids::edid_discovered, uefi::guids::edid_active})
        {
            constexpr uint64_t place_of_data = 8;
            const auto protocol = this->allocate_firmware(place_of_data + sizeof(uint64_t));

            this->write(protocol, static_cast<uint32_t>(description.size()));
            this->write<uint64_t>(protocol + place_of_data, description_place);
            this->install_protocol(display, id, protocol);
        }

        auto console = this->read<uint64_t>(this->system_table + uefi::system_table::console_out_handle);
        this->install_protocol(console, uefi::guids::graphics_output, this->graphics_protocol);
    }

    uefi_screen uefi_emulator::impl::screen() const
    {
        const auto shown = this->adapter->shown();

        if (!shown)
        {
            const auto [width, height] = this->display_size();
            return {.width = width, .height = height, .pixels = std::vector<uint32_t>(size_t{width} * height)};
        }

        uefi_screen result{
            .width = shown->width,
            .height = shown->height,
            .pixels = std::vector<uint32_t>(size_t{shown->width} * shown->height),
        };

        for (size_t line = 0; line < shown->height; ++line)
        {
            const auto first = shown->first_pixel + line * shown->pixels_per_line;

            std::memcpy(
                result.pixels.data() + line * shown->width,
                this->adapter->memory().data() + first * sizeof(uint32_t),
                shown->width * sizeof(uint32_t)
            );
        }

        // The byte the display does not use is not part of a colour.
        for (auto& pixel : result.pixels)
        {
            pixel &= 0x00FFFFFF;
        }

        return result;
    }

    void uefi_emulator::impl::add_display_adapter()
    {
        const auto& picture = this->host_memory
                                  .emplace(
                                      this->device_memory_base,
                                      utils::shared_host_buffer::create_private(size_t{gop::frame_buffer_size})
                                  )
                                  .first->second;

        auto device = std::make_unique<display_adapter>(
            this->connect_pci_device(display_adapter::pci_device, 0),
            std::span{picture.data(), picture.size()},
            static_cast<uint32_t>(this->device_memory_base),
            gop::adapter_registers,
            describe_display(this->settings.display)
        );

        this->adapter = device.get();
        this->add_device(std::move(device));
    }
}
