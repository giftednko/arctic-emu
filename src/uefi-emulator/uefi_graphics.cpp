#include "uefi_internal.hpp"

#include <algorithm>
#include <array>

// The machine's display: a frame buffer in the memory right behind the machine's own, and the firmware's Graphics
// Output Protocol on it (UEFI 2.10, 12.9). A boot program draws through the protocol or into the frame buffer; a
// system takes the frame buffer over as the firmware left it, with the mode the boot program set last.

namespace sogen
{
    namespace
    {
        namespace gop = uefi::graphics;

        struct resolution
        {
            uint32_t width{};
            uint32_t height{};
        };

        constexpr std::array<resolution, 4> display_modes{{
            {.width = 640, .height = 480},
            {.width = 800, .height = 600},
            {.width = 1024, .height = 768},
            {.width = 1280, .height = 1024},
        }};
        // The mode the firmware leaves the display in.
        constexpr uint32_t first_mode = 2;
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

    void uefi_emulator::impl::set_display_mode(const uint32_t mode)
    {
        const auto& [width, height] = display_modes.at(mode);
        this->display_mode = mode;
        this->write_mode_information(this->graphics_information, mode);
        this->write<uint32_t>(this->graphics_mode + gop::mode_max_mode, static_cast<uint32_t>(display_modes.size()));
        this->write<uint32_t>(this->graphics_mode + gop::mode_mode, mode);
        this->write<uint64_t>(this->graphics_mode + gop::mode_info, this->graphics_information);
        this->write<uint64_t>(this->graphics_mode + gop::mode_size_of_info, gop::info_size);
        this->write<uint64_t>(this->graphics_mode + gop::mode_frame_buffer, this->frame_buffer);
        this->write<uint64_t>(this->graphics_mode + gop::mode_frame_buffer_size, uint64_t{width} * height * gop::bytes_per_pixel);

        // A mode begins with a black screen.
        const std::vector<std::byte> black(static_cast<size_t>(gop::frame_buffer_size));
        this->emu.write_memory(this->frame_buffer, black.data(), black.size());
    }

    void uefi_emulator::impl::note_display_user(const uefi::guid& protocol, const std::string& user)
    {
        if (protocol == uefi::guids::graphics_output && this->display_users.insert(user).second)
        {
            this->log.info("UEFI: %s has the graphics output\n", user.c_str());
        }
    }

    void uefi_emulator::impl::build_graphics()
    {
        this->graphics_protocol = this->allocate_firmware(gop::size);
        this->graphics_mode = this->allocate_firmware(gop::mode_size);
        this->graphics_information = this->allocate_firmware(gop::info_size);

        std::map<std::string_view, handler> graphics{};
        graphics["QueryMode"] = [this](call& c) {
            if (c.arg(1) >= display_modes.size() || c.arg(2) == 0 || c.arg(3) == 0)
            {
                return uefi::invalid_parameter;
            }
            // The information is the caller's to free.
            const auto information = this->allocate_pool(uefi::boot_services_data, gop::info_size);
            if (information == 0)
            {
                return uefi::out_of_resources;
            }
            this->write_mode_information(information, static_cast<uint32_t>(c.arg(1)));
            this->write<uint64_t>(c.arg(2), gop::info_size);
            this->write<uint64_t>(c.arg(3), information);
            return uefi::success;
        };
        graphics["SetMode"] = [this](call& c) {
            if (c.arg(1) >= display_modes.size())
            {
                return uefi::unsupported;
            }
            this->set_display_mode(static_cast<uint32_t>(c.arg(1)));
            const auto& [width, height] = display_modes.at(this->display_mode);
            this->log.info("UEFI: %s set the display to %u by %u pixels\n", c.caller().c_str(), width, height);
            return uefi::success;
        };
        graphics["Blt"] = [this](call& c) {
            const auto buffer = c.arg(1);
            const auto operation = c.arg(2);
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
                return left <= screen_width && width <= screen_width - left && top <= screen_height && height <= screen_height - top;
            };
            if (operation > gop::video_to_video || width == 0 || height == 0 || (operation != gop::video_to_video && buffer == 0) ||
                (reads_video && !fits(source_x, source_y)) || (writes_video && !fits(x, y)))
            {
                return uefi::invalid_parameter;
            }

            // A row of the caller's buffer is as long as the caller says, or as the rectangle is wide.
            const auto row_size = width * gop::bytes_per_pixel;
            const auto stride = c.arg(9) != 0 ? c.arg(9) : row_size;
            const auto on_screen = [&](const uint64_t left, const uint64_t top) {
                return this->frame_buffer + (top * screen_width + left) * gop::bytes_per_pixel;
            };
            const auto in_buffer = [&](const uint64_t left, const uint64_t top) {
                return buffer + top * stride + left * gop::bytes_per_pixel;
            };

            // What is drawn is read whole before any of it is written: a rectangle can be moved onto itself.
            std::vector<std::byte> pixels(static_cast<size_t>(row_size * height));
            if (operation == gop::fill)
            {
                std::array<std::byte, gop::bytes_per_pixel> pixel{};
                if (!this->emu.try_read_memory(buffer, pixel.data(), pixel.size()))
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
                const auto from = reads_video ? on_screen(source_x, source_y + line) : in_buffer(source_x, source_y + line);
                if (!this->emu.try_read_memory(from, pixels.data() + line * row_size, static_cast<size_t>(row_size)))
                {
                    return uefi::invalid_parameter;
                }
            }
            for (uint64_t line = 0; line < height; ++line)
            {
                const auto to = writes_video ? on_screen(x, y + line) : in_buffer(x, y + line);
                if (!this->emu.try_write_memory(to, pixels.data() + line * row_size, static_cast<size_t>(row_size)))
                {
                    return uefi::invalid_parameter;
                }
            }
            return uefi::success;
        };
        this->fill_table(this->graphics_protocol, 0, "GraphicsOutput", gop::names, graphics);
        this->write<uint64_t>(this->graphics_protocol + gop::mode, this->graphics_mode);
        this->set_display_mode(first_mode);

        // PciRoot(0x0)/Pci(0x2,0x0)/AcpiAdr(0x80010100): the output of a display adapter, as a PC's firmware names it.
        std::vector<uint8_t> path{};
        constexpr std::array<uint8_t, 8> root{0xD0, 0x41, 0x03, 0x0A, 0x00, 0x00, 0x00, 0x00};
        constexpr std::array<uint8_t, 2> adapter{0x00, 0x02};
        constexpr std::array<uint8_t, 4> output{0x00, 0x01, 0x01, 0x80};
        constexpr uint8_t subtype_address = 0x03;
        uefi::put_node(path, uefi::device_path::type_acpi, uefi::device_path::subtype_acpi, root);
        uefi::put_node(path, uefi::device_path::type_hardware, uefi::device_path::subtype_pci, adapter);
        uefi::put_node(path, uefi::device_path::type_acpi, subtype_address, output);
        uefi::put_node(path, uefi::device_path::type_end, uefi::device_path::subtype_end_entire, {});
        const auto device_path = this->allocate_firmware(path.size());
        this->emu.write_memory(device_path, path.data(), path.size());

        // The display is a device of its own, and the console the firmware writes text to is on it.
        uint64_t display{};
        this->install_protocol(display, uefi::guids::device_path, device_path);
        this->install_protocol(display, uefi::guids::graphics_output, this->graphics_protocol);
        auto console = this->read<uint64_t>(this->system_table + uefi::system_table::console_out_handle);
        this->install_protocol(console, uefi::guids::graphics_output, this->graphics_protocol);
    }

    uefi_screen uefi_emulator::impl::screen() const
    {
        const auto& [width, height] = display_modes.at(this->display_mode);
        uefi_screen result{.width = width, .height = height, .pixels = std::vector<uint32_t>(size_t{width} * height)};
        if (!this->emu.try_read_memory(this->frame_buffer, result.pixels.data(), result.pixels.size() * sizeof(uint32_t)))
        {
            return {};
        }
        // The byte the display does not use is not part of a colour.
        for (auto& pixel : result.pixels)
        {
            pixel &= 0x00FFFFFF;
        }
        return result;
    }
}
