#include "uefi_display_adapter.hpp"
#include "uefi_font.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>

// The text output of the console (UEFI 2.10, 12.4): to whoever listens on the host, and drawn onto the machine's
// display in the middle of the screen, as the driver of a PC's firmware does it.

namespace sogen
{
    namespace
    {
        using impl = uefi_emulator::impl;
        using call = uefi_emulator::impl::call;
        namespace text = uefi::text_output;

        constexpr int32_t cell_width = uefi::glyph::width;
        constexpr int32_t cell_height = uefi::glyph::height;
        constexpr uefi::status warn_unknown_glyph = 1;
        constexpr char16_t to_narrow = 0xFFF0;
        constexpr char16_t to_wide = 0xFFF1;

        // The sixteen colours of an attribute, and those of the background, which are the first eight.
        constexpr std::array<uint32_t, 16> colors{
            0x000000, 0x000098, 0x009800, 0x009898, 0x980000, 0x980098, 0x989800, 0x989898,
            0x303030, 0x0000FF, 0x00FF00, 0x00FFFF, 0xFF0000, 0xFF00FF, 0xFFFF00, 0xFFFFFF,
        };

        constexpr uint32_t foreground_of(const int32_t attribute)
        {
            return colors[attribute & 0x0F];
        }

        constexpr uint32_t background_of(const int32_t attribute)
        {
            return colors[(attribute >> 4) & 0x07];
        }

        constexpr bool is_control(const char16_t unit)
        {
            return unit == u'\r' || unit == u'\n' || unit == u'\b' || unit == to_narrow || unit == to_wide;
        }

        std::u16string without_widths(std::u16string characters)
        {
            std::erase_if(characters, [](const char16_t unit) { return unit == to_narrow || unit == to_wide; });
            return characters;
        }

        // The console for as long as one service works on it: the cursor is off the screen meanwhile.
        class text_screen
        {
          public:
            explicit text_screen(impl& firmware)
                : firmware_(firmware),
                  size_(firmware.text_modes.at(firmware.text_mode)),
                  display_(firmware.display_size()),
                  attribute_(firmware.read<int32_t>(firmware.text_state + text::mode_attribute))
            {
                const auto position = [&](const uint64_t field, const uint32_t end) {
                    return std::clamp(
                        firmware.read<int32_t>(firmware.text_state + field), 0, static_cast<int32_t>(end) - 1
                    );
                };

                this->column_ = position(text::mode_cursor_column, this->size_.columns);
                this->row_ = position(text::mode_cursor_row, this->size_.rows);

                if (firmware.text_cursor)
                {
                    this->invert_cursor(*firmware.text_cursor);
                    firmware.text_cursor.reset();
                }
            }

            ~text_screen()
            {
                this->firmware_.write<int32_t>(this->firmware_.text_state + text::mode_cursor_column, this->column_);
                this->firmware_.write<int32_t>(this->firmware_.text_state + text::mode_cursor_row, this->row_);
                this->firmware_.write<int32_t>(this->firmware_.text_state + text::mode_attribute, this->attribute_);

                if (this->firmware_.read<uint8_t>(this->firmware_.text_state + text::mode_cursor_visible) != 0)
                {
                    this->firmware_.text_cursor = impl::text_place{
                        .x = this->left() + this->column_ * cell_width,
                        .y = this->top() + this->row_ * cell_height,
                        .color = foreground_of(this->attribute_),
                    };

                    this->invert_cursor(*this->firmware_.text_cursor);
                }
            }

            text_screen(const text_screen&) = delete;
            text_screen& operator=(const text_screen&) = delete;
            text_screen(text_screen&&) = delete;
            text_screen& operator=(text_screen&&) = delete;

            void set_attribute(const int32_t attribute)
            {
                this->attribute_ = attribute;
            }

            void move_to(const uint64_t column, const uint64_t row)
            {
                this->column_ = static_cast<int32_t>(column);
                this->row_ = static_cast<int32_t>(row);
            }

            void clear()
            {
                this->firmware_.forget_logo();

                this->fill(
                    0, 0, static_cast<int32_t>(this->display_.width), static_cast<int32_t>(this->display_.height)
                );

                this->move_to(0, 0);
            }

            // Says whether the display could show every character.
            bool print(const std::u16string_view characters)
            {
                if (!characters.empty())
                {
                    this->firmware_.forget_logo();
                }

                auto all_known = true;
                auto wide = false;

                for (const auto unit : characters)
                {
                    if (unit == u'\r')
                    {
                        this->column_ = 0;
                    }
                    else if (unit == u'\n')
                    {
                        this->next_row();
                    }
                    else if (unit == u'\b')
                    {
                        this->column_ = std::max(this->column_ - 1, 0);
                    }
                    else if (is_control(unit))
                    {
                        wide = unit == to_wide;
                    }
                    else if (const auto glyph = uefi::glyph_of(unit))
                    {
                        this->put(*glyph, wide ? 2 : 1);
                    }
                    else
                    {
                        all_known = false;
                    }
                }

                return all_known;
            }

          private:
            impl& firmware_;
            impl::text_size size_;
            uefi_display_size display_;
            int32_t attribute_{};
            int32_t column_{};
            int32_t row_{};

            // The text is in the middle of the display. It is larger than that when a program chose a smaller mode of
            // the display.
            int32_t left() const
            {
                return (static_cast<int32_t>(this->display_.width)
                        - static_cast<int32_t>(this->size_.columns) * cell_width)
                    / 2;
            }

            int32_t top() const
            {
                return (static_cast<int32_t>(this->display_.height)
                        - static_cast<int32_t>(this->size_.rows) * cell_height)
                    / 2;
            }

            uint8_t* place_of(const int32_t x, const int32_t y) const
            {
                return this->firmware_.adapter->memory().data()
                    + (static_cast<uint64_t>(y) * this->display_.width + static_cast<uint64_t>(x))
                    * uefi::graphics::bytes_per_pixel;
            }

            // What of a line of pixels is on the display.
            template <typename Pixels>
            std::span<Pixels> visible(int32_t& x, const int32_t y, std::span<Pixels> pixels) const
            {
                const auto hidden = static_cast<size_t>(std::max(-x, 0));

                if (y < 0 || y >= static_cast<int32_t>(this->display_.height) || hidden >= pixels.size()
                    || x >= static_cast<int32_t>(this->display_.width))
                {
                    return {};
                }

                x = std::max(x, 0);

                return pixels.subspan(
                    hidden, std::min(pixels.size() - hidden, size_t{this->display_.width} - static_cast<size_t>(x))
                );
            }

            void write_line(int32_t x, const int32_t y, const std::span<const uint32_t> pixels)
            {
                const auto shown = this->visible(x, y, pixels);

                if (!shown.empty())
                {
                    std::memcpy(this->place_of(x, y), shown.data(), shown.size_bytes());
                }
            }

            void read_line(int32_t x, const int32_t y, const std::span<uint32_t> pixels) const
            {
                const auto shown = this->visible(x, y, pixels);

                if (!shown.empty())
                {
                    std::memcpy(shown.data(), this->place_of(x, y), shown.size_bytes());
                }
            }

            void fill(const int32_t x, const int32_t y, const int32_t width, const int32_t height)
            {
                const std::vector<uint32_t> line(static_cast<size_t>(width), background_of(this->attribute_));

                for (int32_t i = 0; i < height; ++i)
                {
                    this->write_line(x, y + i, line);
                }
            }

            // Two lines at the foot of the cell. Inverted a second time they are as they were.
            void invert_cursor(const impl::text_place& cursor)
            {
                std::array<uint32_t, cell_width> line{};

                for (const auto row : {cell_height - 3, cell_height - 2})
                {
                    this->read_line(cursor.x, cursor.y + row, line);

                    std::ranges::transform(line, line.begin(), [&](const uint32_t pixel) {
                        return pixel ^ cursor.color;
                    });

                    this->write_line(cursor.x, cursor.y + row, line);
                }
            }

            void put(const uefi::glyph& glyph, const int32_t cells)
            {
                const auto columns = static_cast<int32_t>(this->size_.columns);

                if (this->column_ + cells > columns)
                {
                    this->column_ = 0;
                    this->next_row();
                }

                const auto x = this->left() + this->column_ * cell_width;
                const auto y = this->top() + this->row_ * cell_height;
                std::vector<uint32_t> line(static_cast<size_t>(cells) * cell_width, background_of(this->attribute_));

                for (int32_t row = 0; row < cell_height; ++row)
                {
                    for (int32_t i = 0; i < cell_width; ++i)
                    {
                        const auto lit = (glyph.rows.at(static_cast<size_t>(row)) & (0x80 >> i)) != 0;

                        line.at(static_cast<size_t>(i)) = lit ? foreground_of(this->attribute_)
                                                              : background_of(this->attribute_);
                    }

                    this->write_line(x, y + row, line);
                }

                this->column_ += cells;

                if (this->column_ >= columns)
                {
                    this->column_ = 0;
                    this->next_row();
                }
            }

            void next_row()
            {
                const auto last = static_cast<int32_t>(this->size_.rows) - 1;

                if (this->row_ < last)
                {
                    ++this->row_;
                    return;
                }

                const auto width = static_cast<int32_t>(this->size_.columns) * cell_width;
                std::vector<uint32_t> line(static_cast<size_t>(width));

                for (int32_t y = this->top(); y < this->top() + last * cell_height; ++y)
                {
                    this->read_line(this->left(), y + cell_height, line);
                    this->write_line(this->left(), y, line);
                }

                this->fill(this->left(), this->top() + last * cell_height, width, cell_height);
            }
        };
    }

    // The sizes the driver of a PC's firmware has: 80 by 25 always, 80 by 50 under its number also where the display is
    // too small for it, those of a list that fit, and the whole display.
    void uefi_emulator::impl::fit_text_modes()
    {
        const auto display = this->display_size();
        const text_size whole{.columns = display.width / cell_width, .rows = display.height / cell_height};

        const auto fits = [&](const text_size size) {
            return size.columns <= whole.columns && size.rows <= whole.rows;
        };

        constexpr text_size small{.columns = 80, .rows = 25};
        constexpr text_size tall{.columns = 80, .rows = 50};

        this->text_modes = {small, fits(tall) ? tall : text_size{}};

        for (const auto size : {text_size{100, 31}, text_size{128, 40}, text_size{160, 42}, text_size{240, 56}, whole})
        {
            if (fits(size) && std::ranges::find(this->text_modes, size) == this->text_modes.end())
            {
                this->text_modes.push_back(size);
            }
        }

        this->text_display_mode = this->display_mode;
        this->write<int32_t>(this->text_state + text::mode_max_mode, static_cast<int32_t>(this->text_modes.size()));
    }

    void uefi_emulator::impl::build_text_output()
    {
        this->console_out = this->allocate_firmware(text::size);
        this->text_state = this->allocate_firmware(text::mode_size);

        constexpr int32_t light_gray = 0x07;

        this->write<int32_t>(this->text_state + text::mode_attribute, light_gray);
        this->write<uint8_t>(this->text_state + text::mode_cursor_visible, 1);
        this->write<uint64_t>(this->console_out + text::mode, this->text_state);

        // What the program writes goes to whoever listens, and else to the standard output, which has the host's ends
        // of lines.
        const auto print_on_host = [this](const std::u16string& characters) {
            auto bytes = uefi::to_utf8(without_widths(characters));

            if (this->callbacks.on_console)
            {
                this->callbacks.on_console(bytes);
                return;
            }

            for (auto at = bytes.find("\r\n"); at != std::string::npos; at = bytes.find("\r\n", at))
            {
                bytes.erase(at, 1);
            }

            fwrite(bytes.data(), 1, bytes.size(), stdout);
            fflush(stdout);
        };

        const auto is_mode = [this](const uint64_t mode) {
            return mode < this->text_modes.size() && this->text_modes[mode].columns != 0;
        };

        const auto set_mode = [this](const uint64_t mode) {
            this->text_mode = static_cast<uint32_t>(mode);
            this->write<int32_t>(this->text_state + text::mode_mode, static_cast<int32_t>(mode));

            if (this->display_mode != this->text_display_mode)
            {
                this->set_display_mode(this->text_display_mode);
            }

            this->clear_terminal();
            text_screen{*this}.clear();
        };

        std::map<std::string_view, handler> output{};

        output["Reset"] = [this, set_mode](call&) {
            constexpr int32_t foreground = 0x0F;
            const auto attribute = this->read<int32_t>(this->text_state + text::mode_attribute);

            this->write<int32_t>(this->text_state + text::mode_attribute, attribute & foreground);
            set_mode(0);

            return uefi::success;
        };

        output["OutputString"] = [this, print_on_host](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            constexpr size_t longest = 0x10000;
            const auto characters = this->read_string(c.arg(1), longest);

            print_on_host(characters);
            this->show_on_terminal(uefi::to_utf8(without_widths(characters)));

            return text_screen{*this}.print(characters) ? uefi::success : warn_unknown_glyph;
        };

        output["TestString"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            constexpr size_t longest = 0x10000;

            const auto is_known = [](const char16_t unit) {
                return is_control(unit) || uefi::glyph_of(unit).has_value();
            };

            return std::ranges::all_of(this->read_string(c.arg(1), longest), is_known) ? uefi::success
                                                                                       : uefi::unsupported;
        };

        output["QueryMode"] = [this, is_mode](call& c) {
            const auto size = c.arg(1) < this->text_modes.size() ? this->text_modes[c.arg(1)] : text_size{};

            if (c.arg(1) < this->text_modes.size())
            {
                if (c.arg(2) != 0)
                {
                    this->write<uint64_t>(c.arg(2), size.columns);
                }

                if (c.arg(3) != 0)
                {
                    this->write<uint64_t>(c.arg(3), size.rows);
                }
            }

            return is_mode(c.arg(1)) ? uefi::success : uefi::unsupported;
        };

        output["SetMode"] = [is_mode, set_mode](call& c) {
            if (!is_mode(c.arg(1)))
            {
                return uefi::unsupported;
            }

            set_mode(c.arg(1));

            return uefi::success;
        };

        output["SetAttribute"] = [this](call& c) {
            constexpr uint64_t all_colors = 0x7F;

            if ((c.arg(1) & ~all_colors) != 0)
            {
                return uefi::unsupported;
            }

            this->color_terminal(c.arg<uint32_t>(1));
            text_screen{*this}.set_attribute(static_cast<int32_t>(c.arg(1)));

            return uefi::success;
        };

        output["ClearScreen"] = [this](call&) {
            this->clear_terminal();
            text_screen{*this}.clear();

            return uefi::success;
        };

        output["SetCursorPosition"] = [this](call& c) {
            const auto size = this->text_modes.at(this->text_mode);

            if (c.arg(1) >= size.columns || c.arg(2) >= size.rows)
            {
                return uefi::unsupported;
            }

            this->move_on_terminal(c.arg(1), c.arg(2));
            text_screen{*this}.move_to(c.arg(1), c.arg(2));

            return uefi::success;
        };

        output["EnableCursor"] = [this](call& c) {
            const text_screen screen{*this};
            const auto visible = c.arg<uint8_t>(1) != 0;

            this->write<uint8_t>(this->text_state + text::mode_cursor_visible, visible ? 1 : 0);
            this->show_on_terminal(visible ? "\033[?25h" : "\033[?25l");

            return uefi::success;
        };

        this->fill_table(this->console_out, 0, "ConOut", text::names, output);
    }
}
