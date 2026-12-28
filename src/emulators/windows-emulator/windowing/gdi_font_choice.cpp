#include "../std_include.hpp"
#include "gdi_font_choice.hpp"

namespace sogen
{
    namespace
    {
        using family_list = std::vector<std::u16string_view>;

        constexpr uint8_t pitch_bits = 0x03;
        constexpr uint8_t family_bits = 0xF0;

        enum class letter_shape : uint8_t
        {
            sans_serif,
            serif,
            monospaced,
        };

        // Every Windows has these fonts, made of pixels or of single lines, each for one character set. Here a font
        // with outlines stands in for them.
        struct built_in_font
        {
            std::u16string_view key{};
            letter_shape shape{};
            uint8_t charset{ANSI_CHARSET};
        };

        constexpr std::array<built_in_font, 10> built_in_fonts{
            {
                {.key = u"courier", .shape = letter_shape::monospaced},
                {.key = u"fixedsys", .shape = letter_shape::monospaced},
                {.key = u"terminal", .shape = letter_shape::monospaced, .charset = OEM_CHARSET},
                {.key = u"system", .shape = letter_shape::sans_serif},
                {.key = u"ms sans serif", .shape = letter_shape::sans_serif},
                {.key = u"small fonts", .shape = letter_shape::sans_serif},
                {.key = u"modern", .shape = letter_shape::sans_serif, .charset = OEM_CHARSET},
                {.key = u"script", .shape = letter_shape::sans_serif, .charset = OEM_CHARSET},
                {.key = u"ms serif", .shape = letter_shape::serif},
                {.key = u"roman", .shape = letter_shape::serif, .charset = OEM_CHARSET},
            },
        };

        const built_in_font* find_built_in_font(const std::u16string& key)
        {
            const auto font = std::ranges::find(built_in_fonts, key, &built_in_font::key);
            return font != built_in_fonts.end() ? &*font : nullptr;
        }

        bool is_plain_charset(const uint8_t charset)
        {
            return charset == ANSI_CHARSET || charset == DEFAULT_CHARSET;
        }

        letter_shape requested_shape(const EMU_LOGFONTW& request)
        {
            const auto pitch = request.lfPitchAndFamily & pitch_bits;
            const auto family = request.lfPitchAndFamily & family_bits;

            // For the other character sets GDI does not look whether the pitch is to be a variable one.
            const auto is_modern = family == FF_MODERN
                && (pitch != VARIABLE_PITCH || !is_plain_charset(request.lfCharSet));

            if (pitch == FIXED_PITCH || is_modern)
            {
                return letter_shape::monospaced;
            }

            return family == FF_ROMAN ? letter_shape::serif : letter_shape::sans_serif;
        }

        // The families that GDI takes for a character set if no font has the name that is asked for, and after them
        // those that a system without these fonts is likely to have.
        family_list replacements(const uint8_t charset, const letter_shape shape, const uint8_t family)
        {
            const auto is_monospaced = shape == letter_shape::monospaced;

            switch (charset)
            {
            case SYMBOL_CHARSET:
                return family == FF_ROMAN || (is_monospaced && family == FF_DONTCARE)
                    ? family_list{u"symbol", u"wingdings"}
                    : family_list{u"wingdings", u"symbol"};

            case SHIFTJIS_CHARSET:
                return is_monospaced ? family_list{u"ms gothic"} : family_list{u"ms pgothic", u"yu gothic", u"meiryo"};

            case GB2312_CHARSET:
                return is_monospaced ? family_list{u"nsimsun", u"simsun"}
                                     : family_list{u"simsun", u"microsoft yahei", u"simhei"};

            case THAI_CHARSET:
                return {u"leelawadee ui"};

            default:
                break;
            }

            if (shape == letter_shape::serif)
            {
                return {u"times new roman", u"arial", u"segoe ui"};
            }

            if (!is_monospaced)
            {
                return {u"arial", u"segoe ui", u"tahoma", u"microsoft sans serif"};
            }

            const auto has_typewriter = is_plain_charset(charset) || charset == HEBREW_CHARSET
                || charset == ARABIC_CHARSET;

            if (family == FF_MODERN || (has_typewriter && family != FF_ROMAN))
            {
                return {u"courier new", u"consolas"};
            }

            return {u"consolas", u"courier new"};
        }

        std::span<const std::u16string> families_linked_to(
            const gdi_font_description& font,
            const gdi_font_catalog& catalog
        )
        {
            const auto entry = catalog.linked_families.find(font.family_key);

            if (entry == catalog.linked_families.end())
            {
                return {};
            }

            return entry->second;
        }

        int64_t divide_up(const int64_t dividend, const int64_t divisor)
        {
            return (dividend + divisor - 1) / divisor;
        }

        // How far a font is from the weight and the slant that are asked for. GDI takes the nearest one, and the first
        // of those that are equally near.
        int64_t distance_to(const EMU_LOGFONTW& request, const gdi_font_description& font)
        {
            constexpr int64_t gain_of_a_font_made_bolder = 120;
            constexpr int64_t cost_of_a_missing_slant = 1;
            constexpr int64_t cost_of_an_unwanted_slant = 4;

            const int64_t weight = request.lfWeight == FW_DONTCARE ? FW_NORMAL : request.lfWeight;

            const auto difference = weight - font.weight
                - (makes_bolder(request, font) ? gain_of_a_font_made_bolder : 0);

            const auto distance = divide_up(2 * std::abs(difference), 7);

            if ((request.lfItalic != 0) == font.is_italic)
            {
                return distance;
            }

            return distance + (font.is_italic ? cost_of_an_unwanted_slant : cost_of_a_missing_slant);
        }

        class font_mapper
        {
          public:
            font_mapper(
                const std::span<const gdi_available_font> fonts,
                const gdi_font_catalog& catalog,
                const EMU_LOGFONTW& request
            )
                : fonts_(fonts),
                  catalog_(catalog),
                  request_(request),
                  asked_name_(utils::string::to_string_view(std::span<const char16_t>{request.lfFaceName})),
                  shape_(requested_shape(request))
            {
                const auto has_vertical_form = [](const gdi_available_font& font) {
                    return font.description->has_vertical_form();
                };

                this->is_vertical_ = this->asked_name_.starts_with(u'@')
                    && std::ranges::any_of(fonts, has_vertical_form);

                this->find_named();

                const auto family = static_cast<uint8_t>(request.lfPitchAndFamily & family_bits);
                this->replacements_ = replacements(request.lfCharSet, this->shape_, family);
            }

            std::optional<gdi_font_choice> choose() const
            {
                const auto charset = this->request_.lfCharSet;

                if (const auto* font = this->choose_named(charset))
                {
                    return this->named_choice(*font);
                }

                if (const auto* font = this->choose_replacement(charset))
                {
                    return this->replacing_choice(*font);
                }

                // No font has the letters that are asked for. A real system always has the usual replacement. One that
                // lacks it does better with the font that has the name.
                if (const auto* font = this->choose_family(this->replacements_.front(), DEFAULT_CHARSET))
                {
                    return this->replacing_choice(*font);
                }

                if (const auto* font = this->choose_named(DEFAULT_CHARSET))
                {
                    return this->named_choice(*font);
                }

                const auto* font = this->choose_replacement(DEFAULT_CHARSET);

                return font ? std::optional{this->replacing_choice(*font)} : std::nullopt;
            }

            std::optional<gdi_font_choice> choose_with(const char32_t character) const
            {
                const auto has_character = [&](const gdi_available_font& font) {
                    return font.description->characters.contains(character);
                };

                if (const auto* font = this->nearest(this->named_, has_character))
                {
                    return this->named_choice(*font);
                }

                for (const auto family : this->lending_families(character))
                {
                    const auto* font = this->nearest(this->fonts_, [&](const gdi_available_font& candidate) {
                        return candidate.description->family_keys.contains(family) && has_character(candidate);
                    });

                    if (font)
                    {
                        return this->replacing_choice(*font);
                    }
                }

                const auto* font = this->nearest(this->fonts_, [&](const gdi_available_font& candidate) {
                    return !candidate.description->is_symbol && has_character(candidate);
                });

                return font ? std::optional{this->replacing_choice(*font)} : std::nullopt;
            }

          private:
            std::span<const gdi_available_font> fonts_;
            const gdi_font_catalog& catalog_;
            const EMU_LOGFONTW& request_;

            std::u16string asked_name_{};
            letter_shape shape_{};
            family_list replacements_{};
            bool is_vertical_{};

            // The fonts that have the name, or the name that it stands for.
            std::vector<gdi_available_font> named_{};
            bool keeps_name_{};
            bool fits_every_charset_{};

            // The one that another font stands in for.
            const built_in_font* built_in_font_{};

            void find_named()
            {
                constexpr size_t maximum_substitutions = 16;

                auto key = gdi_font_key(this->asked_name_.substr(this->asked_name_.starts_with(u'@') ? 1 : 0));
                this->fits_every_charset_ = key == u"symbol" || key == u"ms shell dlg";

                for (size_t i = 0; i <= maximum_substitutions; ++i)
                {
                    if (this->find_named(key))
                    {
                        return;
                    }

                    const auto* substitute = this->catalog_.find_substitute(key);

                    if (!substitute || (substitute->charset && *substitute->charset != this->request_.lfCharSet))
                    {
                        break;
                    }

                    key = gdi_font_key(substitute->target);
                    this->keeps_name_ = true;
                }

                if (const auto* font = find_built_in_font(key))
                {
                    this->stand_in_for(*font);
                }
            }

            void stand_in_for(const built_in_font& font)
            {
                const auto charset = this->request_.lfCharSet;

                this->keeps_name_ = charset == font.charset || charset == DEFAULT_CHARSET;

                if (this->keeps_name_)
                {
                    this->built_in_font_ = &font;
                    this->shape_ = font.shape;
                }
            }

            bool find_named(const std::u16string& key)
            {
                const auto collect = [&](const gdi_font_keys gdi_font_description::* keys) {
                    std::ranges::copy_if(
                        this->fonts_, std::back_inserter(this->named_), [&](const gdi_available_font& font) {
                            return this->has_form(font) && (font.description->*keys).contains(key);
                        }
                    );

                    return !this->named_.empty();
                };

                if (collect(&gdi_font_description::family_keys))
                {
                    return true;
                }

                const auto is_full_name = collect(&gdi_font_description::full_name_keys);
                this->keeps_name_ |= is_full_name;

                return is_full_name;
            }

            template <typename Fonts, typename Predicate>
            const gdi_available_font* nearest(const Fonts& fonts, const Predicate& is_wanted) const
            {
                const gdi_available_font* result{};
                int64_t least_distance = std::numeric_limits<int64_t>::max();

                for (const auto& font : fonts)
                {
                    if (!is_wanted(font))
                    {
                        continue;
                    }

                    const auto distance = distance_to(this->request_, *font.description);

                    if (distance < least_distance)
                    {
                        result = &font;
                        least_distance = distance;
                    }
                }

                return result;
            }

            bool has_charset(const gdi_available_font& font, const uint8_t charset) const
            {
                return offers_charset(*font.description, charset, this->fonts_, this->catalog_);
            }

            bool has_form(const gdi_available_font& font) const
            {
                return !this->is_vertical_ || font.description->has_vertical_form();
            }

            const gdi_available_font* choose_named(const uint8_t charset) const
            {
                return this->nearest(this->named_, [&](const gdi_available_font& font) {
                    return this->fits_every_charset_ || this->has_charset(font, charset);
                });
            }

            const gdi_available_font* choose_family(const std::u16string_view key, const uint8_t charset) const
            {
                return this->nearest(this->fonts_, [&](const gdi_available_font& font) {
                    return this->has_form(font) && font.description->family_keys.contains(key)
                        && this->has_charset(font, charset);
                });
            }

            const gdi_available_font* choose_replacement(const uint8_t charset) const
            {
                for (const auto key : this->replacements_)
                {
                    if (const auto* font = this->choose_family(key, charset))
                    {
                        return font;
                    }
                }

                const auto is_monospaced = this->shape_ == letter_shape::monospaced;

                const auto has_letters = [&](const gdi_available_font& font) {
                    return !font.description->is_symbol && this->has_form(font) && this->has_charset(font, charset);
                };

                const auto* font = this->nearest(this->fonts_, [&](const gdi_available_font& candidate) {
                    return candidate.description->is_monospaced == is_monospaced && has_letters(candidate);
                });

                return font ? font : this->nearest(this->fonts_, has_letters);
            }

            // The families to look in for a letter that the font lacks: those that the registry links to it, and then
            // those that have most letters.
            family_list lending_families(const char32_t character) const
            {
                constexpr char32_t first_asian_character = 0x2E80;

                constexpr std::u16string_view western = u"segoe ui";
                constexpr std::array<std::u16string_view, 3> asian{u"microsoft yahei", u"simsun", u"simhei"};

                family_list result{};

                if (const auto base = this->choose())
                {
                    const auto linked = families_linked_to(*base->font.description, this->catalog_);
                    result.assign(linked.begin(), linked.end());
                }

                const auto is_asian = character >= first_asian_character || this->request_.lfCharSet == GB2312_CHARSET;

                if (!is_asian)
                {
                    result.push_back(western);
                }

                result.insert(result.end(), asian.begin(), asian.end());
                result.push_back(western);

                return result;
            }

            gdi_font_choice named_choice(const gdi_available_font& font) const
            {
                return this->make_choice(font, this->keeps_name_);
            }

            // A name that the registry or every Windows knows is kept, even if this system lacks the font behind it.
            gdi_font_choice replacing_choice(const gdi_available_font& font) const
            {
                return this->make_choice(font, this->keeps_name_ && this->named_.empty());
            }

            gdi_font_choice make_choice(const gdi_available_font& font, const bool keeps_name) const
            {
                const auto own_name = (this->is_vertical_ ? u"@" : u"") + font.description->family;
                const auto charset = this->built_in_font_ ? this->built_in_font_->charset : this->request_.lfCharSet;

                return {
                    .font = font,
                    .name = keeps_name ? this->asked_name_ : own_name,
                    .charset = this->has_charset(font, charset) ? charset : static_cast<uint8_t>(DEFAULT_CHARSET),
                };
            }
        };
    }

    bool offers_charset(
        const gdi_font_description& font,
        const uint8_t charset,
        const std::span<const gdi_available_font> fonts,
        const gdi_font_catalog& catalog
    )
    {
        if (font.has_charset(charset))
        {
            return true;
        }

        const auto linked = families_linked_to(font, catalog);

        return !linked.empty() && std::ranges::any_of(fonts, [&](const gdi_available_font& other) {
            return other.description->has_charset(charset)
                && std::ranges::find(linked, other.description->family_key) != linked.end();
        });
    }

    bool makes_bolder(const EMU_LOGFONTW& request, const gdi_font_description& font)
    {
        constexpr int64_t greatest_difference_left_alone = 150;

        return !font.is_bold && int64_t{request.lfWeight} - font.weight > greatest_difference_left_alone;
    }

    std::optional<gdi_font_choice> choose_font(
        const std::span<const gdi_available_font> fonts,
        const gdi_font_catalog& catalog,
        const EMU_LOGFONTW& request
    )
    {
        return font_mapper{fonts, catalog, request}.choose();
    }

    std::optional<gdi_font_choice> choose_font_with(
        const char32_t character,
        const std::span<const gdi_available_font> fonts,
        const gdi_font_catalog& catalog,
        const EMU_LOGFONTW& request
    )
    {
        return font_mapper{fonts, catalog, request}.choose_with(character);
    }
}
