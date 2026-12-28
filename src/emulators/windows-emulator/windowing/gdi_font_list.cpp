#include "../std_include.hpp"
#include "gdi_font_choice.hpp"
#include "gdi_font_list.hpp"

namespace sogen
{
    namespace
    {
        std::u16string_view script_name(const uint8_t charset)
        {
            switch (charset)
            {
            case ANSI_CHARSET:
                return u"Western";
            case SYMBOL_CHARSET:
                return u"Symbol";
            case MAC_CHARSET:
                return u"Mac";
            case SHIFTJIS_CHARSET:
                return u"Japanese";
            case HANGEUL_CHARSET:
                return u"Hangul";
            case JOHAB_CHARSET:
                return u"Hangul(Johab)";
            case GB2312_CHARSET:
                return u"CHINESE_GB2312";
            case CHINESEBIG5_CHARSET:
                return u"CHINESE_BIG5";
            case GREEK_CHARSET:
                return u"Greek";
            case TURKISH_CHARSET:
                return u"Turkish";
            case VIETNAMESE_CHARSET:
                return u"Vietnamese";
            case HEBREW_CHARSET:
                return u"Hebrew";
            case ARABIC_CHARSET:
                return u"Arabic";
            case BALTIC_CHARSET:
                return u"Baltic";
            case RUSSIAN_CHARSET:
                return u"Cyrillic";
            case THAI_CHARSET:
                return u"Thai";
            case EASTEUROPE_CHARSET:
                return u"Central European";
            case OEM_CHARSET:
                return u"OEM/DOS";
            default:
                return u"Other";
            }
        }

        // The styles of a family, with the one at the head that stands for all of them.
        struct listed_family
        {
            std::u16string key{};
            std::vector<const gdi_font_description*> styles{};

            bool is_vertical{};
            bool is_private{};

            void add(const gdi_font_description& style)
            {
                const auto is_regular = [](const gdi_font_description& font) {
                    return !font.is_bold && !font.is_italic;
                };

                const auto goes_first = is_regular(style) && !this->styles.empty()
                    && !is_regular(*this->styles.front());

                this->styles.insert(goes_first ? this->styles.begin() : this->styles.end(), &style);
            }
        };

        std::vector<listed_family> families_of(const std::span<const gdi_available_font> fonts)
        {
            std::vector<listed_family> result{};

            const auto add = [&](const gdi_available_font& font, const bool is_vertical) {
                auto family = std::ranges::find_if(result, [&](const listed_family& candidate) {
                    return candidate.key == font.description->family_key && candidate.is_vertical == is_vertical
                        && candidate.is_private == font.is_private;
                });

                if (family == result.end())
                {
                    family = result.insert(
                        result.end(),
                        {
                            .key = font.description->family_key,
                            .is_vertical = is_vertical,
                            .is_private = font.is_private,
                        }
                    );
                }

                family->add(*font.description);
            };

            for (const auto& font : fonts)
            {
                if (!font.is_listed)
                {
                    continue;
                }

                add(font, false);

                if (font.description->has_vertical_form())
                {
                    add(font, true);
                }
            }

            return result;
        }

        // What an entry says besides the font itself.
        struct entry_names
        {
            std::u16string family{};
            uint8_t charset{};
            std::u16string_view script{};
            bool is_vertical{};
        };

        gdi_font_list_entry make_entry(const gdi_font_description& font, const entry_names& names)
        {
            gdi_font_list_entry result{};
            result.type = font.type;

            result.metrics = font.listed_metrics;
            result.metrics.ntmTm.tmCharSet = names.charset;

            const auto& metrics = result.metrics.ntmTm;
            const auto pitch = font.is_monospaced ? FIXED_PITCH : VARIABLE_PITCH;

            constexpr uint8_t family_bits = 0xF0;

            auto& log_font = result.font.elfLogFont;
            log_font.lfHeight = metrics.tmHeight;
            log_font.lfWidth = font.listed_width;
            log_font.lfWeight = metrics.tmWeight;
            log_font.lfItalic = metrics.tmItalic;
            log_font.lfCharSet = names.charset;
            log_font.lfOutPrecision = OUT_STROKE_PRECIS;
            log_font.lfClipPrecision = CLIP_STROKE_PRECIS;
            log_font.lfQuality = DRAFT_QUALITY;
            log_font.lfPitchAndFamily = static_cast<BYTE>((metrics.tmPitchAndFamily & family_bits) | pitch);

            const std::u16string mark = names.is_vertical ? u"@" : u"";

            utils::string::copy(log_font.lfFaceName, std::u16string_view{mark + names.family});
            utils::string::copy(result.font.elfFullName, std::u16string_view{mark + font.full_name});
            utils::string::copy(result.font.elfStyle, std::u16string_view{font.style});
            utils::string::copy(result.font.elfScript, names.script);

            return result;
        }

        class font_lister
        {
          public:
            font_lister(
                const std::span<const gdi_available_font> fonts,
                const gdi_font_catalog& catalog,
                const gdi_font_list_request& request
            )
                : fonts_(fonts),
                  catalog_(catalog),
                  request_(request),
                  families_(families_of(fonts))
            {
            }

            std::vector<gdi_font_list_entry> list()
            {
                if (this->request_.name)
                {
                    this->list_named(*this->request_.name);
                }
                else
                {
                    for (const auto& family : this->families_)
                    {
                        this->add(*family.styles.front(), family.is_vertical);
                    }
                }

                return std::move(this->entries_);
            }

          private:
            std::span<const gdi_available_font> fonts_;
            const gdi_font_catalog& catalog_;
            const gdi_font_list_request& request_;

            std::vector<listed_family> families_{};
            std::vector<gdi_font_list_entry> entries_{};

            // Set if the name that is asked for stands for another one. The entries carry it then.
            const gdi_font_substitute* substitute_{};

            void list_named(const std::u16string_view name)
            {
                constexpr size_t maximum_substitutions = 16;

                const auto is_vertical = name.starts_with(u'@');
                auto key = gdi_font_key(name.substr(is_vertical ? 1 : 0));

                for (size_t i = 0; i <= maximum_substitutions; ++i)
                {
                    if (this->list_family(key, is_vertical) || this->list_font(key, is_vertical))
                    {
                        return;
                    }

                    const auto* next = this->catalog_.find_substitute(key);

                    if (!next)
                    {
                        return;
                    }

                    this->substitute_ = this->substitute_ ? this->substitute_ : next;
                    key = gdi_font_key(next->target);
                }
            }

            bool list_family(const std::u16string& key, const bool is_vertical)
            {
                auto is_found = false;

                for (const auto& family : this->families_)
                {
                    if (family.is_vertical != is_vertical)
                    {
                        continue;
                    }

                    for (const auto* style : family.styles)
                    {
                        if (style->family_keys.contains(key))
                        {
                            this->add(*style, is_vertical);
                            is_found = true;
                        }
                    }
                }

                return is_found;
            }

            // The name of a single font leads to that font alone.
            bool list_font(const std::u16string& key, const bool is_vertical)
            {
                for (const auto& family : this->families_)
                {
                    const auto style = std::ranges::find_if(family.styles, [&](const gdi_font_description* font) {
                        return font->full_name_keys.contains(key);
                    });

                    if (family.is_vertical == is_vertical && style != family.styles.end())
                    {
                        this->add(**style, is_vertical);
                        return true;
                    }
                }

                return false;
            }

            void add(const gdi_font_description& font, const bool is_vertical)
            {
                const entry_names names{
                    .family = this->substitute_ ? *this->request_.name : font.family,
                    .is_vertical = is_vertical && !this->substitute_,
                };

                if (this->request_.kind == gdi_font_list_kind::extended_families)
                {
                    this->add_scripts(font, names);
                }
                else
                {
                    this->add_substitutes(font, names);
                }
            }

            void add_scripts(const gdi_font_description& font, entry_names names)
            {
                const auto charset = this->request_.charset;

                if (charset == DEFAULT_CHARSET)
                {
                    for (const auto own_charset : font.charsets)
                    {
                        names.charset = own_charset;
                        names.script = script_name(own_charset);
                        this->entries_.push_back(make_entry(font, names));
                    }
                }
                else if (offers_charset(font, charset, this->fonts_, this->catalog_))
                {
                    names.charset = charset;
                    names.script = script_name(charset);
                    this->entries_.push_back(make_entry(font, names));
                }
            }

            // The older ways to ask know of no scripts. They list a font once more for every name in the registry that
            // stands for the font with a character set, as "Arial CE,238" does for "Arial,238".
            void add_substitutes(const gdi_font_description& font, entry_names names)
            {
                names.charset = font.charsets.front();

                if (this->substitute_ && this->substitute_->charset)
                {
                    names.charset = *this->substitute_->charset;
                    names.script = script_name(names.charset);
                }

                this->entries_.push_back(make_entry(font, names));

                if (names.is_vertical)
                {
                    return;
                }

                for (const auto& substitute : this->catalog_.substitutes)
                {
                    if (!substitute.charset || !substitute.target_charset
                        || gdi_font_key(substitute.target) != font.family_key)
                    {
                        continue;
                    }

                    names.family = this->substitute_ ? *this->request_.name : substitute.name;
                    names.charset = *substitute.charset;
                    names.script = script_name(names.charset);

                    this->entries_.push_back(make_entry(font, names));
                }
            }
        };
    }

    std::vector<gdi_font_list_entry> list_fonts(
        const std::span<const gdi_available_font> fonts,
        const gdi_font_catalog& catalog,
        const gdi_font_list_request& request
    )
    {
        return font_lister{fonts, catalog, request}.list();
    }
}
