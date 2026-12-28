#pragma once

#include <vector>

namespace sogen
{
    struct gdi_character_range
    {
        char32_t first{};
        char32_t last{};
    };

    // The characters that a font has a glyph for.
    class gdi_character_set
    {
      public:
        // The characters have to come in rising order.
        void add(char32_t character);

        bool contains(char32_t character) const;

        // Those that a single UTF-16 unit can hold. GDI knows of no others.
        std::vector<gdi_character_range> units() const;

      private:
        std::vector<gdi_character_range> ranges_{};
    };
}
