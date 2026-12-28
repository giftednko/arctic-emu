#include "../std_include.hpp"
#include "gdi_character_set.hpp"

namespace sogen
{
    void gdi_character_set::add(const char32_t character)
    {
        if (!this->ranges_.empty() && this->ranges_.back().last + 1 == character)
        {
            this->ranges_.back().last = character;
            return;
        }

        this->ranges_.push_back({.first = character, .last = character});
    }

    bool gdi_character_set::contains(const char32_t character) const
    {
        const auto next = std::ranges::upper_bound(this->ranges_, character, {}, &gdi_character_range::first);
        return next != this->ranges_.begin() && std::prev(next)->last >= character;
    }

    std::vector<gdi_character_range> gdi_character_set::units() const
    {
        constexpr char32_t last_unit = 0xFFFF;

        std::vector<gdi_character_range> result{};

        for (const auto& [first, last] : this->ranges_)
        {
            if (first <= last_unit)
            {
                result.push_back({.first = first, .last = std::min(last, last_unit)});
            }
        }

        return result;
    }
}
