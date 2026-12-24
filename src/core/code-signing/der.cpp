#include "der.hpp"

#include <algorithm>

namespace sogen::code_signing
{
    bool same(const bytes first, const bytes second)
    {
        return std::ranges::equal(first, second);
    }

    std::optional<element> take(bytes& data)
    {
        if (data.size() < 2)
        {
            return std::nullopt;
        }

        size_t header = 2;
        size_t length = data[1];

        if ((length & 0x80) != 0)
        {
            const auto count = length & 0x7F;

            if (count == 0 || count > 4 || data.size() < 2 + count)
            {
                return std::nullopt;
            }

            length = 0;

            for (size_t i = 0; i < count; ++i)
            {
                length = (length << 8) | data[2 + i];
            }

            header += count;
        }

        if (data.size() - header < length)
        {
            return std::nullopt;
        }

        const element result{
            .tag = data[0],
            .whole = data.first(header + length),
            .value = data.subspan(header, length),
        };

        data = data.subspan(header + length);

        return result;
    }

    std::optional<element> take(bytes& data, const uint8_t tag)
    {
        auto rest = data;
        auto next = take(rest);

        if (!next || next->tag != tag)
        {
            return std::nullopt;
        }

        data = rest;

        return next;
    }
}
