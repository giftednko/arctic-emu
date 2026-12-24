#include "uefi_acpi.hpp"

#include <algorithm>
#include <numeric>

namespace sogen::uefi::acpi
{
    void put_text(table& bytes, const size_t offset, const std::string_view text)
    {
        std::memcpy(bytes.data() + offset, text.data(), text.size());
    }

    uint8_t checksum_of(const std::span<const uint8_t> bytes)
    {
        return static_cast<uint8_t>(0U - std::accumulate(bytes.begin(), bytes.end(), 0U));
    }

    table description_table(const std::string_view signature, const size_t length, const uint8_t revision)
    {
        table bytes(length);
        put_text(bytes, header::signature, signature);
        put(bytes, header::length, static_cast<uint32_t>(length));
        bytes[header::revision] = revision;
        put_text(bytes, header::oem_id, oem_id);
        put_text(bytes, header::oem_table_id, oem_table_id);
        put(bytes, header::oem_revision, uint32_t{1});
        put_text(bytes, header::creator_id, creator_id);
        put(bytes, header::creator_revision, uint32_t{1});

        return bytes;
    }

    void seal(table& bytes)
    {
        bytes[header::checksum] = 0;
        bytes[header::checksum] = checksum_of(bytes);
    }
}

namespace sogen::uefi::aml
{
    namespace
    {
        template <typename T>
        void append(code& bytes, const T value)
        {
            for (size_t i = 0; i < sizeof(value); ++i)
            {
                bytes.push_back(static_cast<uint8_t>(value >> (8 * i)));
            }
        }
    }

    code join(const std::initializer_list<code> parts)
    {
        code all{};

        for (const auto& part : parts)
        {
            all.insert(all.end(), part.begin(), part.end());
        }

        return all;
    }

    code name(std::string_view text)
    {
        code result{};

        if (text.starts_with('\\'))
        {
            result.push_back('\\');
            text.remove_prefix(1);
        }

        const auto names = std::ranges::count(text, '.') + 1;

        if (names == 2)
        {
            result.push_back(0x2E);
        }
        else if (names > 2)
        {
            result.push_back(0x2F);
            result.push_back(static_cast<uint8_t>(names));
        }

        for (std::ptrdiff_t i = 0; i < names; ++i)
        {
            const auto one = text.substr(0, text.find('.'));
            text.remove_prefix(std::min(one.size() + 1, text.size()));

            for (size_t letter = 0; letter < 4; ++letter)
            {
                result.push_back(letter < one.size() ? static_cast<uint8_t>(one[letter]) : uint8_t{'_'});
            }
        }

        return result;
    }

    code integer(const uint64_t value)
    {
        const auto sized = [value](const uint8_t prefix, const size_t size) {
            code result{prefix};

            for (size_t i = 0; i < size; ++i)
            {
                result.push_back(static_cast<uint8_t>(value >> (8 * i)));
            }

            return result;
        };

        if (value <= 1)
        {
            return {static_cast<uint8_t>(value)};
        }

        if (value <= 0xFF)
        {
            return sized(0x0A, 1);
        }

        if (value <= 0xFFFF)
        {
            return sized(0x0B, 2);
        }

        return value <= 0xFFFFFFFF ? sized(0x0C, 4) : sized(0x0E, 8);
    }

    code text(const std::string_view characters)
    {
        code result{0x0D};
        result.insert(result.end(), characters.begin(), characters.end());
        result.push_back(0);

        return result;
    }

    code block(const std::initializer_list<uint8_t> operation, const code& body)
    {
        code result{operation};

        if (body.size() + 1 < 0x40)
        {
            result.push_back(static_cast<uint8_t>(body.size() + 1));
        }
        else if (body.size() + 2 < 0x1000)
        {
            const auto length = body.size() + 2;
            result.push_back(static_cast<uint8_t>(0x40 | (length & 0xF)));
            result.push_back(static_cast<uint8_t>(length >> 4));
        }
        else
        {
            const auto length = body.size() + 3;
            result.push_back(static_cast<uint8_t>(0x80 | (length & 0xF)));
            result.push_back(static_cast<uint8_t>(length >> 4));
            result.push_back(static_cast<uint8_t>(length >> 12));
        }

        result.insert(result.end(), body.begin(), body.end());

        return result;
    }

    code named(const std::string_view text, const code& value)
    {
        return join({{0x08}, name(text), value});
    }

    code buffer(const code& data)
    {
        return block({0x11}, join({integer(data.size()), data}));
    }

    code package(const std::initializer_list<code> elements)
    {
        return block({0x12}, join({{static_cast<uint8_t>(elements.size())}, join(elements)}));
    }

    code package(const std::vector<code>& elements)
    {
        code all{static_cast<uint8_t>(elements.size())};

        for (const auto& element : elements)
        {
            all.insert(all.end(), element.begin(), element.end());
        }

        return block({0x12}, all);
    }

    code scope(const std::string_view text, const code& body)
    {
        return block({0x10}, join({name(text), body}));
    }

    code device(const std::string_view text, const code& body)
    {
        return block({0x5B, 0x82}, join({name(text), body}));
    }

    code method(const std::string_view text, const uint8_t arguments, const bool serialized, const code& body)
    {
        constexpr uint8_t serialized_flag = 0x08;
        const auto flags = static_cast<uint8_t>(arguments | (serialized ? serialized_flag : 0));

        return block({0x14}, join({name(text), {flags}, body}));
    }

    code operation(const uint8_t opcode, const std::initializer_list<code> operands)
    {
        return join({{opcode}, join(operands)});
    }

    code returned(const code& value)
    {
        return join({{0xA4}, value});
    }

    code when(const code& condition, const code& body)
    {
        return block({0xA0}, join({condition, body}));
    }

    uint32_t eisa_id(const std::string_view id)
    {
        const auto letter = [id](const size_t i) {
            return static_cast<uint32_t>(id[i] - 0x40);
        };

        const auto digit = [id](const size_t i) {
            return static_cast<uint32_t>(id[i] <= '9' ? id[i] - '0' : id[i] - 'A' + 10);
        };

        return ((letter(0) << 2) | (letter(1) >> 3)) | ((((letter(1) & 7) << 5) | letter(2)) << 8)
            | (((digit(3) << 4) | digit(4)) << 16) | (((digit(5) << 4) | digit(6)) << 24);
    }

    code word_range(const uint8_t kind, const uint8_t kind_flags, const uint16_t first, const uint16_t last)
    {
        code result{0x88, 0x0D, 0x00, kind, 0x0C, kind_flags, 0, 0};

        for (const auto value : {first, last, uint16_t{0}, static_cast<uint16_t>(last - first + 1)})
        {
            append(result, value);
        }

        return result;
    }

    code memory_range(const uint32_t first, const uint32_t last)
    {
        code result{0x87, 0x17, 0x00, 0x00, 0x0C, 0x01};

        for (const auto value : {uint32_t{0}, first, last, uint32_t{0}, last - first + 1})
        {
            append(result, value);
        }

        return result;
    }

    code ports_at(const uint16_t first, const uint8_t count)
    {
        code result{0x47, 0x01};
        append(result, first);
        append(result, first);
        result.push_back(0x01);
        result.push_back(count);

        return result;
    }

    code interrupt_line(const uint32_t line)
    {
        code result{0x22};
        append(result, static_cast<uint16_t>(uint32_t{1} << line));

        return result;
    }

    code shared_lines(const uint16_t lines)
    {
        constexpr uint8_t low_level_shared = 0x18;
        code result{0x23};

        append(result, lines);
        result.push_back(low_level_shared);

        return result;
    }

    code memory_at(const uint32_t first, const uint32_t size, const bool writable)
    {
        code result{0x86, 0x09, 0x00, writable ? uint8_t{1} : uint8_t{0}};
        append(result, first);
        append(result, size);

        return result;
    }

    code resources(const std::initializer_list<code> descriptors)
    {
        return buffer(join({join(descriptors), {0x79, 0x00}}));
    }
}
