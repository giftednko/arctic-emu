#include "authenticode.hpp"

#include <algorithm>

namespace sogen::code_signing
{
    std::optional<indirect_data> parse_indirect_data(bytes content)
    {
        const auto data = take(content, tag_sequence);
        const auto digest_info = take(content, tag_sequence);
        auto fields = digest_info ? digest_info->value : bytes{};
        const auto algorithm = take(fields, tag_sequence);
        const auto digest = take(fields, tag_octet_string);

        if (!data || !algorithm || !digest)
        {
            return std::nullopt;
        }

        return indirect_data{.algorithm = digest_of(algorithm->value), .digest = digest->value};
    }

    std::optional<image_layout> lay_out(const bytes file)
    {
        const auto headers = size_t{read_field<uint32_t>(file, 0x3C)};

        if (read_field<uint16_t>(file, 0) != 0x5A4D || read_field<uint32_t>(file, headers) != 0x4550)
        {
            return std::nullopt;
        }

        const auto optional_header = headers + 24;
        const auto magic = read_field<uint16_t>(file, optional_header);

        if (magic != 0x20B && magic != 0x10B)
        {
            return std::nullopt;
        }

        constexpr size_t certificate_directory = 4;

        const auto directories = optional_header + (magic == 0x20B ? 112 : 96);
        image_layout layout{};

        layout.checksum = optional_header + 64;
        layout.headers_size = read_field<uint32_t>(file, optional_header + 60);

        auto end_of_fields = directories;

        if (read_field<uint32_t>(file, directories - 4) > certificate_directory)
        {
            const auto entry = directories + certificate_directory * 8;
            end_of_fields = entry + 8;

            layout.table_entry = entry;
            layout.table = read_field<uint32_t>(file, entry);
            layout.table_size = read_field<uint32_t>(file, entry + 4);
        }

        if (layout.headers_size > file.size() || end_of_fields > layout.headers_size || layout.table > file.size()
            || layout.table_size > file.size() - layout.table)
        {
            return std::nullopt;
        }

        const auto table = optional_header + read_field<uint16_t>(file, headers + 20);

        for (size_t i = 0; i < read_field<uint16_t>(file, headers + 6); ++i)
        {
            const auto size = size_t{read_field<uint32_t>(file, table + i * 40 + 16)};
            const auto start = size_t{read_field<uint32_t>(file, table + i * 40 + 20)};

            if (size && start < file.size())
            {
                layout.sections.emplace_back(start, std::min(size, file.size() - start));
            }
        }

        std::ranges::sort(layout.sections);

        return layout;
    }

    std::vector<uint8_t> image_digest(const bytes file, const image_layout& layout, const mbedtls_md_type_t algorithm)
    {
        running_digest digest{algorithm};

        const auto add = [&](const size_t start, const size_t end) {
            if (start < end && end <= file.size())
            {
                digest.add(file.subspan(start, end - start));
            }
        };

        add(0, layout.checksum);

        auto behind_gap = layout.checksum + 4;

        if (layout.table_entry)
        {
            add(behind_gap, *layout.table_entry);
            behind_gap = *layout.table_entry + 8;
        }

        add(behind_gap, layout.headers_size);

        auto covered = layout.headers_size;

        for (const auto& [start, size] : layout.sections)
        {
            add(start, start + size);
            covered += size;
        }

        add(covered, layout.table_size ? layout.table : file.size());

        return digest.finish();
    }

    attribute_certificates read_certificate_table(bytes table)
    {
        constexpr size_t header_size = 8;
        attribute_certificates result{};

        while (table.size() >= header_size)
        {
            const auto length = size_t{read_field<uint32_t>(table, 0)};

            if (length < header_size || length > table.size())
            {
                break;
            }

            result.entries.push_back({
                .revision = read_field<uint16_t>(table, 4),
                .type = read_field<uint16_t>(table, 6),
                .contents = table.subspan(header_size, length - header_size),
            });

            const auto filled_up = (length + 7) & ~size_t{7};

            if (filled_up > table.size())
            {
                return result;
            }

            table = table.subspan(filled_up);
        }

        result.complete = table.empty();

        return result;
    }
}
