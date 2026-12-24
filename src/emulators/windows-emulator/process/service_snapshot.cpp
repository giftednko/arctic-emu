#include "../std_include.hpp"
#include "service_snapshot.hpp"
#include <utils/string.hpp>

namespace sogen
{
    void validate_sspi_packages(const std::vector<sspi_package_snapshot>& entries)
    {
        if (entries.size() > UINT32_MAX)
        {
            throw std::invalid_argument("SSPI package count exceeds its wire field");
        }

        for (const auto& entry : entries)
        {
            for (const auto* value : {&entry.name, &entry.comment, &entry.dll})
            {
                if (value->size() >= UINT16_MAX / sizeof(char16_t) || value->find(u'\0') != std::u16string::npos)
                {
                    throw std::invalid_argument("SSPI package string exceeds UNICODE_STRING bounds");
                }
            }

            if ((entry.status & 0x80000000u) == 0
                && (entry.name.empty() || entry.binding_fields[6] > entry.binding_fields.size() - 7))
            {
                throw std::invalid_argument("Invalid SSPI package binding fields");
            }
        }
    }

    void validate_service_snapshot(const std::vector<service_snapshot_entry>& entries)
    {
        if (entries.size() > 256)
        {
            throw std::invalid_argument("Service snapshot exceeds its entry limit");
        }

        for (size_t index = 0; index < entries.size(); ++index)
        {
            const auto& entry = entries[index];

            if (entry.name.empty() || entry.name.size() > 256 || entry.name.find(u'\0') != std::u16string::npos
                || (entry.present && (entry.status[1] < 1 || entry.status[1] > 7))
                || (!entry.present && entry.status != std::array<uint32_t, 7>{})
                || (entry.allowed_access & ~0xF01FFu) != 0)
            {
                throw std::invalid_argument("Invalid service snapshot entry");
            }

            for (size_t previous = 0; previous < index; ++previous)
            {
                if (utils::string::equals_ignore_case(entries[previous].name, entry.name))
                {
                    throw std::invalid_argument("Duplicate service snapshot name");
                }
            }
        }
    }
}
