#include "../std_include.hpp"
#include "windows_version_manager.hpp"
#include "../registry/registry_manager.hpp"
#include <logger.hpp>
#include <platform/kernel_mapped.hpp>

namespace sogen
{

    void windows_version_manager::load_from_registry(registry_manager& registry, const logger& logger)
    {
        constexpr auto version_key_path = R"(\Registry\Machine\Software\Microsoft\Windows NT\CurrentVersion)";

        const auto version_key = registry.get_key({version_key_path});

        if (!version_key)
        {
            throw std::runtime_error("Failed to get CurrentVersion registry key");
        }

        const std::array<std::string_view, 6> required_names{
            "SystemRoot",
            "CurrentBuildNumber",
            "CurrentBuild",
            "UBR",
            "CurrentMajorVersionNumber",
            "CurrentMinorVersionNumber",
        };

        std::optional<uint32_t> profile_build{};

        for (size_t i = 0;; ++i)
        {
            std::optional<registry_value> value;

            if (registry.profile_mode())
            {
                if (i < required_names.size())
                {
                    value = registry.get_value(*version_key, required_names[i]);
                }
            }
            else
            {
                value = registry.get_value(*version_key, i);
            }

            if (!value)
            {
                if (registry.profile_mode() && i < required_names.size())
                {
                    throw std::runtime_error("Registry profile is missing a required version value");
                }

                break;
            }

            if (registry.profile_mode()
                && ((i < 3 && (!value->is_string() || value->data.empty() || value->data.size() % 2))
                    || (i >= 3 && (!value->is_dword() || value->data.size() != 4))))
            {
                throw std::runtime_error("Registry profile version value type/layout mismatch");
            }

            const auto name = registry.profile_mode() ? required_names[i] : value->name;

            if (registry.profile_mode() && (i == 1 || i == 2))
            {
                const auto text = value->as_string().value_or(u"");
                uint64_t number = 0;

                if (text.empty())
                {
                    throw std::runtime_error("Empty captured Windows build");
                }

                for (const auto ch : text)
                {
                    if (ch < u'0' || ch > u'9' || number > (UINT32_MAX - (ch - u'0')) / 10)
                    {
                        throw std::runtime_error("Malformed captured Windows build");
                    }

                    number = number * 10 + (ch - u'0');
                }

                if (!number || (profile_build && *profile_build != number))
                {
                    throw std::runtime_error("Conflicting captured Windows build values");
                }

                profile_build = static_cast<uint32_t>(number);
            }

            if (name == "SystemRoot" && value->is_string())
            {
                info_.system_root = windows_path{value->as_string().value_or(u"")};
            }
            else if ((name == "CurrentBuildNumber" || name == "CurrentBuild") && value->is_string())
            {
                const auto str = value->as_string().value_or(u"0");
                info_.windows_build_number = static_cast<uint32_t>(std::strtoul(u16_to_u8(str).c_str(), nullptr, 10));
            }
            else if (name == "UBR" && value->is_dword())
            {
                info_.windows_update_build_revision = value->as_dword().value_or(0);
            }
            else if (name == "CurrentMajorVersionNumber" && value->is_dword())
            {
                info_.major_version = value->as_dword().value_or(0);
            }
            else if (name == "CurrentMinorVersionNumber" && value->is_dword())
            {
                info_.minor_version = value->as_dword().value_or(0);
            }
        }

        if (info_.system_root.u16string().empty())
        {
            throw std::runtime_error("SystemRoot not found in registry");
        }

        if (info_.windows_build_number == 0)
        {
            logger.error("Failed to get CurrentBuildNumber from registry\n");
        }

        if (info_.windows_update_build_revision == 0)
        {
            logger.error("Failed to get UBR from registry\n");
        }
    }

    bool windows_version_manager::is_build_before(uint32_t build, std::optional<uint32_t> ubr) const
    {
        if (info_.windows_build_number != build)
        {
            return info_.windows_build_number < build;
        }

        return ubr.has_value() && info_.windows_update_build_revision < *ubr;
    }

    bool windows_version_manager::is_build_before_or_equal(uint32_t build, std::optional<uint32_t> ubr) const
    {
        if (info_.windows_build_number != build)
        {
            return info_.windows_build_number < build;
        }

        return !ubr.has_value() || info_.windows_update_build_revision <= *ubr;
    }

    bool windows_version_manager::is_build_after_or_equal(uint32_t build, std::optional<uint32_t> ubr) const
    {
        if (info_.windows_build_number != build)
        {
            return info_.windows_build_number > build;
        }

        return !ubr.has_value() || info_.windows_update_build_revision >= *ubr;
    }

    bool windows_version_manager::is_build_after(uint32_t build, std::optional<uint32_t> ubr) const
    {
        if (info_.windows_build_number != build)
        {
            return info_.windows_build_number > build;
        }

        return ubr.has_value() && info_.windows_update_build_revision > *ubr;
    }

    bool windows_version_manager::is_build_within(
        uint32_t start_build,
        uint32_t end_build,
        std::optional<uint32_t> start_ubr,
        std::optional<uint32_t> end_ubr
    ) const
    {
        return is_build_after_or_equal(start_build, start_ubr) && is_build_before(end_build, end_ubr);
    }

    void windows_version_manager::serialize(utils::buffer_serializer& buffer) const
    {
        buffer.write(info_.system_root);
        buffer.write(info_.major_version);
        buffer.write(info_.minor_version);
        buffer.write(info_.windows_build_number);
        buffer.write(info_.windows_update_build_revision);
    }

    void windows_version_manager::deserialize(utils::buffer_deserializer& buffer)
    {
        buffer.read(info_.system_root);
        buffer.read(info_.major_version);
        buffer.read(info_.minor_version);
        buffer.read(info_.windows_build_number);
        buffer.read(info_.windows_update_build_revision);
    }

} // namespace sogen
