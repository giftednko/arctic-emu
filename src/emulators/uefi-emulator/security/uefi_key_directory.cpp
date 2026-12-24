#include "uefi_key_directory.hpp"
#include "uefi_authenticated_variables.hpp"
#include "../uefi_internal.hpp"

#include <algorithm>
#include <fstream>

namespace sogen::uefi
{
    namespace
    {
        // Who the certificates of a directory are enrolled by, for the owner a signature in a database has.
        constexpr guid enrolled_by{0x3F1C9A52, 0x6E0D, 0x4C77, {0x9B, 0x21, 0x5D, 0xE8, 0x47, 0x0A, 0xC6, 0x13}};

        std::optional<std::u16string_view> variable_of(const std::filesystem::path& file)
        {
            namespace names = variable_names;

            constexpr std::array variables{
                names::platform_key,
                names::key_exchange_key,
                names::authorized,
                names::forbidden,
                names::time_stamps,
                names::recovery,
            };

            // As the host has the name: it need not be one that another encoding has the characters for.
            const auto name = file.filename().native();
            const auto end = std::ranges::find_first_of(name, std::string_view{".-_ "});

            const auto lower = [](const auto c) {
                return static_cast<uint32_t>(c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c);
            };

            const auto found = std::ranges::find_if(variables, [&](const std::u16string_view variable) {
                return std::ranges::equal(name.begin(), end, variable.begin(), variable.end(), {}, lower, lower);
            });

            return found == variables.end() ? std::nullopt : std::optional{*found};
        }

        std::vector<uint8_t> lists_of_certificates(const std::string& contents)
        {
            // The parser takes PEM only with the zero behind the text counted in.
            const auto* text = reinterpret_cast<const uint8_t*>(contents.c_str());
            const auto is_pem = contents.find("-----BEGIN CERTIFICATE-----") != std::string::npos;
            code_signing::certificate first{};
            std::vector<uint8_t> lists{};

            if (mbedtls_x509_crt_parse(&first.crt, text, contents.size() + (is_pem ? 1 : 0)) != 0)
            {
                return lists;
            }

            for (const auto* entry = &first.crt; entry; entry = entry->next)
            {
                const auto list = make_signature_list(
                    guids::certificate_x509, enrolled_by, {entry->raw.p, entry->raw.len}
                );

                lists.insert(lists.end(), list.begin(), list.end());
            }

            return lists;
        }

        std::vector<uint8_t> signature_lists_in(const std::filesystem::path& file)
        {
            std::ifstream stream(openable(file), std::ios::binary);
            const std::string contents{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
            const bytes data{reinterpret_cast<const uint8_t*>(contents.data()), contents.size()};

            if (is_signature_database(data))
            {
                return {data.begin(), data.end()};
            }

            authenticated_update update{};

            if (read_time_based_update(data, update) == success && is_signature_database(update.value))
            {
                return {update.value.begin(), update.value.end()};
            }

            return lists_of_certificates(contents);
        }
    }

    std::map<std::u16string_view, std::vector<uint8_t>> read_key_directory(const std::filesystem::path& directory)
    {
        const auto place = openable(directory);

        if (!std::filesystem::is_directory(place))
        {
            throw std::runtime_error(to_utf8(directory.u16string()) + " is not a directory of keys for secure boot");
        }

        std::vector<std::filesystem::path> files{};

        for (const auto& entry : std::filesystem::directory_iterator(place))
        {
            if (entry.is_regular_file() && variable_of(entry.path()))
            {
                files.push_back(directory / entry.path().filename());
            }
        }

        std::ranges::sort(files);

        std::map<std::u16string_view, std::vector<uint8_t>> databases{};

        for (const auto& file : files)
        {
            const auto lists = signature_lists_in(file);

            if (lists.empty())
            {
                throw std::runtime_error(to_utf8(file.u16string()) + " holds no certificate and no signature list");
            }

            auto& database = databases[*variable_of(file)];
            database.insert(database.end(), lists.begin(), lists.end());
        }

        const auto platform_key = databases.find(variable_names::platform_key);

        if (platform_key != databases.end() && !is_one_certificate(platform_key->second))
        {
            throw std::runtime_error(
                "The platform key (PK) in " + to_utf8(directory.u16string()) + " has to be one certificate"
            );
        }

        return databases;
    }
}
