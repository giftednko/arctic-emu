#include "uefi_signature_database.hpp"

#include <algorithm>

namespace sogen::uefi
{
    namespace
    {
        struct list
        {
            guid type{};
            bytes header{};
            std::vector<signature> signatures{};
        };

        // Takes the list at the front of a database.
        std::optional<list> take_list(bytes& database)
        {
            const auto size = size_t{read_field<uint32_t>(database, signature_list::list_size)};
            const auto header = size_t{read_field<uint32_t>(database, signature_list::header_size)};
            const auto signature_size = size_t{read_field<uint32_t>(database, signature_list::signature_size)};

            if (database.size() < signature_list::size || size > database.size() || size < signature_list::size
                || header > size - signature_list::size || signature_size < signature_list::owner_size)
            {
                return std::nullopt;
            }

            auto rest = database.subspan(signature_list::size + header, size - signature_list::size - header);

            if (rest.size() % signature_size != 0)
            {
                return std::nullopt;
            }

            list result{
                .type = read_field<guid>(database, signature_list::type),
                .header = database.first(signature_list::size + header),
            };

            for (; !rest.empty(); rest = rest.subspan(signature_size))
            {
                const auto whole = rest.first(signature_size);

                result.signatures.push_back(
                    {.type = result.type, .whole = whole, .data = whole.subspan(signature_list::owner_size)}
                );
            }

            database = database.subspan(size);

            return result;
        }

        // The size of the signatures of a type, behind their owner, or 0 where that is the signature's own.
        std::optional<size_t> size_of_type(const guid& type)
        {
            constexpr size_t modulus = 256;
            constexpr size_t revocation_time = 16;

            constexpr std::array<std::pair<guid, size_t>, 13> sizes{
                {
                    {guids::certificate_sha1, 20},
                    {guids::certificate_sha224, 28},
                    {guids::certificate_sha256, 32},
                    {guids::certificate_sha384, 48},
                    {guids::certificate_sha512, 64},
                    {guids::certificate_rsa2048, modulus},
                    {guids::certificate_rsa2048_sha1, modulus},
                    {guids::certificate_rsa2048_sha256, modulus},
                    {guids::certificate_x509, 0},
                    {guids::certificate_x509_sha256, 32 + revocation_time},
                    {guids::certificate_x509_sha384, 48 + revocation_time},
                    {guids::certificate_x509_sha512, 64 + revocation_time},
                    {guids::certificate_external_management, 1},
                },
            };

            const auto found = std::ranges::find(sizes, type, &std::pair<guid, size_t>::first);

            return found == sizes.end() ? std::nullopt : std::optional{found->second};
        }

        bool is_certificate(const bytes data)
        {
            code_signing::certificate_list parsed{};
            return code_signing::add_certificate(parsed, data);
        }
    }

    std::optional<std::vector<signature>> read_signatures(bytes database)
    {
        std::vector<signature> signatures{};

        while (!database.empty())
        {
            auto next = take_list(database);

            if (!next)
            {
                return std::nullopt;
            }

            signatures.insert(signatures.end(), next->signatures.begin(), next->signatures.end());
        }

        return signatures;
    }

    code_signing::certificate_list certificates_in(const std::vector<signature>& signatures)
    {
        code_signing::certificate_list certificates{};

        for (const auto& entry : signatures)
        {
            if (entry.type == guids::certificate_x509)
            {
                code_signing::add_certificate(certificates, entry.data);
            }
        }

        return certificates;
    }

    bool is_signature_database(bytes database)
    {
        while (!database.empty())
        {
            const auto next = take_list(database);
            const auto size = next ? size_of_type(next->type) : std::nullopt;

            if (!size || next->header.size() != signature_list::size)
            {
                return false;
            }

            const auto fits = [&](const signature& entry) {
                return *size == 0 ? is_certificate(entry.data) : entry.data.size() == *size;
            };

            if (!std::ranges::all_of(next->signatures, fits))
            {
                return false;
            }
        }

        return true;
    }

    bool is_one_certificate(const bytes database)
    {
        const auto signatures = read_signatures(database);
        return signatures && signatures->size() == 1 && signatures->front().type == guids::certificate_x509;
    }

    std::vector<uint8_t> make_signature_list(const guid& type, const guid& owner, const bytes data)
    {
        const auto signature_size = static_cast<uint32_t>(signature_list::owner_size + data.size());
        std::vector<uint8_t> result{};

        append_field(result, type);
        append_field(result, static_cast<uint32_t>(signature_list::size) + signature_size);
        append_field(result, uint32_t{0});
        append_field(result, signature_size);
        append_field(result, owner);

        result.insert(result.end(), data.begin(), data.end());

        return result;
    }

    std::vector<uint8_t> new_signatures(const bytes database, bytes added)
    {
        const auto known = read_signatures(database).value_or(std::vector<signature>{});

        const auto is_known = [&](const signature& entry) {
            return std::ranges::any_of(known, [&](const signature& other) {
                return other.type == entry.type && code_signing::same(other.whole, entry.whole);
            });
        };

        std::vector<uint8_t> result{};

        while (auto next = take_list(added))
        {
            std::erase_if(next->signatures, is_known);

            if (next->signatures.empty())
            {
                continue;
            }

            const auto start = result.size();

            result.insert(result.end(), next->header.begin(), next->header.end());

            for (const auto& entry : next->signatures)
            {
                result.insert(result.end(), entry.whole.begin(), entry.whole.end());
            }

            const auto size = static_cast<uint32_t>(result.size() - start);
            std::memcpy(result.data() + start + signature_list::list_size, &size, sizeof(size));
        }

        return result;
    }
}
