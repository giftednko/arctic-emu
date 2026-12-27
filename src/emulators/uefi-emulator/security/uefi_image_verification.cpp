#include "uefi_image_verification.hpp"
#include "uefi_authenticated_variables.hpp"
#include "../uefi_internal.hpp"

#include <authenticode.hpp>

#include <algorithm>

namespace sogen::uefi
{
    namespace
    {
        using code_signing::certificate;
        using code_signing::certificate_list;
        using code_signing::digest_cache;
        using code_signing::image_layout;
        using code_signing::signed_data;

        constexpr std::array<std::pair<guid, mbedtls_md_type_t>, 5> image_digests{
            {
                {guids::certificate_sha1, MBEDTLS_MD_SHA1},
                {guids::certificate_sha224, MBEDTLS_MD_SHA224},
                {guids::certificate_sha256, MBEDTLS_MD_SHA256},
                {guids::certificate_sha384, MBEDTLS_MD_SHA384},
                {guids::certificate_sha512, MBEDTLS_MD_SHA512},
            },
        };

        // The digest of a certificate's tbsCertificate, with the time from which on the certificate is revoked.
        constexpr std::array<std::pair<guid, mbedtls_md_type_t>, 3> certificate_digests{
            {
                {guids::certificate_x509_sha256, MBEDTLS_MD_SHA256},
                {guids::certificate_x509_sha384, MBEDTLS_MD_SHA384},
                {guids::certificate_x509_sha512, MBEDTLS_MD_SHA512},
            },
        };

        template <size_t Count>
        std::optional<mbedtls_md_type_t> algorithm_of(
            const std::array<std::pair<guid, mbedtls_md_type_t>, Count>& algorithms,
            const guid& type
        )
        {
            const auto found = std::ranges::find(algorithms, type, &std::pair<guid, mbedtls_md_type_t>::first);
            return found == algorithms.end() ? std::nullopt : std::optional{found->second};
        }

        // The 100 ns since 1601 of a time stamp, in the fields that a time of revocation has.
        time time_of(const uint64_t file_time)
        {
            using namespace std::chrono;

            constexpr uint64_t units_per_second = 10'000'000;

            return to_time(sys_days{year{1601} / January / 1} + seconds{file_time / units_per_second});
        }

        std::string describe(const certificate& subject)
        {
            const auto name = code_signing::common_name(subject.crt.subject);
            return "the certificate \"" + std::string{name.begin(), name.end()} + "\"";
        }

        // The certificate table has to lie behind everything else in the file, to the file's end: what it covers up of
        // the image, or what stands behind it, would be in no digest.
        bool is_well_placed(const image_layout& layout, const bytes file)
        {
            constexpr size_t alignment = 8;

            const auto behind = [&](const std::pair<size_t, size_t>& section) {
                return section.first + section.second <= layout.table;
            };

            return layout.table % alignment == 0 && layout.table >= layout.headers_size
                && layout.table + layout.table_size == file.size() && std::ranges::all_of(layout.sections, behind);
        }

        // The SignedData of an entry of the certificate table, in either of the two wrappings (32.5.3.1).
        bytes signed_data_of(const code_signing::attribute_certificate& entry)
        {
            constexpr auto guid_size = win_certificate::guid_size - win_certificate::size;

            if (entry.revision != win_certificate::revision_2)
            {
                return {};
            }

            if (entry.type == code_signing::attribute_certificate::pkcs_signed_data)
            {
                return entry.contents;
            }

            const auto is_signed_data = entry.type == win_certificate::type_efi_guid
                && entry.contents.size() >= guid_size
                && read_field<guid>(entry.contents, 0) == guids::certificate_type_pkcs7;

            return is_signed_data ? entry.contents.subspan(guid_size) : bytes{};
        }

        struct signature_finding
        {
            bool authorized{};
            bool forbidden{};
            std::string reason{};
            std::vector<uint8_t> authority{};
            std::vector<uint8_t> signer{};
        };

        std::vector<uint8_t> whole_entry(const signature& entry)
        {
            return {entry.whole.begin(), entry.whole.end()};
        }

        signature_finding check_signature(
            const signer_check& checker,
            const bytes data,
            digest_cache& digests,
            const std::vector<signature>& authorized
        )
        {
            const auto parsed = code_signing::parse_signed_data(data);
            const auto content = parsed ? code_signing::parse_indirect_data(*parsed->content) : std::nullopt;

            if (!content || parsed->more_signers
                || !code_signing::same(parsed->content_type, code_signing::oid_indirect_data))
            {
                return {};
            }

            certificate_list certificates{};

            for (const auto& der : parsed->certificates)
            {
                code_signing::add_certificate(certificates, der);
            }

            const auto named = std::ranges::find_if(certificates, [&](const auto& candidate) {
                return code_signing::is_signer(parsed->signer, *candidate);
            });

            if (named == certificates.end())
            {
                return {};
            }

            // A signature that names a forbidden certificate forbids the image whether or not it is a valid one.
            const auto& signer = **named;
            signature_finding found{.signer = make_signature_list(guids::certificate_x509, {}, signer.raw())};

            if (const auto* forbidden = checker.find_forbidden(*parsed, signer, certificates))
            {
                found.forbidden = true;
                found.reason = describe(*forbidden);

                return found;
            }

            const auto is_supported = content->algorithm == MBEDTLS_MD_SHA256 || content->algorithm == MBEDTLS_MD_SHA384
                || content->algorithm == MBEDTLS_MD_SHA512;

            if (!is_supported || !code_signing::same(content->digest, digests.of(content->algorithm))
                || !code_signing::verify_signer(parsed->signer, *parsed->content, certificates))
            {
                return found;
            }

            if (const auto* authority = checker.find_authority(signer, certificates))
            {
                const auto entry = std::ranges::find_if(authorized, [&](const signature& candidate) {
                    return candidate.type == guids::certificate_x509
                        && code_signing::same(candidate.data, authority->raw());
                });

                found.authorized = true;
                found.reason = describe(*authority);
                found.authority = entry != authorized.end() ? whole_entry(*entry) : std::vector<uint8_t>{};
            }

            return found;
        }

        std::vector<uint8_t> list_of_digest(digest_cache& digests)
        {
            return make_signature_list(guids::certificate_sha256, {}, digests.of(MBEDTLS_MD_SHA256));
        }

        image_verdict check_digest(digest_cache& digests, const image_databases& databases)
        {
            if (lists_digest(databases.forbidden, digests))
            {
                return {.result = image_verdict::kind::forbidden, .reason = "the image's digest"};
            }

            if (const auto* entry = find_digest(databases.authorized, digests))
            {
                return {
                    .result = image_verdict::kind::authorized,
                    .reason = "the image's digest",
                    .authority = whole_entry(*entry),
                };
            }

            return {.result = image_verdict::kind::unknown};
        }

        image_verdict verify_unsigned(digest_cache& digests, const image_databases& databases)
        {
            namespace actions = image_execution;

            auto verdict = check_digest(digests, databases);

            verdict.action = verdict.result == image_verdict::kind::authorized ? actions::signature_passed
                                                                               : actions::untested;

            verdict.findings.push_back({.action = verdict.action, .list = list_of_digest(digests)});

            return verdict;
        }

        image_verdict verify_signed(
            digest_cache& digests,
            const std::vector<code_signing::attribute_certificate>& entries,
            const image_databases& databases
        )
        {
            namespace actions = image_execution;
            using kind = image_verdict::kind;

            // One signature or one digest that is authorized is enough, as long as none is forbidden (32.5.3.3).
            auto verdict = check_digest(digests, databases);

            verdict.action = verdict.result == kind::forbidden ? actions::signature_found
                                                               : actions::signature_not_found;

            const auto digest_is_authorized = verdict.result == kind::authorized;
            const auto digest_action = digest_is_authorized ? actions::signature_passed : verdict.action;
            const signer_check checker{databases};

            for (const auto& entry : entries)
            {
                auto found = check_signature(checker, signed_data_of(entry), digests, databases.authorized);
                auto action = actions::signature_not_found;

                if (found.forbidden)
                {
                    action = actions::signature_failed;

                    if (verdict.result != kind::forbidden)
                    {
                        verdict.result = kind::forbidden;
                        verdict.action = actions::signature_failed;
                        verdict.reason = found.reason;
                    }
                }
                else if (found.authorized || digest_is_authorized)
                {
                    action = actions::signature_passed;

                    if (found.authorized && verdict.result == kind::unknown)
                    {
                        verdict.result = kind::authorized;
                        verdict.reason = found.reason;
                        verdict.authority = std::move(found.authority);
                    }
                }

                verdict.findings.push_back({.action = action, .list = std::move(found.signer)});
            }

            if (verdict.result == kind::authorized)
            {
                verdict.action = actions::signature_passed;
            }

            verdict.list = list_of_digest(digests);
            verdict.findings.push_back({.action = digest_action, .list = verdict.list});

            return verdict;
        }
    }

    std::optional<mbedtls_md_type_t> digest_algorithm(const signature& entry)
    {
        return algorithm_of(image_digests, entry.type);
    }

    const signature* find_digest(const std::vector<signature>& database, code_signing::digest_cache& digests)
    {
        const auto found = std::ranges::find_if(database, [&](const signature& entry) {
            const auto algorithm = digest_algorithm(entry);
            return algorithm && code_signing::same(entry.data, digests.of(*algorithm));
        });

        return found != database.end() ? &*found : nullptr;
    }

    bool lists_digest(const std::vector<signature>& database, code_signing::digest_cache& digests)
    {
        return find_digest(database, digests) != nullptr;
    }

    signer_check::signer_check(const image_databases& databases)
        : forbidden_(databases.forbidden),
          authorities_(certificates_in(databases.authorized)),
          revoked_(certificates_in(databases.forbidden)),
          time_stampers_(certificates_in(databases.time_stamps))
    {
    }

    // The time from which on a certificate is revoked by its digest. All zeros, which stand for a certificate that is
    // always revoked, are a time before any other.
    std::optional<time> signer_check::revocation_of(const certificate& member) const
    {
        digest_cache digests{
            [&](const mbedtls_md_type_t algorithm) {
                return code_signing::compute_digest(algorithm, member.signed_part());
            },
        };

        std::optional<time> earliest{};

        for (const auto& entry : this->forbidden_)
        {
            const auto algorithm = algorithm_of(certificate_digests, entry.type);

            if (!algorithm || entry.data.size() < sizeof(time))
            {
                continue;
            }

            const auto digest_size = entry.data.size() - sizeof(time);

            if (!code_signing::same(entry.data.first(digest_size), digests.of(*algorithm)))
            {
                continue;
            }

            const auto since = read_field<time>(entry.data, digest_size);

            if (!earliest || is_later(*earliest, since))
            {
                earliest = since;
            }
        }

        return earliest;
    }

    bool signer_check::was_signed_before(
        const time& revoked_since,
        const signed_data& signature,
        certificate_list& certificates
    ) const
    {
        const auto stamp = code_signing::verify_time_stamp(signature, certificates, this->time_stampers_);

        return stamp && is_later(revoked_since, time_of(stamp->time))
            && !code_signing::find_anchor(stamp->signer.certificates, this->revoked_)
            && std::ranges::none_of(stamp->signer.certificates, [&](const certificate* member) {
                   return this->revocation_of(*member).has_value();
               });
    }

    const certificate* signer_check::find_forbidden(
        const signed_data& signature,
        const certificate& signer,
        certificate_list& certificates
    ) const
    {
        auto chain = code_signing::with_issuers(signer, certificates);

        if (const auto* forbidden = code_signing::find_anchor(chain, this->revoked_))
        {
            return forbidden;
        }

        // What stands in the database of the authorized can be revoked as well, and need not come with the signature.
        if (const auto* authority = code_signing::find_anchor(chain, this->authorities_))
        {
            chain.push_back(authority);
        }

        for (const auto* member : chain)
        {
            const auto revoked_since = this->revocation_of(*member);

            if (revoked_since && !this->was_signed_before(*revoked_since, signature, certificates))
            {
                return member;
            }
        }

        return nullptr;
    }

    const certificate* signer_check::find_authority(
        const certificate& signer,
        const certificate_list& certificates
    ) const
    {
        return code_signing::find_anchor(code_signing::with_issuers(signer, certificates), this->authorities_);
    }

    image_verdict verify_image(const bytes file, const image_databases& databases)
    {
        const image_verdict damaged{.result = image_verdict::kind::damaged, .action = image_execution::untested};
        const auto layout = code_signing::lay_out(file);

        if (!layout)
        {
            return damaged;
        }

        digest_cache digests{
            [&](const mbedtls_md_type_t algorithm) { return code_signing::image_digest(file, *layout, algorithm); },
        };

        if (layout->table_size == 0)
        {
            return verify_unsigned(digests, databases);
        }

        const auto table = code_signing::read_certificate_table(file.subspan(layout->table, layout->table_size));

        if (!table.complete || !is_well_placed(*layout, file))
        {
            return damaged;
        }

        return verify_signed(digests, table.entries, databases);
    }
}
