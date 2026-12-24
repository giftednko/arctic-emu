#include "signed_data.hpp"

#include <mbedtls/oid.h>
#include <mbedtls/pk.h>

#include <algorithm>

namespace sogen::code_signing
{
    namespace
    {
        constexpr std::array<uint8_t, 9> oid_signed_data{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};

        constexpr std::array<uint8_t, 11>
            oid_time_stamp_info{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04};

        constexpr std::array<uint8_t, 9> oid_message_digest{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04};
        constexpr std::array<uint8_t, 9> oid_signing_time{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05};
        constexpr std::array<uint8_t, 9> oid_counter_signature{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06};

        constexpr std::array<uint8_t, 10>
            oid_time_stamp_token{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01};

        constexpr std::array<uint8_t, 3> oid_common_name{0x55, 0x04, 0x03};

        // A profile that leaves the choice of algorithms to who signed: old signatures use SHA-1 and keys of 1024 bits.
        constexpr mbedtls_x509_crt_profile any_algorithm{
            .allowed_mds = 0xFFFFFFFF,
            .allowed_pks = 0xFFFFFFFF,
            .allowed_curves = 0xFFFFFFFF,
            .rsa_min_bitlen = 1024,
        };

        // The SignedData inside a ContentInfo.
        std::optional<bytes> unwrap(bytes data)
        {
            const auto info = take(data, tag_sequence);
            auto outer = info ? info->value : bytes{};
            const auto type = take(outer, tag_oid);
            const auto wrapped = take(outer, tag_context_0);
            auto body = wrapped ? wrapped->value : bytes{};
            const auto sequence = take(body, tag_sequence);

            if (!type || !same(type->value, oid_signed_data) || !sequence)
            {
                return std::nullopt;
            }

            return sequence->value;
        }

        std::optional<signed_data> parse_fields(bytes fields)
        {
            signed_data result{};
            const auto version = take(fields, tag_integer);
            const auto digests = take(fields, tag_set);
            const auto content_info = take(fields, tag_sequence);

            if (!version || !digests || !content_info)
            {
                return std::nullopt;
            }

            auto content = content_info->value;
            const auto content_type = take(content, tag_oid);
            const auto explicit_content = take(content, tag_context_0);
            auto inside = explicit_content ? explicit_content->value : bytes{};
            const auto signed_content = take(inside);

            if (!content_type)
            {
                return std::nullopt;
            }

            result.content_type = content_type->value;

            if (signed_content)
            {
                result.content = signed_content->value;
            }

            if (const auto certificates = take(fields, tag_context_0))
            {
                auto list = certificates->value;

                while (const auto next = take(list))
                {
                    if (next->tag == tag_sequence)
                    {
                        result.certificates.push_back(next->whole);
                    }
                }
            }

            static_cast<void>(take(fields, tag_context_1));

            const auto signers = take(fields, tag_set);
            auto members = signers ? signers->value : bytes{};
            const auto signer_sequence = take(members, tag_sequence);
            const auto signer = signer_sequence ? parse_signer(signer_sequence->value) : std::nullopt;

            if (!signer)
            {
                return std::nullopt;
            }

            result.signer = *signer;
            result.more_signers = !members.empty();

            return result;
        }

        // A token of RFC 3161 over a signature.
        std::optional<time_stamp> verify_token(
            const bytes value,
            const bytes stamped_signature,
            certificate_list& certificates,
            const certificate_list& roots
        )
        {
            const auto token = parse_signed_data(value);

            if (!token || !same(token->content_type, oid_time_stamp_info))
            {
                return std::nullopt;
            }

            for (const auto& der : token->certificates)
            {
                add_certificate(certificates, der);
            }

            // TSTInfo: version, policy, the imprint of what is stamped (algorithm and digest), a serial number, the
            // time.
            auto info = *token->content;
            const auto sequence = take(info, tag_sequence);
            auto fields = sequence ? sequence->value : bytes{};
            const auto version = take(fields, tag_integer);
            const auto policy = take(fields, tag_oid);
            const auto imprint = take(fields, tag_sequence);
            const auto serial = take(fields, tag_integer);
            const auto time = take(fields);
            auto imprint_fields = imprint ? imprint->value : bytes{};
            const auto algorithm = take(imprint_fields, tag_sequence);
            const auto stamped = take(imprint_fields, tag_octet_string);

            if (!version || !policy || !algorithm || !stamped || !serial || !time)
            {
                return std::nullopt;
            }

            const auto* owner = verify_signer(token->signer, *token->content, certificates);

            if (!owner || !same(compute_digest(digest_of(algorithm->value), stamped_signature), stamped->value))
            {
                return std::nullopt;
            }

            time_stamp result{.signer = {.attributes = token->signer.attributes}, .time = file_time(*time)};
            auto& chain = result.signer.certificates;

            if (!result.time || !build_chain(*owner, certificates, roots, chain) || !valid_at(chain, result.time))
            {
                return std::nullopt;
            }

            return result;
        }

        std::optional<time_stamp> verify_counter_signature(
            bytes value,
            const bytes stamped_signature,
            const certificate_list& certificates,
            const certificate_list& roots
        )
        {
            const auto counter_sequence = take(value, tag_sequence);
            const auto counter = counter_sequence ? parse_signer(counter_sequence->value) : std::nullopt;

            if (!counter)
            {
                return std::nullopt;
            }

            const auto times = attribute_values(authenticated_values(*counter), oid_signing_time);
            auto time_value = times.empty() ? bytes{} : times.front();
            const auto time = take(time_value);
            const auto* owner = verify_signer(*counter, stamped_signature, certificates);
            time_stamp result{.signer = {.attributes = counter->attributes}, .time = time ? file_time(*time) : 0};
            auto& chain = result.signer.certificates;

            if (!owner || !result.time || !build_chain(*owner, certificates, roots, chain)
                || !valid_at(chain, result.time))
            {
                return std::nullopt;
            }

            return result;
        }
    }

    mbedtls_md_type_t digest_of(const bytes algorithm_identifier)
    {
        auto fields = algorithm_identifier;
        const auto oid = take(fields, tag_oid);
        auto algorithm = MBEDTLS_MD_NONE;

        if (oid)
        {
            const mbedtls_asn1_buf name{
                .tag = tag_oid,
                .len = oid->value.size(),
                .p = const_cast<unsigned char*>(oid->value.data()),
            };

            mbedtls_oid_get_md_alg(&name, &algorithm);
        }

        return algorithm;
    }

    uint64_t file_time(
        const int year,
        const int month,
        const int day,
        const int hour,
        const int minute,
        const int second
    )
    {
        const auto shifted_year = year - (month <= 2 ? 1 : 0);
        const auto era = shifted_year / 400;
        const auto year_of_era = shifted_year - era * 400;
        const auto day_of_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
        const auto day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;

        // Days since 1 March of year 0, and that day counted from 1 January 1601.
        const auto days = int64_t{era} * 146097 + day_of_era - 584694;
        const auto seconds = ((days * 24 + hour) * 60 + minute) * 60 + second;

        return static_cast<uint64_t>(std::max<int64_t>(seconds, 0)) * 10'000'000ULL;
    }

    uint64_t file_time(const mbedtls_x509_time& time)
    {
        return file_time(time.year, time.mon, time.day, time.hour, time.min, time.sec);
    }

    uint64_t file_time(const element& time)
    {
        const auto text = time.value;
        const size_t year_digits = time.tag == 0x17 ? 2 : 4;

        if ((time.tag != 0x17 && time.tag != 0x18) || text.size() < year_digits + 10)
        {
            return 0;
        }

        const auto number = [&](const size_t offset, const size_t digits) {
            int value = 0;

            for (size_t i = 0; i < digits; ++i)
            {
                value = value * 10 + (text[offset + i] - '0');
            }

            return value;
        };

        auto year = number(0, year_digits);

        if (year_digits == 2)
        {
            year += year < 50 ? 2000 : 1900;
        }

        return file_time(
            year,
            number(year_digits, 2),
            number(year_digits + 2, 2),
            number(year_digits + 4, 2),
            number(year_digits + 6, 2),
            number(year_digits + 8, 2)
        );
    }

    certificate::certificate()
    {
        mbedtls_x509_crt_init(&this->crt);
    }

    certificate::~certificate()
    {
        mbedtls_x509_crt_free(&this->crt);
    }

    bytes certificate::raw() const
    {
        return {this->crt.raw.p, this->crt.raw.len};
    }

    bytes certificate::signed_part() const
    {
        return {this->crt.tbs.p, this->crt.tbs.len};
    }

    bytes certificate::subject() const
    {
        return {this->crt.subject_raw.p, this->crt.subject_raw.len};
    }

    bytes certificate::issuer() const
    {
        return {this->crt.issuer_raw.p, this->crt.issuer_raw.len};
    }

    bool certificate::self_signed() const
    {
        return same(this->subject(), this->issuer());
    }

    bool add_certificate(certificate_list& list, const bytes der)
    {
        auto parsed = std::make_unique<certificate>();

        if (mbedtls_x509_crt_parse_der(&parsed->crt, der.data(), der.size()) != 0)
        {
            return false;
        }

        list.push_back(std::move(parsed));

        return true;
    }

    bytes common_name(const mbedtls_x509_name& name)
    {
        bytes found{};

        for (const auto* part = &name; part; part = part->next)
        {
            if (same({part->oid.p, part->oid.len}, oid_common_name) || found.empty())
            {
                found = {part->val.p, part->val.len};
            }
        }

        return found;
    }

    std::optional<signer_info> parse_signer(const bytes sequence)
    {
        auto fields = sequence;
        signer_info signer{};
        const auto version = take(fields, tag_integer);
        auto issuer_and_serial = take(fields, tag_sequence);
        const auto digest = take(fields, tag_sequence);

        if (!version || !issuer_and_serial || !digest)
        {
            return std::nullopt;
        }

        auto names = issuer_and_serial->value;
        const auto issuer = take(names, tag_sequence);
        const auto serial = take(names, tag_integer);

        if (!issuer || !serial)
        {
            return std::nullopt;
        }

        signer.issuer = issuer->whole;
        signer.serial = serial->value;
        signer.digest = digest_of(digest->value);

        if (const auto attributes = take(fields, tag_context_0))
        {
            signer.attributes = attributes->whole;
        }

        const auto algorithm = take(fields, tag_sequence);
        const auto signature = take(fields, tag_octet_string);

        if (!algorithm || !signature || signer.digest == MBEDTLS_MD_NONE)
        {
            return std::nullopt;
        }

        signer.signature = signature->value;

        if (const auto unauthenticated = take(fields, tag_context_1))
        {
            signer.unauthenticated = unauthenticated->value;
        }

        return signer;
    }

    std::optional<signed_data> parse_signed_data(const bytes data)
    {
        const auto fields = unwrap(data);
        auto result = fields ? parse_fields(*fields) : std::nullopt;

        return result && result->content ? result : std::nullopt;
    }

    std::optional<signed_data> parse_signature(const bytes data)
    {
        if (const auto fields = unwrap(data))
        {
            return parse_fields(*fields);
        }

        auto rest = data;
        const auto sequence = take(rest, tag_sequence);

        return sequence ? parse_fields(sequence->value) : std::nullopt;
    }

    std::vector<bytes> attribute_values(bytes attributes, const bytes oid)
    {
        std::vector<bytes> values{};

        while (const auto attribute = take(attributes, tag_sequence))
        {
            auto fields = attribute->value;
            const auto type = take(fields, tag_oid);
            const auto set = take(fields, tag_set);

            if (!type || !set || !same(type->value, oid))
            {
                continue;
            }

            auto members = set->value;

            while (const auto value = take(members))
            {
                values.push_back(value->whole);
            }
        }

        return values;
    }

    bytes authenticated_values(const signer_info& signer)
    {
        auto attributes = signer.attributes;
        const auto set = take(attributes);

        return set ? set->value : bytes{};
    }

    bool issued(const certificate& issuer, const certificate& subject)
    {
        if (!same(issuer.subject(), subject.issuer()))
        {
            return false;
        }

        uint32_t flags = 0;

        // Both arguments are only read; the library's interface is not const.
        auto* child = const_cast<mbedtls_x509_crt*>(&subject.crt);
        auto* parent = const_cast<mbedtls_x509_crt*>(&issuer.crt);

        mbedtls_x509_crt_verify_with_profile(child, parent, nullptr, &any_algorithm, nullptr, &flags, nullptr, nullptr);

        // The library compares the times with the host's clock, which says nothing about when something was signed.
        return (flags & ~static_cast<uint32_t>(MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) == 0;
    }

    bool is_signer(const signer_info& signer, const certificate& candidate)
    {
        return same(candidate.issuer(), signer.issuer)
            && same({candidate.crt.serial.p, candidate.crt.serial.len}, signer.serial);
    }

    const certificate* verify_signer(
        const signer_info& signer,
        const bytes content,
        const certificate_list& certificates
    )
    {
        return verify_signer_of_digest(signer, compute_digest(signer.digest, content), certificates);
    }

    const certificate* verify_signer_of_digest(
        const signer_info& signer,
        const bytes digest,
        const certificate_list& certificates
    )
    {
        const auto owner = std::ranges::find_if(certificates, [&](const auto& candidate) {
            return is_signer(signer, *candidate);
        });

        if (owner == certificates.end())
        {
            return nullptr;
        }

        std::vector<uint8_t> signed_digest(digest.begin(), digest.end());

        if (!signer.attributes.empty())
        {
            const auto stated = attribute_values(authenticated_values(signer), oid_message_digest);
            auto value = stated.empty() ? bytes{} : stated.front();
            const auto octets = take(value, tag_octet_string);

            if (!octets || digest.empty() || !same(octets->value, digest))
            {
                return nullptr;
            }

            // The attributes are signed as the SET they are, not under the tag they have inside the SignerInfo.
            std::vector<uint8_t> attributes(signer.attributes.begin(), signer.attributes.end());
            attributes.front() = tag_set;
            signed_digest = compute_digest(signer.digest, attributes);
        }

        if (signed_digest.empty())
        {
            return nullptr;
        }

        auto* key = const_cast<mbedtls_pk_context*>(&(*owner)->crt.pk);

        const auto failed = mbedtls_pk_verify(
            key,
            signer.digest,
            signed_digest.data(),
            signed_digest.size(),
            signer.signature.data(),
            signer.signature.size()
        );

        return failed ? nullptr : owner->get();
    }

    bool build_chain(
        const certificate& leaf,
        const certificate_list& given,
        const certificate_list& roots,
        std::vector<const certificate*>& chain
    )
    {
        chain.push_back(&leaf);

        for (size_t depth = 0; depth < 16; ++depth)
        {
            const auto& current = *chain.back();

            const auto trusted = std::ranges::find_if(roots, [&](const auto& root) {
                return same(root->raw(), current.raw()) || (!current.self_signed() && issued(*root, current));
            });

            if (trusted != roots.end())
            {
                if (!same((*trusted)->raw(), current.raw()))
                {
                    chain.push_back(trusted->get());
                }

                return true;
            }

            const auto next = std::ranges::find_if(given, [&](const auto& candidate) {
                return std::ranges::find(chain, candidate.get()) == chain.end() && issued(*candidate, current);
            });

            if (current.self_signed() || next == given.end())
            {
                return false;
            }

            chain.push_back(next->get());
        }

        return false;
    }

    bool valid_at(const std::vector<const certificate*>& chain, const uint64_t time)
    {
        return std::ranges::all_of(chain, [&](const certificate* member) {
            return file_time(member->crt.valid_from) <= time && time <= file_time(member->crt.valid_to);
        });
    }

    std::vector<const certificate*> with_issuers(const certificate& leaf, const certificate_list& given)
    {
        std::vector<const certificate*> found{&leaf};

        for (size_t i = 0; i < found.size(); ++i)
        {
            for (const auto& candidate : given)
            {
                if (std::ranges::find(found, candidate.get()) == found.end() && issued(*candidate, *found[i]))
                {
                    found.push_back(candidate.get());
                }
            }
        }

        return found;
    }

    const certificate* find_anchor(const std::vector<const certificate*>& certificates, const certificate_list& anchors)
    {
        const auto found = std::ranges::find_if(anchors, [&](const auto& anchor) {
            return std::ranges::any_of(certificates, [&](const certificate* member) {
                return same(anchor->raw(), member->raw()) || issued(*anchor, *member);
            });
        });

        return found == anchors.end() ? nullptr : found->get();
    }

    std::optional<time_stamp> verify_time_stamp(
        const signed_data& signature,
        certificate_list& certificates,
        const certificate_list& roots
    )
    {
        const auto& signer = signature.signer;

        for (const auto& value : attribute_values(signer.unauthenticated, oid_time_stamp_token))
        {
            if (auto stamp = verify_token(value, signer.signature, certificates, roots))
            {
                return stamp;
            }
        }

        for (const auto& value : attribute_values(signer.unauthenticated, oid_counter_signature))
        {
            if (auto stamp = verify_counter_signature(value, signer.signature, certificates, roots))
            {
                return stamp;
            }
        }

        return std::nullopt;
    }
}
