#include "kernel_internal.hpp"

#include <mbedtls/md.h>
#include <mbedtls/oid.h>
#include <mbedtls/pk.h>
#include <mbedtls/x509_crt.h>

// CI.dll for drivers: the Authenticode signature a file carries is verified as a PKCS #7 SignedData - the signer's
// signature over its authenticated attributes, the digest of the content they name, the certificates from the signer up
// to one of the machine's root stores, and the time stamp - and described in the PolicyInfo structures CiCheckSignedFile
// and CiValidateFileObject fill (Windows 11 24H2). A file that carries no signature is signed when one of the system's
// catalogs lists its digest (CiVerifyHashInCatalog): a catalog is a SignedData as well, over a list of digests.
namespace sogen
{
    namespace
    {
        using bytes = std::span<const uint8_t>;
        using kernel::ntstatus;
        using kernel::status_success;

        constexpr ntstatus status_invalid_image_hash = static_cast<ntstatus>(0xC0000428);
        constexpr ntstatus status_image_cert_expired = static_cast<ntstatus>(0xC0000605);

        constexpr uint8_t tag_integer = 0x02;
        constexpr uint8_t tag_octet_string = 0x04;
        constexpr uint8_t tag_oid = 0x06;
        constexpr uint8_t tag_sequence = 0x30;
        constexpr uint8_t tag_set = 0x31;
        constexpr uint8_t tag_context_0 = 0xA0;
        constexpr uint8_t tag_context_1 = 0xA1;

        constexpr std::array<uint8_t, 9> oid_signed_data{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
        constexpr std::array<uint8_t, 10> oid_indirect_data{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04};
        constexpr std::array<uint8_t, 11> oid_time_stamp_info{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04};
        constexpr std::array<uint8_t, 9> oid_message_digest{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04};
        constexpr std::array<uint8_t, 9> oid_signing_time{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05};
        constexpr std::array<uint8_t, 9> oid_counter_signature{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06};
        constexpr std::array<uint8_t, 10> oid_time_stamp_token{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01};
        constexpr std::array<uint8_t, 10> oid_nested_signature{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01};
        constexpr std::array<uint8_t, 3> oid_common_name{0x55, 0x04, 0x03};
        constexpr std::array<uint8_t, 9> oid_trust_list{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x01};
        constexpr std::array<uint8_t, 10> oid_catalog_members{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x02};
        constexpr std::array<uint8_t, 10> oid_catalog_members_2{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x03};

        bool same(const bytes first, const bytes second)
        {
            return std::ranges::equal(first, second);
        }

        struct element
        {
            uint8_t tag{};
            // The element with its header, and what it holds.
            bytes whole{};
            bytes value{};
        };

        // Takes the DER element at the front of the data.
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

            const element result{.tag = data[0], .whole = data.first(header + length), .value = data.subspan(header, length)};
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

        mbedtls_md_type_t digest_of(const bytes algorithm_identifier)
        {
            auto fields = algorithm_identifier;
            const auto oid = take(fields, tag_oid);
            auto algorithm = MBEDTLS_MD_NONE;
            if (oid)
            {
                const mbedtls_asn1_buf name{.tag = tag_oid, .len = oid->value.size(), .p = const_cast<unsigned char*>(oid->value.data())};
                mbedtls_oid_get_md_alg(&name, &algorithm);
            }
            return algorithm;
        }

        std::vector<uint8_t> compute_digest(const mbedtls_md_type_t algorithm, const bytes data)
        {
            const auto* info = mbedtls_md_info_from_type(algorithm);
            std::vector<uint8_t> digest(info ? mbedtls_md_get_size(info) : 0);
            if (info && mbedtls_md(info, data.data(), data.size(), digest.data()) != 0)
            {
                digest.clear();
            }
            return digest;
        }

        // CALG_MD5, CALG_SHA1 and the SHA-2 identifiers of wincrypt.h.
        uint32_t algorithm_identifier(const mbedtls_md_type_t algorithm)
        {
            switch (algorithm)
            {
            case MBEDTLS_MD_MD5:
                return 0x8003;
            case MBEDTLS_MD_SHA1:
                return 0x8004;
            case MBEDTLS_MD_SHA256:
                return 0x800C;
            case MBEDTLS_MD_SHA384:
                return 0x800D;
            case MBEDTLS_MD_SHA512:
                return 0x800E;
            default:
                return 0;
            }
        }

        // 100 ns since 1601 of a date of the Gregorian calendar.
        uint64_t file_time(const int year, const int month, const int day, const int hour, const int minute, const int second)
        {
            const auto shifted_year = year - (month <= 2 ? 1 : 0);
            const auto era = shifted_year / 400;
            const auto year_of_era = shifted_year - era * 400;
            const auto day_of_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
            const auto day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
            // Days since 1 March of year 0, and that day counted from 1 January 1601.
            const auto days = int64_t{era} * 146097 + day_of_era - 584694;
            return static_cast<uint64_t>(((days * 24 + hour) * 60 + minute) * 60 + second) * 10'000'000ULL;
        }

        uint64_t file_time(const mbedtls_x509_time& time)
        {
            return file_time(time.year, time.mon, time.day, time.hour, time.min, time.sec);
        }

        // UTCTime (two digits of the year) and GeneralizedTime (four), in Zulu time as DER has them.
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
            return file_time(year, number(year_digits, 2), number(year_digits + 2, 2), number(year_digits + 4, 2),
                             number(year_digits + 6, 2), number(year_digits + 8, 2));
        }

        struct certificate
        {
            mbedtls_x509_crt crt{};

            certificate()
            {
                mbedtls_x509_crt_init(&this->crt);
            }

            ~certificate()
            {
                mbedtls_x509_crt_free(&this->crt);
            }

            certificate(const certificate&) = delete;
            certificate& operator=(const certificate&) = delete;
            certificate(certificate&&) = delete;
            certificate& operator=(certificate&&) = delete;

            bytes raw() const
            {
                return {this->crt.raw.p, this->crt.raw.len};
            }

            bytes subject() const
            {
                return {this->crt.subject_raw.p, this->crt.subject_raw.len};
            }

            bytes issuer() const
            {
                return {this->crt.issuer_raw.p, this->crt.issuer_raw.len};
            }

            bool self_signed() const
            {
                return same(this->subject(), this->issuer());
            }
        };

        using certificate_list = std::vector<std::unique_ptr<certificate>>;

        void add_certificate(certificate_list& list, const bytes der)
        {
            auto parsed = std::make_unique<certificate>();
            if (mbedtls_x509_crt_parse_der(&parsed->crt, der.data(), der.size()) == 0)
            {
                list.push_back(std::move(parsed));
            }
        }

        // SignerInfo of PKCS #7.
        struct signer_info
        {
            bytes issuer{};
            bytes serial{};
            mbedtls_md_type_t digest{MBEDTLS_MD_NONE};
            // The authenticated attributes with their header, and the unauthenticated ones without.
            bytes attributes{};
            bytes signature{};
            bytes unauthenticated{};
        };

        // SignedData of PKCS #7: the content the signer signed, and the certificates that come with it.
        struct signed_data
        {
            bytes content_type{};
            bytes content{};
            std::vector<bytes> certificates{};
            signer_info signer{};
        };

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

        // ContentInfo that holds a SignedData with one signer, which is what Authenticode and its time stamps are.
        std::optional<signed_data> parse_signed_data(bytes data)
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

            auto fields = sequence->value;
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
            if (!content_type || !signed_content)
            {
                return std::nullopt;
            }
            result.content_type = content_type->value;
            // What is signed is the content without its own tag and length.
            result.content = signed_content->value;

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
            auto first = signers ? signers->value : bytes{};
            const auto signer_sequence = take(first, tag_sequence);
            const auto signer = signer_sequence ? parse_signer(signer_sequence->value) : std::nullopt;
            if (!signer)
            {
                return std::nullopt;
            }
            result.signer = *signer;
            return result;
        }

        // The values of the attributes of one kind in a set of attributes.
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

        // A profile that leaves the choice of algorithms to who signed: old signatures use SHA-1 and keys of 1024 bits.
        constexpr mbedtls_x509_crt_profile any_algorithm{
            .allowed_mds = 0xFFFFFFFF,
            .allowed_pks = 0xFFFFFFFF,
            .allowed_curves = 0xFFFFFFFF,
            .rsa_min_bitlen = 1024,
        };

        // Whether one certificate issued another: the names match and the signature is the issuer's.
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
            // The times are checked against the time of the signature, not the host's clock.
            return (flags & ~static_cast<uint32_t>(MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) == 0;
        }

        // A signer of a SignedData and the certificates above it, the signer's first.
        struct signer_chain
        {
            std::vector<const certificate*> certificates{};
            bytes attributes{};
        };

        // The certificate the signer names signed the content: the signature is over the authenticated attributes,
        // which hold the digest of the content, or over the content when there are none.
        const certificate* verify_signer(const signer_info& signer, const bytes content, const certificate_list& certificates)
        {
            const auto owner = std::ranges::find_if(certificates, [&](const auto& candidate) {
                return same(candidate->issuer(), signer.issuer) &&
                       same({candidate->crt.serial.p, candidate->crt.serial.len}, signer.serial);
            });
            if (owner == certificates.end())
            {
                return nullptr;
            }

            auto digest = compute_digest(signer.digest, content);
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
                digest = compute_digest(signer.digest, attributes);
            }
            if (digest.empty())
            {
                return nullptr;
            }

            auto* key = const_cast<mbedtls_pk_context*>(&(*owner)->crt.pk);
            const auto failed =
                mbedtls_pk_verify(key, signer.digest, digest.data(), digest.size(), signer.signature.data(), signer.signature.size());
            return failed ? nullptr : owner->get();
        }

        // From a certificate up, each issued by the next, to a certificate of the machine's root stores.
        bool build_chain(const certificate& leaf, const certificate_list& given, const certificate_list& roots,
                         std::vector<const certificate*>& chain)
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

        // SpcIndirectDataContent: what is signed for a file, which ends with the algorithm and the digest of the file.
        struct indirect_data
        {
            mbedtls_md_type_t algorithm{MBEDTLS_MD_NONE};
            bytes digest{};
        };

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

        // What CiCheckSignedFile tells of a signature.
        struct verification
        {
            ntstatus status{status_invalid_image_hash};
            certificate_list certificates{};
            signer_chain signer{};
            signer_chain time_stamper{};
            uint64_t signing_time{};
            indirect_data file{};
        };

        // The time stamp of a signature: a token of RFC 3161, a SignedData of its own over the signature, or the
        // counter signature of PKCS #9, a second signer of the same SignedData.
        void verify_time_stamp(verification& result, const signed_data& signature, const certificate_list& roots)
        {
            const auto& signer = signature.signer;
            for (const auto& value : attribute_values(signer.unauthenticated, oid_time_stamp_token))
            {
                const auto token = parse_signed_data(value);
                if (!token || !same(token->content_type, oid_time_stamp_info))
                {
                    continue;
                }

                for (const auto& der : token->certificates)
                {
                    add_certificate(result.certificates, der);
                }

                // TSTInfo: version, policy, the imprint of what is stamped (algorithm and digest), a serial number, the time.
                auto info = token->content;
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
                    continue;
                }

                const auto* owner = verify_signer(token->signer, token->content, result.certificates);
                if (!owner || !same(compute_digest(digest_of(algorithm->value), signer.signature), stamped->value))
                {
                    continue;
                }

                signer_chain chain{.attributes = token->signer.attributes};
                const auto stamp = file_time(*time);
                if (stamp && build_chain(*owner, result.certificates, roots, chain.certificates) && valid_at(chain.certificates, stamp))
                {
                    result.time_stamper = std::move(chain);
                    result.signing_time = stamp;
                    return;
                }
            }

            for (const auto& value : attribute_values(signer.unauthenticated, oid_counter_signature))
            {
                auto sequence = value;
                const auto counter_sequence = take(sequence, tag_sequence);
                const auto counter = counter_sequence ? parse_signer(counter_sequence->value) : std::nullopt;
                if (!counter)
                {
                    continue;
                }

                const auto times = attribute_values(authenticated_values(*counter), oid_signing_time);
                auto time_value = times.empty() ? bytes{} : times.front();
                const auto time = take(time_value);
                const auto* owner = verify_signer(*counter, signer.signature, result.certificates);
                const auto stamp = time ? file_time(*time) : 0;
                signer_chain chain{.attributes = counter->attributes};
                if (owner && stamp && build_chain(*owner, result.certificates, roots, chain.certificates) &&
                    valid_at(chain.certificates, stamp))
                {
                    result.time_stamper = std::move(chain);
                    result.signing_time = stamp;
                    return;
                }
            }
        }

        // The signer of a SignedData, its certificates and its time stamp.
        void verify_signed_data(verification& result, const signed_data& signature, const certificate_list& roots, const uint64_t now)
        {
            for (const auto& der : signature.certificates)
            {
                add_certificate(result.certificates, der);
            }
            const auto* owner = verify_signer(signature.signer, signature.content, result.certificates);
            if (!owner)
            {
                return;
            }

            signer_chain chain{.attributes = signature.signer.attributes};
            if (!build_chain(*owner, result.certificates, roots, chain.certificates))
            {
                return;
            }
            result.signer = std::move(chain);

            // The certificates had to be valid when the file was signed, which only a time stamp tells; without one
            // they have to be valid now.
            verify_time_stamp(result, signature, roots);
            result.status = valid_at(result.signer.certificates, result.signing_time ? result.signing_time : now)
                                ? status_success
                                : status_image_cert_expired;
        }

        // One signature of a file, which signs the digest of the file.
        void verify_signature(verification& result, const signed_data& signature, const certificate_list& roots, const uint64_t now)
        {
            const auto file = parse_indirect_data(signature.content);
            if (!same(signature.content_type, oid_indirect_data) || !file)
            {
                return;
            }
            result.file = *file;
            verify_signed_data(result, signature, roots, now);
        }

        constexpr size_t sha1_size = 20;
        constexpr size_t sha256_size = 32;

        bool is_catalog_digest(const bytes digest)
        {
            return digest.size() == sha1_size || digest.size() == sha256_size;
        }

        // The digest of a member of a catalog: the identifier of the member in a list of the second kind, and in one of
        // the first, which names its members by text, the digest its SpcIndirectDataContent attribute holds.
        bytes member_digest(const bytes identifier, const bytes attributes)
        {
            if (is_catalog_digest(identifier))
            {
                return identifier;
            }

            for (auto value : attribute_values(attributes, oid_indirect_data))
            {
                const auto sequence = take(value, tag_sequence);
                const auto file = sequence ? parse_indirect_data(sequence->value) : std::nullopt;
                if (file && is_catalog_digest(file->digest))
                {
                    return file->digest;
                }
            }
            return {};
        }

        // The members of a catalog, a certificate trust list whose subjects are files: after the kind of list it is
        // comes the list, each member an identifier and attributes that describe the file.
        template <typename Function>
        void for_each_member(bytes list, const Function& function)
        {
            bool is_catalog{};
            while (const auto field = take(list))
            {
                if (field->tag != tag_sequence)
                {
                    continue;
                }

                auto inside = field->value;
                if (!is_catalog)
                {
                    const auto kind = take(inside, tag_oid);
                    is_catalog = kind && (same(kind->value, oid_catalog_members) || same(kind->value, oid_catalog_members_2));
                    continue;
                }

                while (const auto member = take(inside, tag_sequence))
                {
                    auto subject = member->value;
                    const auto identifier = take(subject, tag_octet_string);
                    const auto attributes = take(subject, tag_set);
                    if (const auto digest =
                            identifier ? member_digest(identifier->value, attributes ? attributes->value : bytes{}) : bytes{};
                        !digest.empty())
                    {
                        function(digest);
                    }
                }
                return;
            }
        }

        // The signatures of a file's certificate table (WIN_CERTIFICATE entries of PKCS #7), the ones nested in another
        // one's unauthenticated attributes after it.
        std::vector<signed_data> signatures_of(bytes table)
        {
            constexpr uint16_t revision_2 = 0x0200;
            constexpr uint16_t pkcs_signed_data = 0x0002;
            std::vector<signed_data> signatures{};
            while (table.size() >= 8)
            {
                uint32_t length{};
                uint16_t revision{};
                uint16_t type{};
                std::memcpy(&length, table.data(), sizeof(length));
                std::memcpy(&revision, table.data() + 4, sizeof(revision));
                std::memcpy(&type, table.data() + 6, sizeof(type));
                if (length < 8 || length > table.size())
                {
                    break;
                }

                if (revision == revision_2 && type == pkcs_signed_data)
                {
                    if (auto signature = parse_signed_data(table.subspan(8, length - 8)))
                    {
                        const auto nested = attribute_values(signature->signer.unauthenticated, oid_nested_signature);
                        signatures.push_back(std::move(*signature));
                        for (const auto& value : nested)
                        {
                            if (auto inner = parse_signed_data(value))
                            {
                                signatures.push_back(std::move(*inner));
                            }
                        }
                    }
                }
                table = table.subspan(std::min<size_t>(table.size(), (size_t{length} + 7) & ~size_t{7}));
            }
            return signatures;
        }

        template <typename T>
        T field(const bytes data, const size_t offset)
        {
            T value{};
            if (offset <= data.size() && sizeof(T) <= data.size() - offset)
            {
                std::memcpy(&value, data.data() + offset, sizeof(T));
            }
            return value;
        }

        // Where a PE file has its certificate table, and the parts of the file its Authenticode digest leaves out.
        struct image_layout
        {
            size_t checksum{};
            size_t table_entry{};
            size_t headers_size{};
            size_t table{};
            size_t table_size{};
            std::vector<std::pair<size_t, size_t>> sections{};
        };

        std::optional<image_layout> lay_out(const bytes file)
        {
            const auto headers = size_t{field<uint32_t>(file, 0x3C)};
            if (field<uint16_t>(file, 0) != 0x5A4D || field<uint32_t>(file, headers) != 0x4550)
            {
                return std::nullopt;
            }

            const auto optional_header = headers + 24;
            const auto magic = field<uint16_t>(file, optional_header);
            if (magic != 0x20B && magic != 0x10B)
            {
                return std::nullopt;
            }

            image_layout layout{};
            layout.checksum = optional_header + 64;
            layout.table_entry = optional_header + (magic == 0x20B ? 112 : 96) + 4 * 8;
            layout.headers_size = field<uint32_t>(file, optional_header + 60);
            layout.table = field<uint32_t>(file, layout.table_entry);
            layout.table_size = field<uint32_t>(file, layout.table_entry + 4);
            if (layout.headers_size > file.size() || layout.table_entry + 8 > layout.headers_size || layout.table > file.size() ||
                layout.table_size > file.size() - layout.table)
            {
                return std::nullopt;
            }

            const auto table = optional_header + field<uint16_t>(file, headers + 20);
            for (size_t i = 0; i < field<uint16_t>(file, headers + 6); ++i)
            {
                const auto size = size_t{field<uint32_t>(file, table + i * 40 + 16)};
                const auto start = size_t{field<uint32_t>(file, table + i * 40 + 20)};
                if (size && start < file.size())
                {
                    layout.sections.emplace_back(start, std::min(size, file.size() - start));
                }
            }
            std::ranges::sort(layout.sections);
            return layout;
        }

        // The Authenticode digest of a PE file: the headers without the checksum and the entry of the certificate table,
        // the sections in the order they have in the file, and what follows them up to the certificate table.
        std::vector<uint8_t> image_digest(const bytes file, const image_layout& layout, const mbedtls_md_type_t algorithm)
        {
            const auto* info = mbedtls_md_info_from_type(algorithm);
            mbedtls_md_context_t context{};
            mbedtls_md_init(&context);
            std::vector<uint8_t> digest{};
            if (info && mbedtls_md_setup(&context, info, 0) == 0 && mbedtls_md_starts(&context) == 0)
            {
                const auto add = [&](const size_t start, const size_t end) {
                    if (start < end && end <= file.size())
                    {
                        mbedtls_md_update(&context, file.data() + start, end - start);
                    }
                };
                add(0, layout.checksum);
                add(layout.checksum + 4, layout.table_entry);
                add(layout.table_entry + 8, layout.headers_size);

                auto covered = layout.headers_size;
                for (const auto& [start, size] : layout.sections)
                {
                    add(start, start + size);
                    covered += size;
                }
                const auto end = layout.table_size ? layout.table : file.size();
                add(covered, end);

                digest.resize(mbedtls_md_get_size(info));
                mbedtls_md_finish(&context, digest.data());
            }
            mbedtls_md_free(&context);
            return digest;
        }
    }

    namespace
    {
        // A catalog of the system. It is read again and verified when a digest is first found in it, and kept from
        // then on, because what was verified points into it.
        struct catalog
        {
            std::u16string name{};
            std::vector<std::byte> contents{};
            std::optional<verification> signature{};
        };

        // A digest a catalog lists. They are kept in the order they are searched in: by size, then by value.
        struct catalog_member
        {
            uint32_t size{};
            std::array<uint8_t, sha256_size> digest{};
            uint32_t catalog{};

            auto operator<=>(const catalog_member&) const = default;
        };
    }

    struct driver_manager::impl::integrity_state
    {
        std::optional<certificate_list> roots{};
        std::optional<std::vector<catalog>> catalogs{};
        std::vector<catalog_member> members{};
    };

    namespace
    {
        driver_manager::impl::integrity_state& integrity(driver_manager::impl& k)
        {
            if (!k.integrity)
            {
                k.integrity = std::make_shared<driver_manager::impl::integrity_state>();
            }
            return *k.integrity;
        }

        // The certificates of the machine's root stores: each is the property 0x20 of the Blob of its key in the
        // registry, a list of properties as identifier, a reserved number, a size and the data.
        const certificate_list& root_certificates(driver_manager::impl& k)
        {
            auto& state = integrity(k);
            if (state.roots)
            {
                return *state.roots;
            }

            constexpr uint32_t certificate_property = 0x20;
            auto& roots = state.roots.emplace();
            auto& registry = k.win_emu.registry;
            for (const std::string_view store : {"ROOT", "AuthRoot"})
            {
                const std::filesystem::path path =
                    R"(\Registry\Machine\Software\Microsoft\SystemCertificates\)" + std::string(store) + R"(\Certificates)";
                const auto key = registry.get_key(utils::path_key{path});
                for (size_t i = 0; key && i < registry.get_sub_key_count(*key); ++i)
                {
                    const auto name = registry.get_sub_key_name(*key, i);
                    const auto entry = name ? registry.get_key(utils::path_key{path / std::string(*name)}) : std::nullopt;
                    const auto blob = entry ? registry.get_value(*entry, "Blob") : std::nullopt;
                    if (!blob)
                    {
                        continue;
                    }

                    const bytes properties{reinterpret_cast<const uint8_t*>(blob->data.data()), blob->data.size()};
                    for (size_t offset = 0; offset + 12 <= properties.size();)
                    {
                        const auto size = size_t{field<uint32_t>(properties, offset + 8)};
                        if (size > properties.size() - offset - 12)
                        {
                            break;
                        }
                        if (field<uint32_t>(properties, offset) == certificate_property)
                        {
                            add_certificate(roots, properties.subspan(offset + 12, size));
                        }
                        offset += 12 + size;
                    }
                }
            }
            k.log().info("Code integrity: %zu certificates in the machine's root stores\n", roots.size());
            return roots;
        }

        // The common name of a certificate's subject or issuer, as text inside the certificate.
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

        uint64_t system_time(driver_manager::impl& k)
        {
            // KUSER_SHARED_DATA.SystemTime
            return k.read<uint64_t>(kernel::kuser_shared_data + 0x14);
        }

        // The signature of a certificate table that signs with an algorithm, or the first when any will do.
        verification verify_table(driver_manager::impl& k, const bytes table, const mbedtls_md_type_t wanted)
        {
            verification result{};
            for (const auto& signature : signatures_of(table))
            {
                const auto file = parse_indirect_data(signature.content);
                if (file && (wanted == MBEDTLS_MD_NONE || file->algorithm == wanted))
                {
                    verify_signature(result, signature, root_certificates(k), system_time(k));
                    break;
                }
            }
            return result;
        }

        // Where CI.dll loads the catalogs of the system from, every file there that is named *.cat.
        windows_path catalog_directory(driver_manager::impl& k)
        {
            return k.win_emu.version.get_system_root() / std::string("System32") / std::string("CatRoot") /
                   std::string("{F750E6C3-38EE-11D1-85E5-00C04FC295EE}");
        }

        std::optional<signed_data> parse_catalog(const std::vector<std::byte>& contents)
        {
            auto parsed = parse_signed_data({reinterpret_cast<const uint8_t*>(contents.data()), contents.size()});
            return parsed && same(parsed->content_type, oid_trust_list) ? parsed : std::nullopt;
        }

        // The catalogs of the system in the order of their names, and the digests each lists.
        void read_catalogs(driver_manager::impl& k, driver_manager::impl::integrity_state& state)
        {
            auto& catalogs = state.catalogs.emplace();
            const auto directory = catalog_directory(k);
            std::vector<std::u16string> names{};
            for (const auto& entry : k.win_emu.file_sys.list_directory(directory))
            {
                if (!entry.is_directory &&
                    utils::string::ends_with_ignore_case(std::u16string_view{entry.name}, std::u16string_view{u".cat"}))
                {
                    names.push_back(entry.name);
                }
            }
            std::ranges::sort(names, {}, [](const std::u16string& name) { return utils::string::to_lower(name); });

            for (auto& name : names)
            {
                std::vector<std::byte> contents{};
                const auto parsed = k.win_emu.file_sys.read_file(directory / name, &contents) ? parse_catalog(contents) : std::nullopt;
                if (!parsed)
                {
                    continue;
                }

                const auto index = static_cast<uint32_t>(catalogs.size());
                for_each_member(parsed->content, [&](const bytes digest) {
                    catalog_member member{.size = static_cast<uint32_t>(digest.size()), .catalog = index};
                    std::ranges::copy(digest, member.digest.begin());
                    state.members.push_back(member);
                });
                catalogs.push_back(catalog{.name = std::move(name)});
            }
            std::ranges::sort(state.members);
            k.log().info("Code integrity: %zu catalogs list %zu digests\n", catalogs.size(), state.members.size());
        }

        void verify_catalog(driver_manager::impl& k, catalog& entry)
        {
            auto& result = entry.signature.emplace();
            const auto parsed = k.win_emu.file_sys.read_file(catalog_directory(k) / entry.name, &entry.contents)
                                    ? parse_catalog(entry.contents)
                                    : std::nullopt;
            if (parsed)
            {
                verify_signed_data(result, *parsed, root_certificates(k), system_time(k));
            }
        }

        // The first catalog with a valid signature that lists a digest.
        const catalog* find_in_catalogs(driver_manager::impl& k, const bytes digest)
        {
            auto& state = integrity(k);
            if (!is_catalog_digest(digest))
            {
                return nullptr;
            }
            if (!state.catalogs)
            {
                read_catalogs(k, state);
            }

            catalog_member wanted{.size = static_cast<uint32_t>(digest.size())};
            std::ranges::copy(digest, wanted.digest.begin());
            for (auto member = std::ranges::lower_bound(state.members, wanted);
                 member != state.members.end() && member->size == wanted.size && member->digest == wanted.digest; ++member)
            {
                auto& entry = state.catalogs->at(member->catalog);
                if (!entry.signature)
                {
                    verify_catalog(k, entry);
                }
                if (entry.signature->status == status_success)
                {
                    return &entry;
                }
            }
            return nullptr;
        }

        // Whether a file is signed, by the signature it carries - the digest that signs is the file's - or else by a
        // catalog that lists its digest.
        struct file_verification
        {
            verification embedded{};
            const catalog* listed{};
            mbedtls_md_type_t algorithm{MBEDTLS_MD_NONE};
            std::vector<uint8_t> digest{};
            ntstatus status{status_invalid_image_hash};

            const verification& signature() const
            {
                return this->listed ? *this->listed->signature : this->embedded;
            }
        };

        file_verification verify_file(driver_manager::impl& k, const bytes image)
        {
            file_verification result{};
            const auto layout = lay_out(image);
            if (!layout)
            {
                return result;
            }

            if (layout->table_size)
            {
                result.embedded = verify_table(k, image.subspan(layout->table, layout->table_size), MBEDTLS_MD_NONE);
                result.status = result.embedded.status;
                if (result.status == status_success)
                {
                    result.algorithm = result.embedded.file.algorithm;
                    result.digest = image_digest(image, *layout, result.algorithm);
                    if (!result.digest.empty() && same(result.embedded.file.digest, result.digest))
                    {
                        return result;
                    }
                    result.status = status_invalid_image_hash;
                }
            }

            for (const auto algorithm : {MBEDTLS_MD_SHA256, MBEDTLS_MD_SHA1})
            {
                auto digest = image_digest(image, *layout, algorithm);
                if (const auto* found = find_in_catalogs(k, digest))
                {
                    result.listed = found;
                    result.algorithm = algorithm;
                    result.digest = std::move(digest);
                    result.status = status_success;
                    break;
                }
            }
            return result;
        }

        // The roots Windows' own files and the drivers Microsoft signs lead to.
        bool is_microsoft_root(const certificate& root)
        {
            const auto name = common_name(root.crt.subject);
            const std::string_view text{reinterpret_cast<const char*>(name.data()), name.size()};
            return root.self_signed() && (text.starts_with("Microsoft Root Certificate Authority") || text == "Microsoft Root Authority" ||
                                          text.starts_with("Microsoft ECC Product Root Certificate Authority"));
        }
    }

    // SystemCodeIntegrityCertificateInformation, which is SeValidateFileAsImageType on a file that is open for reading
    // alone: whether the file is validly signed as a driver (0), a platform file (1) or a file of dynamic code (2). Here a
    // file is any of them when its signature, or that of the catalog that lists it, leads to one of Microsoft's roots.
    uint32_t driver_manager::validate_image_file(const uint64_t file_handle, const uint32_t type)
    {
        // FILE_WRITE_DATA, FILE_APPEND_DATA, GENERIC_ALL and GENERIC_WRITE
        constexpr uint32_t write_access = 0x2 | 0x4 | 0x10000000 | 0x40000000;
        constexpr auto status_sharing_violation = static_cast<ntstatus>(0xC0000043);
        auto& k = *this->impl_;
        const auto answer = [](const ntstatus status) { return static_cast<uint32_t>(status); };
        if (type > 2)
        {
            return answer(kernel::status_invalid_parameter);
        }

        handle value{};
        value.bits = file_handle;
        const auto* file = k.win_emu.process.files.get(value);
        if (!file)
        {
            return answer(kernel::status_invalid_handle);
        }
        if ((file->access_mask & write_access) != 0)
        {
            return answer(status_sharing_violation);
        }

        std::vector<std::byte> contents{};
        if (!k.win_emu.file_sys.read_file(file->name, &contents))
        {
            return answer(status_invalid_image_hash);
        }
        const auto result = verify_file(k, {reinterpret_cast<const uint8_t*>(contents.data()), contents.size()});
        if (result.status != status_success)
        {
            return answer(result.status);
        }
        return answer(is_microsoft_root(*result.signature().signer.certificates.back()) ? status_success : status_invalid_image_hash);
    }

    namespace kernel
    {
        namespace
        {
            // PolicyInfo, CertChainInfoHeader and CertChainMember, which CI.dll does not document.
            struct policy_layout
            {
                static constexpr uint64_t size_field = 0x0;
                static constexpr uint64_t verification_status = 0x4;
                static constexpr uint64_t chain_info = 0x10;
                static constexpr uint64_t not_before = 0x20;
                static constexpr uint64_t not_after = 0x28;
                static constexpr uint64_t size = 0x30;
            };

            struct chain_layout
            {
                static constexpr uint64_t buffer_size = 0x0;
                static constexpr uint64_t public_keys = 0x8;
                static constexpr uint64_t public_key_count = 0x10;
                static constexpr uint64_t usages = 0x18;
                static constexpr uint64_t usage_count = 0x20;
                static constexpr uint64_t members = 0x28;
                static constexpr uint64_t member_count = 0x30;
                static constexpr uint64_t attributes = 0x38;
                static constexpr uint64_t size = 0x48;

                // An ASN.1 blob: its size, then where it is.
                static constexpr uint64_t blob_size = 0x10;
                static constexpr uint64_t blob_pointer = 0x8;

                static constexpr uint64_t member_digest_algorithm = 0x0;
                static constexpr uint64_t member_digest_size = 0x4;
                static constexpr uint64_t member_digest = 0x8;
                static constexpr uint64_t member_subject = 0x48;
                static constexpr uint64_t member_issuer = 0x58;
                static constexpr uint64_t member_certificate = 0x68;
                static constexpr uint64_t member_size = 0x78;
            };

            constexpr uint64_t largest_table = 0x4000000;

            uint64_t status(const ntstatus value)
            {
                return static_cast<uint32_t>(value);
            }

            std::optional<std::vector<uint8_t>> read_bytes(api_call& c, const uint64_t address, const uint64_t size)
            {
                std::vector<uint8_t> data(static_cast<size_t>(size));
                if (size > largest_table || (size && !c.win_emu.memory.try_read_memory(address, data.data(), data.size())))
                {
                    return std::nullopt;
                }
                return data;
            }

            // The key of a certificate: what its SubjectPublicKeyInfo has in its bit string.
            bytes public_key(const certificate& member)
            {
                bytes info{member.crt.pk_raw.p, member.crt.pk_raw.len};
                const auto sequence = take(info, tag_sequence);
                auto fields = sequence ? sequence->value : bytes{};
                const auto algorithm = take(fields, tag_sequence);
                const auto key = take(fields, 0x03);
                return algorithm && key && !key->value.empty() ? key->value.subspan(1) : bytes{};
            }

            // CertChainInfoHeader in one block of pool: the header, a member for each certificate with the signer's first,
            // their keys, the uses the signer's certificate is for, and behind them the certificates and the signer's
            // authenticated attributes, which all of it points into.
            uint64_t write_chain(api_call& c, const signer_chain& chain)
            {
                auto& k = c.kernel;
                const auto count = chain.certificates.size();
                std::vector<bytes> usages{};
                for (const auto* usage = &chain.certificates.front()->crt.ext_key_usage; usage && usage->buf.p; usage = usage->next)
                {
                    usages.emplace_back(usage->buf.p, usage->buf.len);
                }

                const auto members = chain_layout::size;
                const auto keys = members + count * chain_layout::member_size;
                const auto usage_blobs = keys + count * chain_layout::blob_size;
                auto data = usage_blobs + usages.size() * chain_layout::blob_size;
                std::vector<uint64_t> certificate_offsets{};
                for (const auto* member : chain.certificates)
                {
                    certificate_offsets.push_back(data);
                    data += (member->raw().size() + 7) & ~size_t{7};
                }
                const auto attributes = data;
                const auto total = attributes + chain.attributes.size();

                const auto block = k.allocate(static_cast<size_t>(total));
                const auto write_blob = [&](const uint64_t blob, const uint64_t pointer, const size_t size) {
                    k.write<uint32_t>(blob, static_cast<uint32_t>(size));
                    k.write<uint64_t>(blob + chain_layout::blob_pointer, pointer);
                };
                k.write<uint32_t>(block + chain_layout::buffer_size, static_cast<uint32_t>(total));
                k.write<uint64_t>(block + chain_layout::public_keys, block + keys);
                k.write<uint32_t>(block + chain_layout::public_key_count, static_cast<uint32_t>(count));
                k.write<uint64_t>(block + chain_layout::usages, usages.empty() ? 0 : block + usage_blobs);
                k.write<uint32_t>(block + chain_layout::usage_count, static_cast<uint32_t>(usages.size()));
                k.write<uint64_t>(block + chain_layout::members, block + members);
                k.write<uint32_t>(block + chain_layout::member_count, static_cast<uint32_t>(count));
                if (!chain.attributes.empty())
                {
                    c.win_emu.memory.write_memory(block + attributes, chain.attributes.data(), chain.attributes.size());
                    write_blob(block + chain_layout::attributes, block + attributes, chain.attributes.size());
                }

                for (size_t i = 0; i < count; ++i)
                {
                    const auto& certificate = *chain.certificates.at(i);
                    const auto raw = certificate.raw();
                    const auto copy = block + certificate_offsets.at(i);
                    c.win_emu.memory.write_memory(copy, raw.data(), raw.size());
                    // Where something inside the certificate is in the copy of it.
                    const auto inside = [&](const bytes part) { return copy + static_cast<uint64_t>(part.data() - raw.data()); };

                    auto algorithm = MBEDTLS_MD_NONE;
                    auto key_type = MBEDTLS_PK_NONE;
                    mbedtls_oid_get_sig_alg(&certificate.crt.sig_oid, &algorithm, &key_type);
                    const auto digest = compute_digest(algorithm, {certificate.crt.tbs.p, certificate.crt.tbs.len});
                    const auto member = block + members + i * chain_layout::member_size;
                    k.write<uint32_t>(member + chain_layout::member_digest_algorithm, algorithm_identifier(algorithm));
                    k.write<uint32_t>(member + chain_layout::member_digest_size, static_cast<uint32_t>(digest.size()));
                    c.win_emu.memory.write_memory(member + chain_layout::member_digest, digest.data(), digest.size());

                    const auto write_name = [&](const uint64_t name, const bytes text) {
                        k.write<uint64_t>(name, text.empty() ? 0 : inside(text));
                        k.write<uint16_t>(name + 8, static_cast<uint16_t>(text.size()));
                    };
                    write_name(member + chain_layout::member_subject, common_name(certificate.crt.subject));
                    write_name(member + chain_layout::member_issuer, common_name(certificate.crt.issuer));
                    write_blob(member + chain_layout::member_certificate, copy, raw.size());

                    const auto key = public_key(certificate);
                    write_blob(block + keys + i * chain_layout::blob_size, key.empty() ? 0 : inside(key), key.size());
                }

                const auto signer_copy = block + certificate_offsets.front();
                const auto signer_raw = chain.certificates.front()->raw();
                for (size_t i = 0; i < usages.size(); ++i)
                {
                    write_blob(block + usage_blobs + i * chain_layout::blob_size,
                               signer_copy + static_cast<uint64_t>(usages.at(i).data() - signer_raw.data()), usages.at(i).size());
                }
                return block;
            }

            void write_policy(api_call& c, const uint64_t policy, const signer_chain& chain, const ntstatus result)
            {
                auto& k = c.kernel;
                if (!policy)
                {
                    return;
                }

                const std::array<std::byte, policy_layout::size> zeros{};
                c.win_emu.memory.write_memory(policy, zeros.data(), zeros.size());
                if (chain.certificates.empty())
                {
                    return;
                }
                k.write<uint32_t>(policy + policy_layout::size_field, static_cast<uint32_t>(policy_layout::size));
                k.write<uint32_t>(policy + policy_layout::verification_status, static_cast<uint32_t>(result));
                k.write<uint64_t>(policy + policy_layout::chain_info, write_chain(c, chain));
                k.write<uint64_t>(policy + policy_layout::not_before, file_time(chain.certificates.front()->crt.valid_from));
                k.write<uint64_t>(policy + policy_layout::not_after, file_time(chain.certificates.front()->crt.valid_to));
            }

            void write_results(api_call& c, const verification& result, const uint64_t signer_policy, const uint64_t time,
                               const uint64_t stamper_policy)
            {
                write_policy(c, signer_policy, result.signer, result.status);
                write_policy(c, stamper_policy, result.time_stamper, status_success);
                if (time)
                {
                    c.kernel.write<uint64_t>(time, result.signing_time);
                }
            }

            mbedtls_md_type_t digest_algorithm(const uint32_t identifier)
            {
                for (const auto algorithm : {MBEDTLS_MD_MD5, MBEDTLS_MD_SHA1, MBEDTLS_MD_SHA256, MBEDTLS_MD_SHA384, MBEDTLS_MD_SHA512})
                {
                    if (algorithm_identifier(algorithm) == identifier)
                    {
                        return algorithm;
                    }
                }
                return MBEDTLS_MD_NONE;
            }

            // CiCheckSignedFile(Digest, DigestSize, DigestIdentifier, WinCertificate, SizeOfSecurityDirectory,
            // PolicyInfoForSigner, SigningTime, PolicyInfoForTimestampingAuthority): the signature is verified first, and
            // then the digest it signs has to be the one the caller computed.
            uint64_t ci_check_signed_file(api_call& c)
            {
                const auto digest = read_bytes(c, c.arg(0), static_cast<uint32_t>(c.arg(1)));
                const auto table = read_bytes(c, c.arg(3), static_cast<uint32_t>(c.arg(4)));
                const auto algorithm = digest_algorithm(static_cast<uint32_t>(c.arg(2)));
                if (!digest || !table)
                {
                    return status(status_invalid_parameter);
                }

                const auto result = verify_table(c.kernel, *table, algorithm == MBEDTLS_MD_NONE ? MBEDTLS_MD_SHA256 : algorithm);
                write_results(c, result, c.arg(5), c.arg(6), c.arg(7));
                if (result.status != status_success)
                {
                    return status(result.status);
                }
                return status(result.file.algorithm == algorithm && same(result.file.digest, *digest) ? status_success
                                                                                                      : status_invalid_image_hash);
            }

            // CiFreePolicyInfo(PolicyInfo): frees what a PolicyInfo that was filled points to, and empties it.
            uint64_t ci_free_policy_info(api_call& c)
            {
                auto& k = c.kernel;
                const auto policy = c.arg(0);
                if (!policy || !k.read<uint32_t>(policy + policy_layout::size_field))
                {
                    return policy;
                }

                if (const auto chain = k.read<uint64_t>(policy + policy_layout::chain_info); k.pool_blocks.contains(chain))
                {
                    k.free(chain);
                }
                const std::array<std::byte, policy_layout::size> zeros{};
                c.win_emu.memory.write_memory(policy, zeros.data(), zeros.size());
                return policy;
            }

            // CiVerifyHashInCatalog(Digest, DigestSize, DigestIdentifier, AttachToSystemProcess, Restriction, CatalogKinds,
            // PolicyInfoForSigner, CatalogName, SigningTime, PolicyInfoForTimestampingAuthority): a digest of SHA-1 or of
            // SHA-256, whose size the algorithm tells and not the caller, is looked up in the catalogs. Windows searches
            // those of the kinds the mask names; here the kinds are not told apart, and a mask that names none finds
            // nothing. What is told of the catalog that lists the digest is told of its signature, and the name of its
            // file is a copy the caller frees (RtlFreeUnicodeString).
            uint64_t ci_verify_hash_in_catalog(api_call& c)
            {
                constexpr uint32_t weakest_algorithm = 0x8004;
                auto& k = c.kernel;
                const auto identifier = static_cast<uint32_t>(c.arg(2));
                if (identifier < weakest_algorithm)
                {
                    return status(status_invalid_image_hash);
                }
                if (c.arg(8))
                {
                    k.write<uint64_t>(c.arg(8), 0);
                }

                const auto algorithm = digest_algorithm(identifier);
                if ((algorithm != MBEDTLS_MD_SHA1 && algorithm != MBEDTLS_MD_SHA256) || static_cast<uint32_t>(c.arg(5)) == 0)
                {
                    return status(status_invalid_image_hash);
                }

                const auto digest = read_bytes(c, c.arg(0), algorithm == MBEDTLS_MD_SHA1 ? sha1_size : sha256_size);
                if (!digest)
                {
                    return status(status_invalid_parameter);
                }

                const auto* found = find_in_catalogs(k, *digest);
                if (!found)
                {
                    return status(status_invalid_image_hash);
                }

                write_results(c, *found->signature, c.arg(6), c.arg(8), c.arg(9));
                if (const auto name = c.arg(7))
                {
                    const auto bytes_of_name = found->name.size() * sizeof(char16_t);
                    const auto buffer = k.allocate(bytes_of_name, false);
                    c.win_emu.memory.write_memory(buffer, found->name.data(), bytes_of_name);
                    k.write<uint16_t>(name + unicode_string_layout::length, static_cast<uint16_t>(bytes_of_name));
                    k.write<uint16_t>(name + unicode_string_layout::maximum_length, static_cast<uint16_t>(bytes_of_name));
                    k.write<uint64_t>(name + unicode_string_layout::buffer, buffer);
                }
                return status(status_success);
            }

            // CiValidateFileObject(FileObject, Flags, Level, PolicyInfoForSigner, PolicyInfoForTimestampingAuthority,
            // SigningTime, DigestBuffer, DigestSize, DigestIdentifier): the file's own signature, with the digest of the
            // file computed here by the algorithm the signature names, or else the catalog that lists the file's digest.
            uint64_t ci_validate_file_object(api_call& c)
            {
                auto& k = c.kernel;
                const auto record = k.file_objects.find(c.arg(0));
                const auto* file = record == k.file_objects.end() ? nullptr : record->second.opened.get();
                std::vector<std::byte> contents{};
                if (!file || !c.win_emu.file_sys.read_file(file->name, &contents))
                {
                    return status(status_invalid_parameter);
                }

                const auto result = verify_file(k, {reinterpret_cast<const uint8_t*>(contents.data()), contents.size()});
                write_results(c, result.signature(), c.arg(3), c.arg(5), c.arg(4));
                if (result.digest.empty())
                {
                    return status(result.status);
                }

                if (c.arg(6) && c.arg(7))
                {
                    if (k.read<uint32_t>(c.arg(7)) < result.digest.size())
                    {
                        return status(status_buffer_too_small);
                    }
                    c.win_emu.memory.write_memory(c.arg(6), result.digest.data(), result.digest.size());
                    k.write<uint32_t>(c.arg(7), static_cast<uint32_t>(result.digest.size()));
                }
                if (c.arg(8))
                {
                    k.write<uint32_t>(c.arg(8), algorithm_identifier(result.algorithm));
                }
                return status(result.status);
            }
        }

        std::vector<api_definition> code_integrity_api_definitions()
        {
            const auto ci = [](const std::string_view name, const api_function function) {
                return api_definition{.module = "CI.dll", .name = name, .function = function};
            };
            return {
                ci("CiCheckSignedFile", ci_check_signed_file),
                ci("CiFreePolicyInfo", ci_free_policy_info),
                ci("CiValidateFileObject", ci_validate_file_object),
                ci("CiVerifyHashInCatalog", ci_verify_hash_in_catalog),
            };
        }
    }
}
