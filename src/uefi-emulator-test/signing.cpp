#include "signing.hpp"

#include <mbedtls/asn1write.h>
#include <mbedtls/oid.h>
#include <mbedtls/pem.h>
#include <mbedtls/rsa.h>
#include <mbedtls/x509_crt.h>

#include <algorithm>
#include <array>
#include <stdexcept>

namespace sogen::test
{
    namespace
    {
        constexpr uint8_t tag_integer = 0x02;
        constexpr uint8_t tag_bit_string = 0x03;
        constexpr uint8_t tag_octet_string = 0x04;
        constexpr uint8_t tag_oid = 0x06;
        constexpr uint8_t tag_utc_time = 0x17;
        constexpr uint8_t tag_generalized_time = 0x18;
        constexpr uint8_t tag_sequence = 0x30;
        constexpr uint8_t tag_set = 0x31;
        constexpr uint8_t tag_context = 0x80;
        constexpr uint8_t tag_constructed_context = 0xA0;

        const octets oid_data{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01};
        const octets oid_signed_data{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
        const octets oid_content_type{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03};
        const octets oid_message_digest{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04};
        const octets oid_signing_time{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x05};
        const octets oid_counter_signature{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06};
        const octets oid_time_stamp_info{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04};
        const octets oid_rsa{0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
        const octets oid_indirect_data{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04};
        const octets oid_image_data{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0F};
        const octets oid_time_stamp_token{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01};
        const octets oid_a_policy{0x2A, 0x03, 0x04};

        void must(const int result)
        {
            if (result < 0)
            {
                throw std::runtime_error("mbedtls failed with " + std::to_string(result));
            }
        }

        octets to_octets(const std::string_view text)
        {
            return {text.begin(), text.end()};
        }

        // Numbers from a name, in place of random ones.
        struct number_source
        {
            octets state{};

            static int read(void* source, unsigned char* output, const size_t size)
            {
                auto& state = static_cast<number_source*>(source)->state;

                for (size_t i = 0; i < size; ++i)
                {
                    if (i % 32 == 0)
                    {
                        state = digest_of(MBEDTLS_MD_SHA256, state);
                    }

                    output[i] = state[i % 32];
                }

                return 0;
            }
        };

        octets element(const uint8_t tag, std::initializer_list<octets> parts)
        {
            const auto value = join(parts);
            octets length{};

            for (auto rest = value.size(); rest != 0; rest >>= 8)
            {
                length.insert(length.begin(), static_cast<uint8_t>(rest));
            }

            octets result{tag};

            if (value.size() < 0x80)
            {
                result.push_back(static_cast<uint8_t>(value.size()));
            }
            else
            {
                result.push_back(static_cast<uint8_t>(0x80 | length.size()));
                result.insert(result.end(), length.begin(), length.end());
            }

            result.insert(result.end(), value.begin(), value.end());

            return result;
        }

        octets number(const uint8_t value)
        {
            return element(tag_integer, {{value}});
        }

        octets algorithm(const octets& oid)
        {
            return element(tag_sequence, {element(tag_oid, {oid}), {0x05, 0x00}});
        }

        octets algorithm(const mbedtls_md_type_t digest)
        {
            const char* oid{};
            size_t size{};

            must(mbedtls_oid_get_oid_by_md(digest, &oid, &size));

            return algorithm(to_octets({oid, size}));
        }

        octets attribute(const octets& type, const octets& value)
        {
            return element(tag_sequence, {element(tag_oid, {type}), element(tag_set, {value})});
        }

        std::shared_ptr<mbedtls_pk_context> make_key(const std::string& name)
        {
            const std::shared_ptr<mbedtls_pk_context> key(new mbedtls_pk_context{}, [](mbedtls_pk_context* context) {
                mbedtls_pk_free(context);

                delete context;
            });

            mbedtls_pk_init(key.get());
            must(mbedtls_pk_setup(key.get(), mbedtls_pk_info_from_type(MBEDTLS_PK_RSA)));

            number_source numbers{to_octets(name)};
            must(mbedtls_rsa_gen_key(mbedtls_pk_rsa(*key), &number_source::read, &numbers, 2048, 65537));

            return key;
        }

        octets sign_digest(const identity& signer, const mbedtls_md_type_t algorithm, const octets& digest)
        {
            octets signature(MBEDTLS_PK_SIGNATURE_MAX_SIZE);
            size_t size{};
            number_source numbers{digest};

            must(mbedtls_pk_sign(
                signer.key.get(),
                algorithm,
                digest.data(),
                digest.size(),
                signature.data(),
                signature.size(),
                &size,
                &number_source::read,
                &numbers
            ));

            signature.resize(size);

            return signature;
        }

        // The certificate of a key; without an issuer the key signs it itself.
        void certify(identity& subject, const identity* issuer)
        {
            const auto& signer = issuer ? *issuer : subject;
            const auto subject_name = "CN=" + subject.name + ",O=Tests of the firmware";
            const auto issuer_name = "CN=" + signer.name + ",O=Tests of the firmware";
            auto serial = digest_of(MBEDTLS_MD_SHA256, to_octets(subject.name + " of " + signer.name));

            serial.resize(8);
            serial.front() = (serial.front() & 0x3F) | 0x40;

            mbedtls_x509write_cert certificate{};
            mbedtls_x509write_crt_init(&certificate);
            mbedtls_x509write_crt_set_version(&certificate, MBEDTLS_X509_CRT_VERSION_3);
            mbedtls_x509write_crt_set_md_alg(&certificate, MBEDTLS_MD_SHA256);
            mbedtls_x509write_crt_set_subject_key(&certificate, subject.key.get());
            mbedtls_x509write_crt_set_issuer_key(&certificate, signer.key.get());

            must(mbedtls_x509write_crt_set_subject_name(&certificate, subject_name.c_str()));
            must(mbedtls_x509write_crt_set_issuer_name(&certificate, issuer_name.c_str()));
            must(mbedtls_x509write_crt_set_serial_raw(&certificate, serial.data(), serial.size()));
            must(mbedtls_x509write_crt_set_validity(&certificate, "20200101000000", "20491231235959"));
            must(mbedtls_x509write_crt_set_basic_constraints(&certificate, 1, -1));

            octets buffer(0x1000);
            number_source numbers{serial};

            const auto size = mbedtls_x509write_crt_der(
                &certificate, buffer.data(), buffer.size(), &number_source::read, &numbers
            );

            mbedtls_x509write_crt_free(&certificate);
            must(size);
            subject.certificate.assign(buffer.end() - size, buffer.end());

            mbedtls_x509_crt parsed{};
            mbedtls_x509_crt_init(&parsed);
            must(mbedtls_x509_crt_parse_der(&parsed, subject.certificate.data(), subject.certificate.size()));

            subject.reference = element(
                tag_sequence,
                {{parsed.issuer_raw.p, parsed.issuer_raw.p + parsed.issuer_raw.len}, element(tag_integer, {serial})}
            );

            mbedtls_x509_crt_free(&parsed);
        }

        // The attributes a signature is over: the type of the content and its digest, and for a counter signature the
        // time.
        octets authenticated_attributes(const octets& content_type, const octets& digest, const octets& more)
        {
            return join({
                attribute(oid_content_type, element(tag_oid, {content_type})),
                attribute(oid_message_digest, element(tag_octet_string, {digest})),
                more,
            });
        }

        octets signer_info(
            const identity& signer,
            const octets& data,
            const mbedtls_md_type_t digest,
            const octets& attributes,
            const std::function<octets(const octets&)>& unauthenticated
        )
        {
            const auto to_sign = digest_of(digest, attributes.empty() ? data : element(tag_set, {attributes}));
            const auto signature = sign_digest(signer, digest, to_sign);

            return element(
                tag_sequence,
                {
                    number(1),
                    signer.reference,
                    algorithm(digest),
                    attributes.empty() ? octets{} : element(tag_constructed_context, {attributes}),
                    algorithm(oid_rsa),
                    element(tag_octet_string, {signature}),
                    unauthenticated ? element(tag_constructed_context | 1, {unauthenticated(signature)}) : octets{},
                }
            );
        }
    }

    octets join(const std::initializer_list<octets> parts)
    {
        octets result{};

        for (const auto& part : parts)
        {
            result.insert(result.end(), part.begin(), part.end());
        }

        return result;
    }

    octets digest_of(const mbedtls_md_type_t algorithm, const octets& data)
    {
        const auto* info = mbedtls_md_info_from_type(algorithm);
        octets digest(mbedtls_md_get_size(info));

        must(mbedtls_md(info, data.data(), data.size(), digest.data()));

        return digest;
    }

    identity make_identity(const std::string& name, const identity* issuer)
    {
        identity result{.name = name, .key = make_key(name)};
        certify(result, issuer);

        return result;
    }

    identity make_certificate(const std::string& name, const identity& owner, const identity& issuer)
    {
        identity result{.name = name, .key = owner.key};
        certify(result, &issuer);

        return result;
    }

    octets signed_part(const identity& subject)
    {
        mbedtls_x509_crt parsed{};
        mbedtls_x509_crt_init(&parsed);
        must(mbedtls_x509_crt_parse_der(&parsed, subject.certificate.data(), subject.certificate.size()));

        octets part{parsed.tbs.p, parsed.tbs.p + parsed.tbs.len};

        mbedtls_x509_crt_free(&parsed);

        return part;
    }

    std::string to_pem(const identity& subject)
    {
        std::array<unsigned char, 0x2000> text{};
        size_t size{};

        must(mbedtls_pem_write_buffer(
            "-----BEGIN CERTIFICATE-----\n",
            "-----END CERTIFICATE-----\n",
            subject.certificate.data(),
            subject.certificate.size(),
            text.data(),
            text.size(),
            &size
        ));

        return reinterpret_cast<const char*>(text.data());
    }

    octets sign(const identity& signer, const octets& data, const signature_form& form)
    {
        const auto content_type = form.content_type.empty() ? oid_data : form.content_type;

        const auto content = form.content_tag != 0
            ? element(tag_constructed_context, {element(form.content_tag, {data})})
            : octets{};

        auto certificates = signer.certificate;

        for (const auto& certificate : form.certificates)
        {
            certificates.insert(certificates.end(), certificate.begin(), certificate.end());
        }

        const auto attributes = form.attributes
            ? authenticated_attributes(content_type, digest_of(form.digest, data), {})
            : octets{};

        const auto signed_data = element(
            tag_sequence,
            {
                number(content_type == oid_time_stamp_info ? 3 : 1),
                element(tag_set, {algorithm(form.digest)}),
                element(tag_sequence, {element(tag_oid, {content_type}), content}),
                element(tag_constructed_context, {certificates}),
                element(tag_set, {signer_info(signer, data, form.digest, attributes, form.unauthenticated)}),
            }
        );

        if (!form.content_info)
        {
            return signed_data;
        }

        return element(
            tag_sequence, {element(tag_oid, {oid_signed_data}), element(tag_constructed_context, {signed_data})}
        );
    }

    octets sign_digest_of_image(const identity& signer, const octets& digest, signature_form form)
    {
        // SpcIndirectDataContent: SpcPeImageData, with no flags and an empty name for the file, and the digest.
        const auto file = element(
            tag_constructed_context, {element(tag_constructed_context | 2, {element(tag_context, {})})}
        );

        const auto image = element(
            tag_sequence,
            {element(tag_oid, {oid_image_data}), element(tag_sequence, {element(tag_bit_string, {{0x00}}), file})}
        );

        const auto algorithm_of_digest = digest.size() == 64 ? MBEDTLS_MD_SHA512
            : digest.size() == 48                            ? MBEDTLS_MD_SHA384
            : digest.size() == 32                            ? MBEDTLS_MD_SHA256
                                                             : MBEDTLS_MD_SHA1;

        const auto content = join(
            {image, element(tag_sequence, {algorithm(algorithm_of_digest), element(tag_octet_string, {digest})})}
        );

        form.content_type = oid_indirect_data;
        form.content_tag = tag_sequence;
        form.attributes = true;
        form.content_info = true;

        return sign(signer, content, form);
    }

    octets time_stamp_token(const identity& stamper, const octets& signature, const std::string_view time)
    {
        const auto imprint = element(
            tag_sequence,
            {algorithm(MBEDTLS_MD_SHA256), element(tag_octet_string, {digest_of(MBEDTLS_MD_SHA256, signature)})}
        );

        const auto info = element(
            tag_sequence,
            {
                number(1),
                element(tag_oid, {oid_a_policy}),
                imprint,
                number(1),
                element(tag_generalized_time, {to_octets(time), {'Z'}}),
            }
        );

        const auto token = sign(
            stamper,
            info,
            {
                .content_type = oid_time_stamp_info,
                .content_tag = tag_octet_string,
                .attributes = true,
                .content_info = true,
            }
        );

        return attribute(oid_time_stamp_token, token);
    }

    octets counter_signature(const identity& stamper, const octets& signature, const std::string_view time)
    {
        const auto signing_time = attribute(
            oid_signing_time, element(tag_utc_time, {to_octets(time.substr(2)), {'Z'}})
        );

        const auto attributes = authenticated_attributes(
            oid_data, digest_of(MBEDTLS_MD_SHA256, signature), signing_time
        );

        return attribute(oid_counter_signature, signer_info(stamper, signature, MBEDTLS_MD_SHA256, attributes, {}));
    }
}
