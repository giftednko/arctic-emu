#include "tpm_manufacturer.hpp"

#include "tpm_core.hpp"

#include <string>

namespace sogen::tpm
{
    namespace
    {
        namespace nva = nv_attribute;
        namespace oa = object_attribute;

        constexpr uint16_t signing_curve = curve::nist_p384;
        constexpr uint16_t signing_hash = alg::sha384;

        view characters(const std::string_view text)
        {
            return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
        }

        // --[ The distinguished encoding rules of ASN.1 (X.690) ]-----------------------------------------------------

        namespace der_tag
        {
            constexpr uint8_t boolean = 0x01;
            constexpr uint8_t integer = 0x02;
            constexpr uint8_t bit_string = 0x03;
            constexpr uint8_t octet_string = 0x04;
            constexpr uint8_t null = 0x05;
            constexpr uint8_t object_identifier = 0x06;
            constexpr uint8_t utf8_string = 0x0C;
            constexpr uint8_t generalized_time = 0x18;
            constexpr uint8_t sequence = 0x30;
            constexpr uint8_t set = 0x31;
            constexpr uint8_t context = 0x80;
            constexpr uint8_t constructed = 0x20;
        }

        bytes der(const uint8_t tag, const std::initializer_list<view> parts)
        {
            constexpr size_t longest_short = 0x7F;

            const auto content = join(parts);
            writer out{};

            out.put(tag);

            if (content.size() <= longest_short)
            {
                out.put(static_cast<uint8_t>(content.size()));
            }
            else
            {
                constexpr uint8_t two_bytes = 0x82;

                out.put(two_bytes).put(static_cast<uint16_t>(content.size()));
            }

            out.put_bytes(content);

            return out.data();
        }

        bytes sequence(const std::initializer_list<view> parts)
        {
            return der(der_tag::sequence, parts);
        }

        bytes identifier(const std::initializer_list<uint32_t> arcs)
        {
            bytes encoded{};
            uint32_t first{};
            size_t position{};

            for (const auto arc : arcs)
            {
                ++position;

                if (position == 1)
                {
                    first = arc * 40;
                    continue;
                }

                const auto value = position == 2 ? first + arc : arc;

                for (auto shift = 28; shift > 0; shift -= 7)
                {
                    if ((value >> shift) != 0)
                    {
                        encoded.push_back(static_cast<uint8_t>(0x80 | ((value >> shift) & 0x7F)));
                    }
                }

                encoded.push_back(static_cast<uint8_t>(value & 0x7F));
            }

            return der(der_tag::object_identifier, {encoded});
        }

        // A number without a sign, with as few bytes as it needs.
        bytes integer(view value)
        {
            while (value.size() > 1 && value.front() == 0)
            {
                value = value.subspan(1);
            }

            constexpr uint8_t sign = 0x80;
            const bytes padding((value.front() & sign) != 0 ? 1 : 0);

            return der(der_tag::integer, {padding, value});
        }

        bytes bit_string(const view content, const uint8_t unused = 0)
        {
            return der(der_tag::bit_string, {numbers(unused), content});
        }

        bytes utf8(const std::string_view text)
        {
            return der(der_tag::utf8_string, {characters(text)});
        }

        // --[ Certificates (RFC 5280) ]-------------------------------------------------------------------------------

        // The part of a distinguished name with one attribute.
        bytes name_part(const std::initializer_list<uint32_t> attribute, const std::string_view value)
        {
            return der(der_tag::set, {sequence({identifier(attribute), utf8(value)})});
        }

        bytes extension(const std::initializer_list<uint32_t> id, const bool critical, const view value)
        {
            const auto marked = critical ? der(der_tag::boolean, {numbers(uint8_t{0xFF})}) : bytes{};
            return sequence({identifier(id), marked, der(der_tag::octet_string, {value})});
        }

        // A bit of the extension that says what the key is for, counted from the highest one of its first byte.
        bytes key_usage(const uint8_t bits, const uint8_t unused)
        {
            return extension({2, 5, 29, 15}, true, bit_string(numbers(bits), unused));
        }

        bytes signature_algorithm()
        {
            return sequence({identifier({1, 2, 840, 10045, 4, 3, 3})});
        }

        bytes point_bits(const ecc_point& point)
        {
            constexpr uint8_t uncompressed = 4;
            return join({numbers(uncompressed), point.x, point.y});
        }

        bytes ecc_key_information(const uint16_t curve, const ecc_point& point)
        {
            const auto named = curve == curve::nist_p256 ? identifier({1, 2, 840, 10045, 3, 1, 7})
                                                         : identifier({1, 3, 132, 0, 34});

            return sequence({sequence({identifier({1, 2, 840, 10045, 2, 1}), named}), bit_string(point_bits(point))});
        }

        bytes rsa_key_information(const rsa_public& key)
        {
            const auto algorithm = sequence({identifier({1, 2, 840, 113549, 1, 1, 1}), der(der_tag::null, {})});
            return sequence({algorithm, bit_string(sequence({integer(key.modulus), integer(numbers(key.exponent))}))});
        }

        struct certificate
        {
            bytes subject{};
            bytes key_information{};
            bytes extensions{};
        };

        class authority
        {
          public:
            authority()
                : random_(characters("The manufacturer of the emulator's TPMs")),
                  number_(generate_ecc_private(signing_curve, this->random_)),
                  point_(multiply_generator(signing_curve, this->number_, this->random_).value()),
                  name_(sequence(
                      {name_part({2, 5, 4, 10}, "Arctic"), name_part({2, 5, 4, 3}, "Arctic TPM Endorsement Key CA")}
                  ))
            {
            }

            bytes own_certificate()
            {
                constexpr uint8_t signs_certificates_and_lists = 0x06;

                const auto is_authority = sequence(
                    {der(der_tag::boolean, {numbers(uint8_t{0xFF})}), integer(numbers(uint8_t{0}))}
                );

                return this->sign({
                    .subject = this->name_,
                    .key_information = ecc_key_information(signing_curve, this->point_),
                    .extensions = join({
                        extension({2, 5, 29, 19}, true, is_authority),
                        key_usage(signs_certificates_and_lists, 1),
                        extension({2, 5, 29, 14}, false, der(der_tag::octet_string, {this->key_identifier()})),
                    }),
                });
            }

            bytes certify(const public_area& key)
            {
                constexpr uint8_t encrypts_keys = 0x20;
                constexpr uint8_t agrees_on_keys = 0x08;

                const auto is_rsa = key.type == alg::rsa;
                const auto of_authority = sequence({der(der_tag::context, {this->key_identifier()})});

                return this->sign({
                    .subject = sequence({}),
                    .key_information = is_rsa ? rsa_key_information(key.rsa_key())
                                              : ecc_key_information(key.curve, key.point),
                    .extensions = join({
                        extension({2, 5, 29, 17}, true, tpm_as_subject()),
                        extension({2, 5, 29, 19}, true, sequence({})),
                        extension({2, 5, 29, 9}, false, specification()),
                        extension({2, 5, 29, 35}, false, of_authority),
                        is_rsa ? key_usage(encrypts_keys, 5) : key_usage(agrees_on_keys, 3),
                        extension({2, 5, 29, 37}, false, sequence({identifier({2, 23, 133, 8, 1})})),
                    }),
                });
            }

          private:
            deterministic_random random_;
            bytes number_;
            ecc_point point_;
            bytes name_;

            bytes key_identifier() const
            {
                return digest(alg::sha1, {point_bits(this->point_)});
            }

            // The TPM by its maker, its model and its version (EK Credential Profile, 3.1.2).
            static bytes tpm_as_subject()
            {
                const auto hexadecimal = [](const view data) {
                    constexpr std::string_view digits{"0123456789ABCDEF"};
                    std::string text{"id:"};

                    for (const auto byte : data)
                    {
                        text += digits[byte >> 4];
                        text += digits[byte & 0xF];
                    }

                    return text;
                };

                constexpr uint8_t directory_name = der_tag::context | der_tag::constructed | 4;

                const auto name = sequence({
                    name_part({2, 23, 133, 2, 1}, hexadecimal(characters(manufacturer))),
                    name_part({2, 23, 133, 2, 2}, model),
                    name_part({2, 23, 133, 2, 3}, hexadecimal(numbers(static_cast<uint32_t>(firmware_version >> 32)))),
                });

                return sequence({der(directory_name, {name})});
            }

            static bytes specification()
            {
                const auto version = sequence({
                    utf8("2.0"),
                    integer(numbers(uint8_t{0})),
                    integer(numbers(static_cast<uint8_t>(specification_revision))),
                });

                return sequence({sequence({identifier({2, 23, 133, 2, 16}), der(der_tag::set, {version})})});
            }

            bytes sign(const certificate& wanted)
            {
                constexpr uint8_t version = der_tag::context | der_tag::constructed | 0;
                constexpr uint8_t extensions = der_tag::context | der_tag::constructed | 3;
                constexpr uint8_t third_version = 2;
                constexpr size_t serial_size = 16;

                const auto made_from = digest(alg::sha256, {wanted.key_information});

                // The last date there is says that the certificate has no end (RFC 5280, 4.1.2.5).
                const auto validity = sequence({
                    der(der_tag::generalized_time, {characters("20200101000000Z")}),
                    der(der_tag::generalized_time, {characters("99991231235959Z")}),
                });

                const auto content = sequence({
                    der(version, {integer(numbers(third_version))}),
                    integer(view{made_from}.first(serial_size)),
                    signature_algorithm(),
                    this->name_,
                    validity,
                    wanted.subject,
                    wanted.key_information,
                    der(extensions, {sequence({wanted.extensions})}),
                });

                const auto signature = ecdsa_sign(
                    signing_curve, this->number_, digest(signing_hash, {content}), this->random_
                );

                return sequence(
                    {content, signature_algorithm(), bit_string(sequence({integer(signature.r), integer(signature.s)}))}
                );
            }
        };

        // --[ Endorsement keys ]--------------------------------------------------------------------------------------

        // TPM2_PolicySecret with the endorsement hierarchy (EK Credential Profile, B.6.2).
        constexpr std::array<uint8_t, 32> policy_a_sha256{
            0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
            0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
        };

        // That one, or one that the owner of the hierarchy has written into an index (B.6.5).
        constexpr std::array<uint8_t, 48> policy_b_sha384{
            0xB2, 0x6E, 0x7D, 0x28, 0xD1, 0x1A, 0x50, 0xBC, 0x53, 0xD8, 0x82, 0xBC, 0xF5, 0xFD, 0x3A, 0x1A,
            0x07, 0x41, 0x48, 0xBB, 0x35, 0xD3, 0xB4, 0xE4, 0xCB, 0x1C, 0x0A, 0xD9, 0xBD, 0xE4, 0x19, 0xCA,
            0xCB, 0x47, 0xBA, 0x09, 0x69, 0x96, 0x46, 0x15, 0x0F, 0x9F, 0xC0, 0x00, 0xF3, 0xF8, 0x0E, 0x12,
        };

        constexpr uint32_t storage_attributes = oa::fixed_tpm | oa::fixed_parent | oa::sensitive_data_origin
            | oa::admin_with_policy | oa::restricted | oa::decrypt;

        public_area with_symmetric_key(public_area area, const uint16_t bits)
        {
            area.symmetric = {.algorithm = alg::aes, .key_bits = bits, .mode = alg::cfb};
            return area;
        }

        // The templates L-1, L-2 and H-3 of the profile's annex B.
        public_area rsa_2048_template()
        {
            constexpr uint16_t bits = 2048;

            return with_symmetric_key(
                {
                    .type = alg::rsa,
                    .name_algorithm = alg::sha256,
                    .attributes = storage_attributes,
                    .policy = {policy_a_sha256.begin(), policy_a_sha256.end()},
                    .key_bits = bits,
                    .unique = bytes(bits / 8),
                },
                128
            );
        }

        public_area ecc_p256_template()
        {
            const bytes zeros(ecc_number_size(curve::nist_p256));

            return with_symmetric_key(
                {
                    .type = alg::ecc,
                    .name_algorithm = alg::sha256,
                    .attributes = storage_attributes,
                    .policy = {policy_a_sha256.begin(), policy_a_sha256.end()},
                    .curve = curve::nist_p256,
                    .point = {.x = zeros, .y = zeros},
                },
                128
            );
        }

        public_area ecc_p384_template()
        {
            return with_symmetric_key(
                {
                    .type = alg::ecc,
                    .name_algorithm = alg::sha384,
                    .attributes = storage_attributes | oa::user_with_auth,
                    .policy = {policy_b_sha384.begin(), policy_b_sha384.end()},
                    .curve = curve::nist_p384,
                },
                256
            );
        }

        reader successful(const bytes& response)
        {
            reader in{response};
            in.take(sizeof(uint16_t) + sizeof(uint32_t));
            require(in.get<uint32_t>() == rc::success, rc::failure);

            return in;
        }

        void start(core& tpm)
        {
            constexpr auto size = static_cast<uint32_t>(header_size + sizeof(uint16_t));

            tpm.power_on();
            successful(tpm.execute(numbers(tag::no_sessions, size, cc::startup, startup_clear), 0));
        }

        public_area make_endorsement_key(core& tpm, const public_area& wanted)
        {
            constexpr uint16_t nothing = 0;
            constexpr uint8_t no_attributes = 0;

            const auto without_password = numbers(rh::password, nothing, no_attributes, nothing);
            writer out{};

            out.put(rh::endorsement).put(static_cast<uint32_t>(without_password.size())).put_bytes(without_password);
            out.put_sized(numbers(nothing, nothing)).put_sized(wanted.marshalled()).put(nothing).put(uint32_t{0});

            const auto size = static_cast<uint32_t>(header_size + out.size());
            const auto response = tpm.execute(join({numbers(tag::sessions, size, cc::create_primary), out.data()}), 0);

            auto in = successful(response);
            in.take(sizeof(uint32_t) + sizeof(uint32_t));

            return read_sized(in, [](reader& inner) { return read_public(inner); });
        }

        nv_index certificate_at(const uint32_t handle, bytes content)
        {
            constexpr auto attributes = nva::pp_write | nva::write_define | nva::pp_read | nva::owner_read
                | nva::auth_read | nva::no_da | nva::written | nva::platform_create;

            return {
                .area =
                    {
                        .index = handle,
                        .name_algorithm = alg::sha256,
                        .attributes = attributes,
                        .size = static_cast<uint16_t>(content.size()),
                    },
                .data = std::move(content),
            };
        }
    }

    persistent_state manufacture(const view seed)
    {
        core tpm{seed};
        auto made = tpm.kept;

        start(tpm);

        authority signer{};

        for (const auto& [handle, wanted] : {
                 std::pair{certificate_index::rsa_2048, rsa_2048_template()},
                 std::pair{certificate_index::ecc_p256, ecc_p256_template()},
                 std::pair{certificate_index::ecc_p384, ecc_p384_template()},
             })
        {
            made.indexes[handle] = certificate_at(handle, signer.certify(make_endorsement_key(tpm, wanted)));
        }

        return made;
    }

    bytes manufacturer_certificate()
    {
        return authority{}.own_certificate();
    }
}
