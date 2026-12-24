#include "kernel_internal.hpp"

#include <mbedtls/bignum.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/md.h>
#include <mbedtls/rsa.h>

// cng.sys for drivers: the hash providers, with and without a key, and the RSA and ECDSA public keys that verify
// signatures. A handle is a block of pool, as on Windows, and what it stands for is kept here. The lengths of the
// hash objects and the statuses are the ones Windows 11 24H2 answers with.
namespace sogen
{
    namespace
    {
        enum class algorithm_kind : uint8_t
        {
            hash,
            rsa,
            ecdsa,
            random,
        };

        struct algorithm_description
        {
            std::u16string_view name{};
            algorithm_kind kind{};
            mbedtls_md_type_t digest{MBEDTLS_MD_NONE};

            // BCRYPT_OBJECT_LENGTH of a hash, and of a hash with a key.
            uint32_t object_length{};
            uint32_t keyed_object_length{};
            mbedtls_ecp_group_id curve{MBEDTLS_ECP_DP_NONE};

            // BCRYPT_ECCKEY_BLOB.dwMagic of a public key of the curve.
            uint32_t key_magic{};
        };

        constexpr std::array<algorithm_description, 11> algorithms{
            {
                {
                    .name = u"MD5",
                    .kind = algorithm_kind::hash,
                    .digest = MBEDTLS_MD_MD5,
                    .object_length = 310,
                    .keyed_object_length = 374,
                },
                {
                    .name = u"SHA1",
                    .kind = algorithm_kind::hash,
                    .digest = MBEDTLS_MD_SHA1,
                    .object_length = 326,
                    .keyed_object_length = 422,
                },
                {
                    .name = u"SHA256",
                    .kind = algorithm_kind::hash,
                    .digest = MBEDTLS_MD_SHA256,
                    .object_length = 326,
                    .keyed_object_length = 422,
                },
                {
                    .name = u"SHA384",
                    .kind = algorithm_kind::hash,
                    .digest = MBEDTLS_MD_SHA384,
                    .object_length = 422,
                    .keyed_object_length = 582,
                },
                {
                    .name = u"SHA512",
                    .kind = algorithm_kind::hash,
                    .digest = MBEDTLS_MD_SHA512,
                    .object_length = 422,
                    .keyed_object_length = 582,
                },
                {.name = u"RSA", .kind = algorithm_kind::rsa},
                {.name = u"RSA_SIGN", .kind = algorithm_kind::rsa},
                {
                    .name = u"ECDSA_P256",
                    .kind = algorithm_kind::ecdsa,
                    .curve = MBEDTLS_ECP_DP_SECP256R1,
                    .key_magic = 0x31534345,
                },
                {
                    .name = u"ECDSA_P384",
                    .kind = algorithm_kind::ecdsa,
                    .curve = MBEDTLS_ECP_DP_SECP384R1,
                    .key_magic = 0x33534345,
                },
                {
                    .name = u"ECDSA_P521",
                    .kind = algorithm_kind::ecdsa,
                    .curve = MBEDTLS_ECP_DP_SECP521R1,
                    .key_magic = 0x35534345,
                },
                {.name = u"RNG", .kind = algorithm_kind::random},
            },
        };

        const algorithm_description* find_algorithm(const std::u16string_view name)
        {
            const auto entry = std::ranges::find(algorithms, name, &algorithm_description::name);
            return entry == algorithms.end() ? nullptr : &*entry;
        }
    }

    struct driver_manager::impl::crypto_objects
    {
        struct provider
        {
            const algorithm_description* algorithm{};
            bool keyed{};
            bool reusable{};
        };

        struct hash
        {
            const algorithm_description* algorithm{};
            mbedtls_md_context_t context{};
            std::vector<uint8_t> secret{};
            bool keyed{};
            bool reusable{};
            bool finished{};

            hash()
            {
                mbedtls_md_init(&this->context);
            }

            ~hash()
            {
                mbedtls_md_free(&this->context);
            }

            hash(const hash&) = delete;
            hash& operator=(const hash&) = delete;
            hash(hash&&) = delete;
            hash& operator=(hash&&) = delete;

            uint32_t digest_size() const
            {
                return mbedtls_md_get_size(mbedtls_md_info_from_type(this->algorithm->digest));
            }

            bool start()
            {
                this->finished = false;

                return (this->keyed ? mbedtls_md_hmac_starts(&this->context, this->secret.data(), this->secret.size())
                                    : mbedtls_md_starts(&this->context))
                    == 0;
            }
        };

        struct key
        {
            const algorithm_description* algorithm{};
            mbedtls_rsa_context rsa{};
            mbedtls_ecp_group group{};
            mbedtls_ecp_point point{};

            key()
            {
                mbedtls_rsa_init(&this->rsa);
                mbedtls_ecp_group_init(&this->group);
                mbedtls_ecp_point_init(&this->point);
            }

            ~key()
            {
                mbedtls_rsa_free(&this->rsa);
                mbedtls_ecp_group_free(&this->group);
                mbedtls_ecp_point_free(&this->point);
            }

            key(const key&) = delete;
            key& operator=(const key&) = delete;
            key(key&&) = delete;
            key& operator=(key&&) = delete;

            // The size of the modulus, or of a coordinate of the curve.
            uint32_t size() const
            {
                return static_cast<uint32_t>(
                    this->algorithm->kind == algorithm_kind::rsa ? mbedtls_rsa_get_len(&this->rsa)
                                                                 : (this->group.pbits + 7) / 8
                );
            }

            uint32_t bits() const
            {
                return static_cast<uint32_t>(
                    this->algorithm->kind == algorithm_kind::rsa ? mbedtls_rsa_get_len(&this->rsa) * 8
                                                                 : this->group.pbits
                );
            }
        };

        std::unordered_map<uint64_t, provider> providers{};
        std::unordered_map<uint64_t, std::unique_ptr<hash>> hashes{};
        std::unordered_map<uint64_t, std::unique_ptr<key>> keys{};
        std::set<std::u16string> reported_algorithms{};
        uint64_t random_state{};
    };

    namespace kernel
    {
        namespace
        {
            using crypto_objects = driver_manager::impl::crypto_objects;

            constexpr ntstatus status_invalid_signature = static_cast<ntstatus>(0xC000A000);

            // NTE_BAD_DATA, which is what a key blob that does not hold a key is answered with.
            constexpr ntstatus bad_data = static_cast<ntstatus>(0x80090005);
            constexpr size_t handle_size = 0x20;
            constexpr uint64_t largest_input = 0x10000000;

            constexpr uint32_t flag_hash_with_key = 0x8;
            constexpr uint32_t flag_reusable_hash = 0x20;

            uint64_t status(const ntstatus value)
            {
                return static_cast<uint32_t>(value);
            }

            crypto_objects& objects_of(api_call& c)
            {
                if (!c.kernel.crypto)
                {
                    c.kernel.crypto = std::make_shared<crypto_objects>();
                }

                return *c.kernel.crypto;
            }

            std::u16string read_name(api_call& c, const uint64_t address)
            {
                std::u16string name{};

                for (size_t i = 0; address && i < 0x100; ++i)
                {
                    char16_t character{};

                    if (!c.win_emu.memory.try_read_memory(address + i * 2, &character, sizeof(character)) || !character)
                    {
                        break;
                    }

                    name.push_back(character);
                }

                return name;
            }

            std::optional<std::vector<uint8_t>> read_bytes(api_call& c, const uint64_t address, const uint64_t size)
            {
                if (size > largest_input)
                {
                    return std::nullopt;
                }

                std::vector<uint8_t> bytes(static_cast<size_t>(size));

                if (size && !c.win_emu.memory.try_read_memory(address, bytes.data(), bytes.size()))
                {
                    return std::nullopt;
                }

                return bytes;
            }

            // (phAlgorithm, pszAlgId, pszImplementation, dwFlags)
            uint64_t bcrypt_open_algorithm_provider(api_call& c)
            {
                constexpr uint32_t flag_dispatch = 0x1;

                auto& k = c.kernel;
                auto& objects = objects_of(c);
                const auto name = read_name(c, c.arg(1));
                const auto flags = static_cast<uint32_t>(c.arg(3));
                const auto* algorithm = find_algorithm(name);

                if (!algorithm)
                {
                    if (objects.reported_algorithms.insert(name).second)
                    {
                        k.log().warn("cng.sys has no algorithm %s here\n", u16_to_u8(name).c_str());
                    }

                    return status(status_not_found);
                }

                if (c.arg(2) && read_name(c, c.arg(2)) != u"Microsoft Primitive Provider")
                {
                    return status(status_not_found);
                }

                const auto hash_flags = flags & (flag_hash_with_key | flag_reusable_hash);

                if ((flags & ~(flag_dispatch | flag_hash_with_key | flag_reusable_hash)) != 0
                    || (hash_flags != 0 && algorithm->kind != algorithm_kind::hash))
                {
                    return status(status_invalid_parameter);
                }

                const auto handle_value = k.allocate(handle_size);

                objects.providers.emplace(
                    handle_value,
                    crypto_objects::provider{
                        .algorithm = algorithm,
                        .keyed = (flags & flag_hash_with_key) != 0,
                        .reusable = (flags & flag_reusable_hash) != 0,
                    }
                );

                k.write<uint64_t>(c.arg(0), handle_value);

                return status(status_success);
            }

            uint64_t bcrypt_close_algorithm_provider(api_call& c)
            {
                if (!objects_of(c).providers.erase(c.arg(0)))
                {
                    return status(status_invalid_handle);
                }

                c.kernel.free(c.arg(0));

                return status(status_success);
            }

            void store(std::vector<uint8_t>& value, const uint32_t number)
            {
                const auto* bytes = reinterpret_cast<const uint8_t*>(&number);
                value.assign(bytes, bytes + sizeof(number));
            }

            void store(std::vector<uint8_t>& value, const std::u16string_view text)
            {
                const auto* bytes = reinterpret_cast<const uint8_t*>(text.data());
                value.assign(bytes, bytes + text.size() * sizeof(char16_t));
                value.resize(value.size() + sizeof(char16_t));
            }

            // (hObject, pszProperty, pbOutput, cbOutput, pcbResult, dwFlags): the properties of a provider, a hash or a
            // key.
            uint64_t bcrypt_get_property(api_call& c)
            {
                auto& k = c.kernel;
                auto& objects = objects_of(c);
                const auto object = c.arg(0);
                const auto name = read_name(c, c.arg(1));

                const algorithm_description* algorithm{};
                const crypto_objects::provider* provider{};
                const crypto_objects::hash* hash{};
                const crypto_objects::key* key{};

                if (const auto entry = objects.providers.find(object); entry != objects.providers.end())
                {
                    provider = &entry->second;
                    algorithm = provider->algorithm;
                }
                else if (const auto hash_entry = objects.hashes.find(object); hash_entry != objects.hashes.end())
                {
                    hash = hash_entry->second.get();
                    algorithm = hash->algorithm;
                }
                else if (const auto key_entry = objects.keys.find(object); key_entry != objects.keys.end())
                {
                    key = key_entry->second.get();
                    algorithm = key->algorithm;
                }
                else
                {
                    return status(status_invalid_handle);
                }

                std::vector<uint8_t> value{};

                const auto* digest = algorithm->kind == algorithm_kind::hash
                    ? mbedtls_md_info_from_type(algorithm->digest)
                    : nullptr;

                if (name == u"AlgorithmName")
                {
                    store(value, algorithm->name);
                }
                else if (name == u"ObjectLength" && provider && digest)
                {
                    store(value, provider->keyed ? algorithm->keyed_object_length : algorithm->object_length);
                }
                else if (name == u"HashDigestLength" && digest)
                {
                    store(value, uint32_t{mbedtls_md_get_size(digest)});
                }
                else if (name == u"HashBlockLength" && digest)
                {
                    store(
                        value,
                        uint32_t{
                            algorithm->digest == MBEDTLS_MD_SHA384 || algorithm->digest == MBEDTLS_MD_SHA512 ? 128U
                                                                                                             : 64U,
                        }
                    );
                }
                else if ((name == u"KeyLength" || name == u"KeyStrength") && key)
                {
                    store(value, key->bits());
                }
                else if (name == u"SignatureLength" && key)
                {
                    store(value, algorithm->kind == algorithm_kind::rsa ? key->size() : key->size() * 2);
                }
                else if (name == u"BlockLength" && key && algorithm->kind == algorithm_kind::rsa)
                {
                    store(value, key->size());
                }
                else
                {
                    return status(status_not_supported);
                }

                if (c.arg(4))
                {
                    k.write<uint32_t>(c.arg(4), static_cast<uint32_t>(value.size()));
                }

                if (!c.arg(2))
                {
                    return status(status_success);
                }

                if (static_cast<uint32_t>(c.arg(3)) < value.size())
                {
                    return status(status_buffer_too_small);
                }

                c.win_emu.memory.write_memory(c.arg(2), value.data(), value.size());

                return status(status_success);
            }

            uint64_t create_hash(
                api_call& c,
                const crypto_objects::provider& provider,
                const uint64_t handle_out,
                const uint64_t object,
                const uint32_t object_size,
                const uint64_t secret,
                const uint32_t secret_size,
                const uint32_t flags
            )
            {
                auto& k = c.kernel;
                const auto* algorithm = provider.algorithm;

                if (algorithm->kind != algorithm_kind::hash)
                {
                    return status(status_not_supported);
                }

                if ((flags & ~flag_reusable_hash) != 0)
                {
                    return status(status_invalid_parameter);
                }

                if (object
                    && object_size < (provider.keyed ? algorithm->keyed_object_length : algorithm->object_length))
                {
                    return status(status_buffer_too_small);
                }

                auto hash = std::make_unique<crypto_objects::hash>();
                hash->algorithm = algorithm;
                hash->keyed = provider.keyed;
                hash->reusable = provider.reusable || (flags & flag_reusable_hash) != 0;

                if (hash->keyed)
                {
                    auto bytes = read_bytes(c, secret, secret_size);

                    if (!bytes)
                    {
                        return status(status_invalid_parameter);
                    }

                    hash->secret = std::move(*bytes);
                }

                if (mbedtls_md_setup(&hash->context, mbedtls_md_info_from_type(algorithm->digest), hash->keyed ? 1 : 0)
                        != 0
                    || !hash->start())
                {
                    return status(status_insufficient_resources);
                }

                const auto handle_value = k.allocate(handle_size);
                objects_of(c).hashes.emplace(handle_value, std::move(hash));
                k.write<uint64_t>(handle_out, handle_value);

                return status(status_success);
            }

            // (hAlgorithm, phHash, pbHashObject, cbHashObject, pbSecret, cbSecret, dwFlags)
            uint64_t bcrypt_create_hash(api_call& c)
            {
                auto& objects = objects_of(c);
                const auto provider = objects.providers.find(c.arg(0));

                if (provider == objects.providers.end())
                {
                    return status(status_invalid_handle);
                }

                return create_hash(
                    c,
                    provider->second,
                    c.arg(1),
                    c.arg(2),
                    static_cast<uint32_t>(c.arg(3)),
                    c.arg(4),
                    static_cast<uint32_t>(c.arg(5)),
                    static_cast<uint32_t>(c.arg(6))
                );
            }

            // A hash that has given its value takes no more data, unless it is one that starts again.
            crypto_objects::hash* open_hash(api_call& c, const uint64_t handle_value)
            {
                auto& objects = objects_of(c);
                const auto entry = objects.hashes.find(handle_value);

                return entry == objects.hashes.end() || entry->second->finished ? nullptr : entry->second.get();
            }

            // (hHash, pbInput, cbInput, dwFlags)
            uint64_t bcrypt_hash_data(api_call& c)
            {
                auto* hash = open_hash(c, c.arg(0));

                if (!hash)
                {
                    return status(status_invalid_handle);
                }

                const auto input = read_bytes(c, c.arg(1), static_cast<uint32_t>(c.arg(2)));

                if (!input)
                {
                    return status(status_invalid_parameter);
                }

                const auto failed = hash->keyed ? mbedtls_md_hmac_update(&hash->context, input->data(), input->size())
                                                : mbedtls_md_update(&hash->context, input->data(), input->size());

                return status(failed ? status_unsuccessful : status_success);
            }

            uint64_t finish_hash(
                api_call& c,
                crypto_objects::hash& hash,
                const uint64_t output,
                const uint32_t output_size
            )
            {
                std::array<uint8_t, MBEDTLS_MD_MAX_SIZE> digest{};

                if (output_size != hash.digest_size())
                {
                    return status(status_invalid_parameter);
                }

                if ((hash.keyed ? mbedtls_md_hmac_finish(&hash.context, digest.data())
                                : mbedtls_md_finish(&hash.context, digest.data()))
                    != 0)
                {
                    return status(status_unsuccessful);
                }

                c.win_emu.memory.write_memory(output, digest.data(), output_size);
                hash.finished = true;

                if (hash.reusable)
                {
                    hash.start();
                }

                return status(status_success);
            }

            // (hHash, pbOutput, cbOutput, dwFlags)
            uint64_t bcrypt_finish_hash(api_call& c)
            {
                auto* hash = open_hash(c, c.arg(0));

                return hash ? finish_hash(c, *hash, c.arg(1), static_cast<uint32_t>(c.arg(2)))
                            : status(status_invalid_handle);
            }

            uint64_t bcrypt_destroy_hash(api_call& c)
            {
                if (!objects_of(c).hashes.erase(c.arg(0)))
                {
                    return status(status_invalid_handle);
                }

                c.kernel.free(c.arg(0));

                return status(status_success);
            }

            // (hHash, phNewHash, pbHashObject, cbHashObject, dwFlags)
            uint64_t bcrypt_duplicate_hash(api_call& c)
            {
                auto& k = c.kernel;
                auto* hash = open_hash(c, c.arg(0));

                if (!hash)
                {
                    return status(status_invalid_handle);
                }

                auto copy = std::make_unique<crypto_objects::hash>();
                copy->algorithm = hash->algorithm;
                copy->secret = hash->secret;
                copy->keyed = hash->keyed;
                copy->reusable = hash->reusable;

                if (mbedtls_md_setup(
                        &copy->context, mbedtls_md_info_from_type(hash->algorithm->digest), hash->keyed ? 1 : 0
                    ) != 0
                    || mbedtls_md_clone(&copy->context, &hash->context) != 0)
                {
                    return status(status_insufficient_resources);
                }

                const auto handle_value = k.allocate(handle_size);
                objects_of(c).hashes.emplace(handle_value, std::move(copy));
                k.write<uint64_t>(c.arg(1), handle_value);

                return status(status_success);
            }

            // (hAlgorithm, pbSecret, cbSecret, pbInput, cbInput, pbOutput, cbOutput): a hash made, fed and finished at
            // once.
            uint64_t bcrypt_hash(api_call& c)
            {
                auto& objects = objects_of(c);
                const auto provider = objects.providers.find(c.arg(0));

                if (provider == objects.providers.end())
                {
                    return status(status_invalid_handle);
                }

                const auto* algorithm = provider->second.algorithm;

                if (algorithm->kind != algorithm_kind::hash)
                {
                    return status(status_not_supported);
                }

                crypto_objects::hash hash{};
                hash.algorithm = algorithm;
                hash.keyed = provider->second.keyed;

                const auto secret = read_bytes(c, c.arg(1), hash.keyed ? static_cast<uint32_t>(c.arg(2)) : 0);
                const auto input = read_bytes(c, c.arg(3), static_cast<uint32_t>(c.arg(4)));

                if (!secret || !input)
                {
                    return status(status_invalid_parameter);
                }

                hash.secret = *secret;

                if (mbedtls_md_setup(&hash.context, mbedtls_md_info_from_type(algorithm->digest), hash.keyed ? 1 : 0)
                        != 0
                    || !hash.start()
                    || (hash.keyed ? mbedtls_md_hmac_update(&hash.context, input->data(), input->size())
                                   : mbedtls_md_update(&hash.context, input->data(), input->size()))
                        != 0)
                {
                    return status(status_insufficient_resources);
                }

                return finish_hash(c, hash, c.arg(5), static_cast<uint32_t>(c.arg(6)));
            }

            uint32_t blob_field(const std::vector<uint8_t>& blob, const size_t offset)
            {
                uint32_t value{};

                if (offset + sizeof(value) <= blob.size())
                {
                    std::memcpy(&value, blob.data() + offset, sizeof(value));
                }

                return value;
            }

            // BCRYPT_RSAKEY_BLOB of a public key (RSA1): the bit length and the sizes of the exponent and the modulus,
            // which follow it with the highest byte first.
            bool import_rsa(crypto_objects::key& key, const std::vector<uint8_t>& blob)
            {
                constexpr uint32_t public_magic = 0x31415352;
                constexpr size_t header_size = 24;

                const auto exponent_size = blob_field(blob, 8);
                const auto modulus_size = blob_field(blob, 12);

                if (blob_field(blob, 0) != public_magic || !exponent_size || !modulus_size || exponent_size > 8
                    || modulus_size > 0x800 || blob.size() < header_size + exponent_size + modulus_size
                    || blob_field(blob, 4) != modulus_size * 8)
                {
                    return false;
                }

                const auto* exponent = blob.data() + header_size;
                const auto* modulus = exponent + exponent_size;

                return mbedtls_rsa_import_raw(
                           &key.rsa, modulus, modulus_size, nullptr, 0, nullptr, 0, nullptr, 0, exponent, exponent_size
                       )
                    == 0
                    && mbedtls_rsa_complete(&key.rsa) == 0 && mbedtls_rsa_check_pubkey(&key.rsa) == 0;
            }

            // BCRYPT_ECCKEY_BLOB of a public key: the curve's magic and the size of a coordinate, then X and Y.
            bool import_ecc(crypto_objects::key& key, const std::vector<uint8_t>& blob)
            {
                constexpr size_t header_size = 8;

                if (mbedtls_ecp_group_load(&key.group, key.algorithm->curve) != 0)
                {
                    return false;
                }

                const auto size = key.size();

                if (blob_field(blob, 0) != key.algorithm->key_magic || blob_field(blob, 4) != size
                    || blob.size() < header_size + size * 2)
                {
                    return false;
                }

                // The point as SEC 1 writes it without compression: 4, X, Y.
                std::vector<uint8_t> point(1 + size_t{size} * 2, 4);
                std::memcpy(point.data() + 1, blob.data() + header_size, size_t{size} * 2);

                return mbedtls_ecp_point_read_binary(&key.group, &key.point, point.data(), point.size()) == 0
                    && mbedtls_ecp_check_pubkey(&key.group, &key.point) == 0;
            }

            // (hAlgorithm, hImportKey, pszBlobType, phKey, pbInput, cbInput, dwFlags): public keys only.
            uint64_t bcrypt_import_key_pair(api_call& c)
            {
                auto& k = c.kernel;
                auto& objects = objects_of(c);
                const auto provider = objects.providers.find(c.arg(0));

                if (provider == objects.providers.end())
                {
                    return status(status_invalid_handle);
                }

                const auto* algorithm = provider->second.algorithm;
                const auto type = read_name(c, c.arg(2));
                const auto rsa = algorithm->kind == algorithm_kind::rsa;

                if ((!rsa && algorithm->kind != algorithm_kind::ecdsa)
                    || (type != u"PUBLICBLOB"
                        && type
                            != (rsa ? std::u16string_view{u"RSAPUBLICBLOB"} : std::u16string_view{u"ECCPUBLICBLOB"})))
                {
                    return status(status_not_supported);
                }

                const auto blob = read_bytes(c, c.arg(4), static_cast<uint32_t>(c.arg(5)));

                if (!blob)
                {
                    return status(status_invalid_parameter);
                }

                auto key = std::make_unique<crypto_objects::key>();
                key->algorithm = algorithm;

                if (!(rsa ? import_rsa(*key, *blob) : import_ecc(*key, *blob)))
                {
                    return status(bad_data);
                }

                const auto handle_value = k.allocate(handle_size);
                objects.keys.emplace(handle_value, std::move(key));
                k.write<uint64_t>(c.arg(3), handle_value);

                return status(status_success);
            }

            uint64_t bcrypt_destroy_key(api_call& c)
            {
                if (!objects_of(c).keys.erase(c.arg(0)))
                {
                    return status(status_invalid_handle);
                }

                c.kernel.free(c.arg(0));

                return status(status_success);
            }

            // The hash a padding names (BCRYPT_PKCS1_PADDING_INFO and BCRYPT_PSS_PADDING_INFO begin with its name),
            // none when it names none.
            std::optional<mbedtls_md_type_t> padding_digest(api_call& c, const uint64_t padding)
            {
                const auto name_address = padding ? c.kernel.read<uint64_t>(padding) : 0;

                if (!name_address)
                {
                    return MBEDTLS_MD_NONE;
                }

                const auto* algorithm = find_algorithm(read_name(c, name_address));

                return algorithm && algorithm->kind == algorithm_kind::hash ? std::optional{algorithm->digest}
                                                                            : std::nullopt;
            }

            // (hKey, pPaddingInfo, pbHash, cbHash, pbSignature, cbSignature, dwFlags)
            uint64_t bcrypt_verify_signature(api_call& c)
            {
                constexpr uint32_t pad_pkcs1 = 0x2;
                constexpr uint32_t pad_pss = 0x8;

                auto& objects = objects_of(c);
                const auto entry = objects.keys.find(c.arg(0));

                if (entry == objects.keys.end())
                {
                    return status(status_invalid_handle);
                }

                auto& key = *entry->second;
                const auto flags = static_cast<uint32_t>(c.arg(6));
                const auto hash = read_bytes(c, c.arg(2), static_cast<uint32_t>(c.arg(3)));
                const auto signature = read_bytes(c, c.arg(4), static_cast<uint32_t>(c.arg(5)));

                if (!hash || !signature || hash->empty())
                {
                    return status(status_invalid_parameter);
                }

                if (key.algorithm->kind == algorithm_kind::ecdsa)
                {
                    const auto size = key.size();

                    if (flags != 0 || signature->size() != size_t{size} * 2)
                    {
                        return status(status_invalid_parameter);
                    }

                    mbedtls_mpi r{};
                    mbedtls_mpi s{};

                    mbedtls_mpi_init(&r);
                    mbedtls_mpi_init(&s);

                    const auto valid = mbedtls_mpi_read_binary(&r, signature->data(), size) == 0
                        && mbedtls_mpi_read_binary(&s, signature->data() + size, size) == 0
                        && mbedtls_ecdsa_verify(&key.group, hash->data(), hash->size(), &key.point, &r, &s) == 0;

                    mbedtls_mpi_free(&r);
                    mbedtls_mpi_free(&s);

                    return status(valid ? status_success : status_invalid_signature);
                }

                const auto digest = padding_digest(c, c.arg(1));

                if ((flags != pad_pkcs1 && flags != pad_pss) || !digest || signature->size() != key.size()
                    || (flags == pad_pss && (!c.arg(1) || *digest == MBEDTLS_MD_NONE))
                    || (*digest != MBEDTLS_MD_NONE
                        && hash->size() != mbedtls_md_get_size(mbedtls_md_info_from_type(*digest))))
                {
                    return status(status_invalid_parameter);
                }

                const auto hash_size = static_cast<unsigned int>(hash->size());

                const auto failed = flags == pad_pkcs1
                    ? mbedtls_rsa_rsassa_pkcs1_v15_verify(&key.rsa, *digest, hash_size, hash->data(), signature->data())
                    : mbedtls_rsa_rsassa_pss_verify_ext(
                          &key.rsa,
                          *digest,
                          hash_size,
                          hash->data(),
                          *digest,
                          static_cast<int>(c.kernel.read<uint32_t>(c.arg(1) + 8)),
                          signature->data()
                      );

                return status(failed ? status_invalid_signature : status_success);
            }

            // (hAlgorithm, pbBuffer, cbBuffer, dwFlags): bytes that follow from the machine's seed, so that a run can
            // be repeated.
            uint64_t bcrypt_gen_random(api_call& c)
            {
                constexpr uint32_t use_system_preferred = 0x2;

                auto& objects = objects_of(c);
                const auto provider = objects.providers.find(c.arg(0));
                const auto flags = static_cast<uint32_t>(c.arg(3));

                if (c.arg(0) ? (provider == objects.providers.end()
                                || provider->second.algorithm->kind != algorithm_kind::random)
                             : (flags & use_system_preferred) == 0)
                {
                    return status(status_invalid_handle);
                }

                const auto size = static_cast<uint32_t>(c.arg(2));

                if (size > largest_input)
                {
                    return status(status_invalid_parameter);
                }

                if (!objects.random_state)
                {
                    objects.random_state = c.win_emu.machine_seed() ^ 0x636E672E737973ULL;
                }

                std::vector<uint8_t> bytes(size);

                for (size_t i = 0; i < bytes.size(); i += sizeof(uint64_t))
                {
                    // splitmix64
                    objects.random_state += 0x9E3779B97F4A7C15ULL;

                    auto value = objects.random_state;
                    value = (value ^ (value >> 30)) * 0xBF58476D1CE4E5B9ULL;
                    value = (value ^ (value >> 27)) * 0x94D049BB133111EBULL;
                    value ^= value >> 31;

                    std::memcpy(bytes.data() + i, &value, std::min(sizeof(value), bytes.size() - i));
                }

                c.win_emu.memory.write_memory(c.arg(1), bytes.data(), bytes.size());

                return status(status_success);
            }
        }

        std::vector<api_definition> crypto_api_definitions()
        {
            const auto cng = [](const std::string_view name, const api_function function) {
                return api_definition{.module = "cng.sys", .name = name, .function = function};
            };

            return {
                cng("BCryptOpenAlgorithmProvider", bcrypt_open_algorithm_provider),
                cng("BCryptCloseAlgorithmProvider", bcrypt_close_algorithm_provider),
                cng("BCryptGetProperty", bcrypt_get_property),
                cng("BCryptCreateHash", bcrypt_create_hash),
                cng("BCryptHashData", bcrypt_hash_data),
                cng("BCryptFinishHash", bcrypt_finish_hash),
                cng("BCryptDestroyHash", bcrypt_destroy_hash),
                cng("BCryptDuplicateHash", bcrypt_duplicate_hash),
                cng("BCryptHash", bcrypt_hash),
                cng("BCryptImportKeyPair", bcrypt_import_key_pair),
                cng("BCryptDestroyKey", bcrypt_destroy_key),
                cng("BCryptVerifySignature", bcrypt_verify_signature),
                cng("BCryptGenRandom", bcrypt_gen_random),
            };
        }
    }
}
