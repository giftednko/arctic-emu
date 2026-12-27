#include "tpm_crypto.hpp"

#include <mbedtls/aes.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/md.h>
#include <mbedtls/rsa.h>
#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>

#include <cstring>
#include <stdexcept>
#include <type_traits>

namespace sogen::tpm
{
    namespace
    {
        // A context of mbedtls for as long as it is needed.
        template <typename T, void (*Init)(T*), void (*Free)(T*)>
        class context
        {
          public:
            context()
            {
                Init(&this->value_);
            }

            ~context()
            {
                Free(&this->value_);
            }

            context(const context&) = delete;
            context& operator=(const context&) = delete;

            T* get()
            {
                return &this->value_;
            }

            const T* get() const
            {
                return &this->value_;
            }

            T* operator->()
            {
                return &this->value_;
            }

          private:
            T value_{};
        };

        using number = context<mbedtls_mpi, mbedtls_mpi_init, mbedtls_mpi_free>;
        using group = context<mbedtls_ecp_group, mbedtls_ecp_group_init, mbedtls_ecp_group_free>;
        using group_point = context<mbedtls_ecp_point, mbedtls_ecp_point_init, mbedtls_ecp_point_free>;
        using rsa_context = context<mbedtls_rsa_context, mbedtls_rsa_init, mbedtls_rsa_free>;
        using aes_context = context<mbedtls_aes_context, mbedtls_aes_init, mbedtls_aes_free>;
        using md_context = context<mbedtls_md_context_t, mbedtls_md_init, mbedtls_md_free>;

        // For what cannot fail with the arguments it is given.
        void check(const int result)
        {
            if (result != 0)
            {
                throw std::runtime_error("The TPM's cryptography failed (" + std::to_string(result) + ")");
            }
        }

        int random_callback(void* source, unsigned char* data, const size_t size)
        {
            static_cast<random_source*>(source)->fill({data, size});
            return 0;
        }

        mbedtls_md_type_t md_type(const uint16_t algorithm)
        {
            switch (algorithm)
            {
            case alg::sha1:
                return MBEDTLS_MD_SHA1;
            case alg::sha256:
                return MBEDTLS_MD_SHA256;
            case alg::sha384:
                return MBEDTLS_MD_SHA384;
            default:
                return MBEDTLS_MD_NONE;
            }
        }

        // Runs an operation on the context of a hash that lies as plain data in a hash_state.
        template <typename Context, typename Storage, typename Operation>
        void with_context(Storage& storage, const Operation& operation)
        {
            static_assert(std::is_trivially_copyable_v<Context> && sizeof(Context) <= sizeof(Storage));

            Context unpacked{};
            std::memcpy(&unpacked, storage.data(), sizeof(unpacked));
            check(operation(&unpacked));
            std::memcpy(storage.data(), &unpacked, sizeof(unpacked));
        }

        void read_number(number& value, const view data)
        {
            check(mbedtls_mpi_read_binary(value.get(), data.data(), data.size()));
        }

        bytes write_number(const mbedtls_mpi& value, const size_t size)
        {
            bytes data(size);
            check(mbedtls_mpi_write_binary(&value, data.data(), data.size()));

            return data;
        }

        void load_public(rsa_context& context, const rsa_public& key)
        {
            const auto exponent = numbers(key.exponent);

            check(mbedtls_rsa_import_raw(
                context.get(),
                key.modulus.data(),
                key.modulus.size(),
                nullptr,
                0,
                nullptr,
                0,
                nullptr,
                0,
                exponent.data(),
                exponent.size()
            ));

            check(mbedtls_rsa_complete(context.get()));
        }

        void load_private(rsa_context& context, const rsa_public& key, const view prime)
        {
            number modulus{};
            number first{};
            number second{};
            number exponent{};

            read_number(modulus, key.modulus);
            read_number(first, prime);
            read_number(exponent, numbers(key.exponent));

            check(mbedtls_mpi_div_mpi(second.get(), nullptr, modulus.get(), first.get()));
            check(mbedtls_rsa_import(context.get(), modulus.get(), first.get(), second.get(), nullptr, exponent.get()));
            check(mbedtls_rsa_complete(context.get()));
        }

        // The number a key works on, with as many bytes as the key has. Empty where it is not below the modulus.
        std::optional<bytes> padded_below(const view modulus, const view data)
        {
            const auto first = std::ranges::find_if(data, [](const uint8_t byte) { return byte != 0; });
            const auto significant = data.subspan(static_cast<size_t>(first - data.begin()));

            if (significant.size() > modulus.size())
            {
                return std::nullopt;
            }

            bytes padded(modulus.size() - significant.size());
            padded.insert(padded.end(), significant.begin(), significant.end());

            return std::ranges::lexicographical_compare(padded, modulus) ? std::optional{padded} : std::nullopt;
        }

        mbedtls_ecp_group_id group_id(const uint16_t curve)
        {
            switch (curve)
            {
            case curve::nist_p256:
                return MBEDTLS_ECP_DP_SECP256R1;
            case curve::nist_p384:
                return MBEDTLS_ECP_DP_SECP384R1;
            default:
                return MBEDTLS_ECP_DP_NONE;
            }
        }

        void read_point(group_point& result, const ecc_point& point)
        {
            check(mbedtls_mpi_read_binary(&result->MBEDTLS_PRIVATE(X), point.x.data(), point.x.size()));
            check(mbedtls_mpi_read_binary(&result->MBEDTLS_PRIVATE(Y), point.y.data(), point.y.size()));
            check(mbedtls_mpi_lset(&result->MBEDTLS_PRIVATE(Z), 1));
        }

        ecc_point write_point(const mbedtls_ecp_point& point, const size_t size)
        {
            return {
                .x = write_number(point.MBEDTLS_PRIVATE(X), size),
                .y = write_number(point.MBEDTLS_PRIVATE(Y), size),
            };
        }

        std::optional<ecc_point> multiply_in(
            group& curve,
            const size_t size,
            const view factor,
            const mbedtls_ecp_point& point,
            random_source& random
        )
        {
            number scalar{};
            group_point product{};

            read_number(scalar, factor);

            if (mbedtls_ecp_mul(curve.get(), product.get(), scalar.get(), &point, random_callback, &random) != 0)
            {
                return std::nullopt;
            }

            return write_point(*product.get(), size);
        }
    }

    size_t digest_size(const uint16_t algorithm)
    {
        const auto* info = mbedtls_md_info_from_type(md_type(algorithm));
        return info == nullptr ? 0 : mbedtls_md_get_size(info);
    }

    size_t block_size(const uint16_t algorithm)
    {
        return algorithm == alg::sha384 ? 128 : 64;
    }

    hash_state::hash_state(const uint16_t algorithm)
        : algorithm_(algorithm)
    {
        switch (algorithm)
        {
        case alg::sha1:
            with_context<mbedtls_sha1_context>(this->context_, mbedtls_sha1_starts);
            break;

        case alg::sha256:
            with_context<mbedtls_sha256_context>(this->context_, [](auto* state) {
                return mbedtls_sha256_starts(state, 0);
            });

            break;

        case alg::sha384:
            with_context<mbedtls_sha512_context>(this->context_, [](auto* state) {
                return mbedtls_sha512_starts(state, 1);
            });

            break;

        default:
            throw std::invalid_argument("The TPM has no such hash algorithm");
        }
    }

    void hash_state::update(const view data)
    {
        const auto add = [data](const auto& function) {
            return [data, function](auto* state) {
                return function(state, data.data(), data.size());
            };
        };

        switch (this->algorithm_)
        {
        case alg::sha1:
            with_context<mbedtls_sha1_context>(this->context_, add(mbedtls_sha1_update));
            break;

        case alg::sha256:
            with_context<mbedtls_sha256_context>(this->context_, add(mbedtls_sha256_update));
            break;

        default:
            with_context<mbedtls_sha512_context>(this->context_, add(mbedtls_sha512_update));
            break;
        }
    }

    bytes hash_state::finish()
    {
        // SHA-384 is written as the 64 bytes of SHA-512 by some builds of the library.
        std::array<uint8_t, 64> result{};

        const auto end = [&result](const auto& function) {
            return [&result, function](auto* state) {
                return function(state, result.data());
            };
        };

        switch (this->algorithm_)
        {
        case alg::sha1:
            with_context<mbedtls_sha1_context>(this->context_, end(mbedtls_sha1_finish));
            break;

        case alg::sha256:
            with_context<mbedtls_sha256_context>(this->context_, end(mbedtls_sha256_finish));
            break;

        default:
            with_context<mbedtls_sha512_context>(this->context_, end(mbedtls_sha512_finish));
            break;
        }

        return {result.begin(), result.begin() + static_cast<ptrdiff_t>(digest_size(this->algorithm_))};
    }

    bytes digest(const uint16_t algorithm, const std::initializer_list<view> parts)
    {
        hash_state state{algorithm};

        for (const auto part : parts)
        {
            state.update(part);
        }

        return state.finish();
    }

    bytes hmac(const uint16_t algorithm, const view key, const std::initializer_list<view> parts)
    {
        md_context state{};
        check(mbedtls_md_setup(state.get(), mbedtls_md_info_from_type(md_type(algorithm)), 1));
        check(mbedtls_md_hmac_starts(state.get(), key.data(), key.size()));

        for (const auto part : parts)
        {
            check(mbedtls_md_hmac_update(state.get(), part.data(), part.size()));
        }

        bytes result(digest_size(algorithm));
        check(mbedtls_md_hmac_finish(state.get(), result.data()));

        return result;
    }

    bool same(const view a, const view b)
    {
        return std::ranges::equal(a, b);
    }

    bytes kdfa(
        const uint16_t algorithm,
        const view key,
        const std::string_view label,
        const view context_u,
        const view context_v,
        const size_t bits
    )
    {
        constexpr std::array<uint8_t, 1> end_of_label{};

        const view label_bytes{reinterpret_cast<const uint8_t*>(label.data()), label.size()};
        const auto size = (bits + 7) / 8;
        const auto length = numbers(static_cast<uint32_t>(bits));
        bytes result{};

        for (uint32_t counter = 1; result.size() < size; ++counter)
        {
            const auto block = hmac(
                algorithm, key, {numbers(counter), label_bytes, end_of_label, context_u, context_v, length}
            );

            result.insert(result.end(), block.begin(), block.end());
        }

        result.resize(size);

        return result;
    }

    bytes kdfe(
        const uint16_t algorithm,
        const view z,
        const std::string_view label,
        const view party_u,
        const view party_v,
        const size_t bits
    )
    {
        constexpr std::array<uint8_t, 1> end_of_label{};

        const view label_bytes{reinterpret_cast<const uint8_t*>(label.data()), label.size()};
        const auto size = (bits + 7) / 8;
        bytes result{};

        for (uint32_t counter = 1; result.size() < size; ++counter)
        {
            const auto block = digest(algorithm, {numbers(counter), z, label_bytes, end_of_label, party_u, party_v});
            result.insert(result.end(), block.begin(), block.end());
        }

        result.resize(size);

        return result;
    }

    // --[ Random numbers ]--------------------------------------------------------------------------------------------

    bytes random_source::take(const size_t size)
    {
        bytes data(size);
        this->fill(data);

        return data;
    }

    deterministic_random::deterministic_random(const view seed)
    {
        this->value_.fill(1);
        this->update({seed});
    }

    void deterministic_random::update(const std::initializer_list<view> data)
    {
        const auto step = [&](const uint8_t mark) {
            const std::array<uint8_t, 1> separator{mark};
            bytes provided{};

            for (const auto part : data)
            {
                provided.insert(provided.end(), part.begin(), part.end());
            }

            std::ranges::copy(hmac(alg::sha256, this->key_, {this->value_, separator, provided}), this->key_.begin());
            std::ranges::copy(hmac(alg::sha256, this->key_, {this->value_}), this->value_.begin());

            return !provided.empty();
        };

        if (step(0))
        {
            step(1);
        }
    }

    void deterministic_random::fill(const std::span<uint8_t> data)
    {
        for (size_t done = 0; done < data.size();)
        {
            std::ranges::copy(hmac(alg::sha256, this->key_, {this->value_}), this->value_.begin());

            const auto part = std::min(this->value_.size(), data.size() - done);
            std::memcpy(data.data() + done, this->value_.data(), part);
            done += part;
        }

        this->update({});
    }

    void deterministic_random::reseed(const view entropy)
    {
        this->update({entropy});
    }

    void deterministic_random::serialize(utils::buffer_serializer& buffer) const
    {
        buffer.write(this->key_);
        buffer.write(this->value_);
    }

    void deterministic_random::deserialize(utils::buffer_deserializer& buffer)
    {
        buffer.read(this->key_);
        buffer.read(this->value_);
    }

    // --[ Symmetric algorithms ]--------------------------------------------------------------------------------------

    bytes aes_crypt(
        const uint16_t mode,
        const view key,
        const std::span<uint8_t> initial_value,
        const view data,
        const bool encrypt
    )
    {
        const auto direction = encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT;
        const auto key_bits = static_cast<unsigned int>(key.size() * 8);
        aes_context cipher{};

        // The modes that make a stream of the cipher only ever encrypt with it.
        const auto only_encrypts = mode == alg::cfb || mode == alg::ofb || mode == alg::ctr;

        check(
            encrypt || only_encrypts ? mbedtls_aes_setkey_enc(cipher.get(), key.data(), key_bits)
                                     : mbedtls_aes_setkey_dec(cipher.get(), key.data(), key_bits)
        );

        bytes result(data.size());
        size_t offset{};

        switch (mode)
        {
        case alg::cfb:
            check(mbedtls_aes_crypt_cfb128(
                cipher.get(), direction, data.size(), &offset, initial_value.data(), data.data(), result.data()
            ));

            break;

        case alg::ofb:
            check(mbedtls_aes_crypt_ofb(
                cipher.get(), data.size(), &offset, initial_value.data(), data.data(), result.data()
            ));

            break;

        case alg::ctr: {
            std::array<uint8_t, aes_block> stream{};

            check(mbedtls_aes_crypt_ctr(
                cipher.get(), data.size(), &offset, initial_value.data(), stream.data(), data.data(), result.data()
            ));

            break;
        }

        case alg::cbc:
            check(mbedtls_aes_crypt_cbc(
                cipher.get(), direction, data.size(), initial_value.data(), data.data(), result.data()
            ));

            break;

        case alg::ecb:
            for (size_t block = 0; block + aes_block <= data.size(); block += aes_block)
            {
                check(mbedtls_aes_crypt_ecb(cipher.get(), direction, data.data() + block, result.data() + block));
            }

            break;

        default:
            throw std::invalid_argument("The TPM has no such mode of a block cipher");
        }

        return result;
    }

    bytes xor_obfuscation(
        const uint16_t algorithm,
        const view key,
        const view context_u,
        const view context_v,
        const view data
    )
    {
        auto result = kdfa(algorithm, key, "XOR", context_u, context_v, data.size() * 8);

        std::ranges::transform(result, data, result.begin(), [](const uint8_t a, const uint8_t b) {
            return static_cast<uint8_t>(a ^ b);
        });

        return result;
    }

    // --[ RSA ]-------------------------------------------------------------------------------------------------------

    rsa_pair generate_rsa(const size_t bits, const uint32_t exponent, random_source& random)
    {
        rsa_context context{};

        check(mbedtls_rsa_gen_key(
            context.get(), random_callback, &random, static_cast<unsigned int>(bits), static_cast<int>(exponent)
        ));

        rsa_pair pair{.modulus = bytes(bits / 8), .prime = bytes(bits / 16)};

        check(mbedtls_rsa_export_raw(
            context.get(),
            pair.modulus.data(),
            pair.modulus.size(),
            pair.prime.data(),
            pair.prime.size(),
            nullptr,
            0,
            nullptr,
            0,
            nullptr,
            0
        ));

        return pair;
    }

    bool is_factor(const view modulus, const view prime)
    {
        number whole{};
        number factor{};
        number rest{};

        read_number(whole, modulus);
        read_number(factor, prime);

        if (mbedtls_mpi_cmp_int(factor.get(), 1) <= 0 || mbedtls_mpi_cmp_mpi(factor.get(), whole.get()) >= 0)
        {
            return false;
        }

        check(mbedtls_mpi_mod_mpi(rest.get(), whole.get(), factor.get()));

        return mbedtls_mpi_cmp_int(rest.get(), 0) == 0;
    }

    std::optional<bytes> rsa_raw(const rsa_public& key, const view data)
    {
        const auto input = padded_below(key.modulus, data);

        if (!input)
        {
            return std::nullopt;
        }

        rsa_context context{};
        load_public(context, key);

        bytes result(key.modulus.size());
        check(mbedtls_rsa_public(context.get(), input->data(), result.data()));

        return result;
    }

    std::optional<bytes> rsa_raw(const rsa_public& key, const view prime, const view data, random_source& random)
    {
        const auto input = padded_below(key.modulus, data);

        if (!input)
        {
            return std::nullopt;
        }

        rsa_context context{};
        load_private(context, key, prime);

        bytes result(key.modulus.size());
        check(mbedtls_rsa_private(context.get(), random_callback, &random, input->data(), result.data()));

        return result;
    }

    std::optional<bytes> rsa_encrypt(
        const rsa_public& key,
        const uint16_t scheme,
        const uint16_t hash,
        const view label,
        const view data,
        random_source& random
    )
    {
        rsa_context context{};
        load_public(context, key);

        bytes result(key.modulus.size());
        int status{};

        if (scheme == alg::oaep)
        {
            check(mbedtls_rsa_set_padding(context.get(), MBEDTLS_RSA_PKCS_V21, md_type(hash)));

            status = mbedtls_rsa_rsaes_oaep_encrypt(
                context.get(),
                random_callback,
                &random,
                label.data(),
                label.size(),
                data.size(),
                data.data(),
                result.data()
            );
        }
        else
        {
            status = mbedtls_rsa_rsaes_pkcs1_v15_encrypt(
                context.get(), random_callback, &random, data.size(), data.data(), result.data()
            );
        }

        return status == 0 ? std::optional{result} : std::nullopt;
    }

    std::optional<bytes> rsa_decrypt(
        const rsa_public& key,
        const view prime,
        const uint16_t scheme,
        const uint16_t hash,
        const view label,
        const view data,
        random_source& random
    )
    {
        const auto input = padded_below(key.modulus, data);

        if (!input)
        {
            return std::nullopt;
        }

        rsa_context context{};
        load_private(context, key, prime);

        bytes result(key.modulus.size());
        size_t size{};
        int status{};

        if (scheme == alg::oaep)
        {
            check(mbedtls_rsa_set_padding(context.get(), MBEDTLS_RSA_PKCS_V21, md_type(hash)));

            status = mbedtls_rsa_rsaes_oaep_decrypt(
                context.get(),
                random_callback,
                &random,
                label.data(),
                label.size(),
                &size,
                input->data(),
                result.data(),
                result.size()
            );
        }
        else
        {
            status = mbedtls_rsa_rsaes_pkcs1_v15_decrypt(
                context.get(), random_callback, &random, &size, input->data(), result.data(), result.size()
            );
        }

        if (status != 0)
        {
            return std::nullopt;
        }

        result.resize(size);

        return result;
    }

    bytes rsa_sign(
        const rsa_public& key,
        const view prime,
        const uint16_t scheme,
        const uint16_t hash,
        const view digest,
        random_source& random
    )
    {
        rsa_context context{};
        load_private(context, key, prime);

        bytes signature(key.modulus.size());
        const auto size = static_cast<unsigned int>(digest.size());

        if (scheme == alg::rsapss)
        {
            check(mbedtls_rsa_set_padding(context.get(), MBEDTLS_RSA_PKCS_V21, md_type(hash)));

            check(mbedtls_rsa_rsassa_pss_sign_ext(
                context.get(),
                random_callback,
                &random,
                md_type(hash),
                size,
                digest.data(),
                static_cast<int>(size),
                signature.data()
            ));
        }
        else
        {
            check(mbedtls_rsa_rsassa_pkcs1_v15_sign(
                context.get(), random_callback, &random, md_type(hash), size, digest.data(), signature.data()
            ));
        }

        return signature;
    }

    bool rsa_verify(
        const rsa_public& key,
        const uint16_t scheme,
        const uint16_t hash,
        const view digest,
        const view signature
    )
    {
        if (signature.size() != key.modulus.size() || digest.size() != digest_size(hash))
        {
            return false;
        }

        rsa_context context{};
        load_public(context, key);

        const auto size = static_cast<unsigned int>(digest.size());

        if (scheme == alg::rsapss)
        {
            return mbedtls_rsa_rsassa_pss_verify_ext(
                       context.get(),
                       md_type(hash),
                       size,
                       digest.data(),
                       md_type(hash),
                       MBEDTLS_RSA_SALT_LEN_ANY,
                       signature.data()
                   )
                == 0;
        }

        return mbedtls_rsa_rsassa_pkcs1_v15_verify(context.get(), md_type(hash), size, digest.data(), signature.data())
            == 0;
    }

    // --[ Elliptic curves ]-------------------------------------------------------------------------------------------

    size_t ecc_number_size(const uint16_t curve)
    {
        switch (curve)
        {
        case curve::nist_p256:
            return 32;
        case curve::nist_p384:
            return 48;
        default:
            return 0;
        }
    }

    ecc_curve describe_curve(const uint16_t curve)
    {
        const auto size = ecc_number_size(curve);
        group parameters{};

        check(mbedtls_ecp_group_load(parameters.get(), group_id(curve)));

        // The library keeps no A for the curves whose A is the prime less three.
        number a{};
        check(mbedtls_mpi_sub_int(a.get(), &parameters->P, 3));

        return {
            .id = curve,
            .key_bits = static_cast<uint16_t>(size * 8),
            .p = write_number(parameters->P, size),
            .a = write_number(*a.get(), size),
            .b = write_number(parameters->B, size),
            .generator = write_point(parameters->G, size),
            .n = write_number(parameters->N, size),
            .h = {1},
        };
    }

    bytes generate_ecc_private(const uint16_t curve, random_source& random)
    {
        constexpr size_t extra_bits = 64;

        const auto size = ecc_number_size(curve);
        group parameters{};

        check(mbedtls_ecp_group_load(parameters.get(), group_id(curve)));

        number value{};
        number limit{};

        read_number(value, random.take(size + extra_bits / 8));

        check(mbedtls_mpi_sub_int(limit.get(), &parameters->N, 1));
        check(mbedtls_mpi_mod_mpi(value.get(), value.get(), limit.get()));
        check(mbedtls_mpi_add_int(value.get(), value.get(), 1));

        return write_number(*value.get(), size);
    }

    bool is_on_curve(const uint16_t curve, const ecc_point& point)
    {
        const auto size = ecc_number_size(curve);

        if (size == 0 || point.x.size() > size || point.y.size() > size)
        {
            return false;
        }

        group parameters{};
        group_point value{};

        check(mbedtls_ecp_group_load(parameters.get(), group_id(curve)));
        read_point(value, point);

        return mbedtls_ecp_check_pubkey(parameters.get(), value.get()) == 0;
    }

    std::optional<ecc_point> multiply(
        const uint16_t curve,
        const view number,
        const ecc_point& point,
        random_source& random
    )
    {
        if (!is_on_curve(curve, point))
        {
            return std::nullopt;
        }

        group parameters{};
        group_point value{};

        check(mbedtls_ecp_group_load(parameters.get(), group_id(curve)));
        read_point(value, point);

        return multiply_in(parameters, ecc_number_size(curve), number, *value.get(), random);
    }

    std::optional<ecc_point> multiply_generator(const uint16_t curve, const view number, random_source& random)
    {
        group parameters{};
        check(mbedtls_ecp_group_load(parameters.get(), group_id(curve)));

        return multiply_in(parameters, ecc_number_size(curve), number, parameters->G, random);
    }

    ecc_signature ecdsa_sign(const uint16_t curve, const view number_bytes, const view digest, random_source& random)
    {
        const auto size = ecc_number_size(curve);
        group parameters{};
        number secret{};
        number r{};
        number s{};

        check(mbedtls_ecp_group_load(parameters.get(), group_id(curve)));
        read_number(secret, number_bytes);

        check(mbedtls_ecdsa_sign(
            parameters.get(), r.get(), s.get(), secret.get(), digest.data(), digest.size(), random_callback, &random
        ));

        return {.r = write_number(*r.get(), size), .s = write_number(*s.get(), size)};
    }

    bool ecdsa_verify(const uint16_t curve, const ecc_point& key, const view digest, const ecc_signature& signature)
    {
        group parameters{};
        group_point point{};
        number r{};
        number s{};

        check(mbedtls_ecp_group_load(parameters.get(), group_id(curve)));
        read_point(point, key);
        read_number(r, signature.r);
        read_number(s, signature.s);

        return mbedtls_ecdsa_verify(parameters.get(), digest.data(), digest.size(), point.get(), r.get(), s.get()) == 0;
    }
}
