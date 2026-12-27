#pragma once

#include "tpm_marshal.hpp"

#include <utils/serialization.hpp>

#include <array>
#include <initializer_list>
#include <optional>
#include <string_view>

// The cryptography of the TPM, on top of mbedtls: what part 1 of the library specification names in its chapter 11 and
// its annexes B and C.
namespace sogen::tpm
{
    // The hash algorithms the TPM has, each of which is a bank of PCRs too.
    constexpr std::array hash_algorithms{alg::sha1, alg::sha256, alg::sha384};
    constexpr size_t largest_digest = 48;
    constexpr size_t largest_block = 128;

    // 0 for an algorithm that is no hash the TPM has.
    size_t digest_size(uint16_t algorithm);
    size_t block_size(uint16_t algorithm);

    bytes digest(uint16_t algorithm, std::initializer_list<view> parts);
    bytes hmac(uint16_t algorithm, view key, std::initializer_list<view> parts);
    bool same(view a, view b);

    // A digest in the making. It is plain data, so that it can be put away and gone on with later.
    class hash_state
    {
      public:
        hash_state() = default;
        explicit hash_state(uint16_t algorithm);

        void update(view data);
        bytes finish();

        uint16_t algorithm() const
        {
            return this->algorithm_;
        }

        std::span<const uint64_t> raw() const
        {
            return this->context_;
        }

      private:
        std::array<uint64_t, 32> context_{};
        uint16_t algorithm_{alg::null};
    };

    // The two key derivation functions: SP 800-108 in counter mode with HMAC (KDFa), and the one of SP 800-56A (KDFe).
    bytes kdfa(uint16_t algorithm, view key, std::string_view label, view context_u, view context_v, size_t bits);
    bytes kdfe(uint16_t algorithm, view z, std::string_view label, view party_u, view party_v, size_t bits);

    // Where random numbers come from.
    class random_source
    {
      public:
        virtual ~random_source() = default;

        virtual void fill(std::span<uint8_t> data) = 0;
        bytes take(size_t size);

      protected:
        random_source() = default;
        random_source(const random_source&) = default;
        random_source& operator=(const random_source&) = default;
    };

    // HMAC_DRBG of SP 800-90A, 10.1.2, with SHA-256: the same seed gives the same numbers.
    class deterministic_random : public random_source
    {
      public:
        deterministic_random() = default;
        explicit deterministic_random(view seed);

        void fill(std::span<uint8_t> data) override;
        void reseed(view entropy);

        void serialize(utils::buffer_serializer& buffer) const;
        void deserialize(utils::buffer_deserializer& buffer);

      private:
        void update(std::initializer_list<view> data);

        std::array<uint8_t, 32> key_{};
        std::array<uint8_t, 32> value_{};
    };

    // A symmetric algorithm with its key size and mode. For XOR the mode's place has the hash and there is no key size.
    struct symmetric_definition
    {
        uint16_t algorithm{alg::null};
        uint16_t key_bits{};
        uint16_t mode{alg::null};

        bool operator==(const symmetric_definition&) const = default;
    };

    constexpr size_t aes_block = 16;

    // The initial value goes on with the chain, so that data may come in pieces.
    bytes aes_crypt(uint16_t mode, view key, std::span<uint8_t> initial_value, view data, bool encrypt);

    // The mask of the XOR obfuscation, over the data.
    bytes xor_obfuscation(uint16_t algorithm, view key, view context_u, view context_v, view data);

    struct rsa_public
    {
        bytes modulus{};
        uint32_t exponent{};
    };

    struct rsa_pair
    {
        bytes modulus{};
        bytes prime{};
    };

    constexpr uint32_t default_rsa_exponent = 65537;

    rsa_pair generate_rsa(size_t bits, uint32_t exponent, random_source& random);
    bool is_factor(view modulus, view prime);

    // Without padding, both ways. The data is a number below the modulus.
    std::optional<bytes> rsa_raw(const rsa_public& key, view data);
    std::optional<bytes> rsa_raw(const rsa_public& key, view prime, view data, random_source& random);

    // The scheme is OAEP with a hash and a label, or RSAES. Empty where the data is too long, or no padding is found.
    std::optional<bytes> rsa_encrypt(
        const rsa_public& key,
        uint16_t scheme,
        uint16_t hash,
        view label,
        view data,
        random_source& random
    );

    std::optional<bytes> rsa_decrypt(
        const rsa_public& key,
        view prime,
        uint16_t scheme,
        uint16_t hash,
        view label,
        view data,
        random_source& random
    );

    // The scheme is RSASSA or RSAPSS.
    bytes rsa_sign(
        const rsa_public& key,
        view prime,
        uint16_t scheme,
        uint16_t hash,
        view digest,
        random_source& random
    );

    bool rsa_verify(const rsa_public& key, uint16_t scheme, uint16_t hash, view digest, view signature);

    // A point of a curve, each coordinate with as many bytes as the curve's prime has.
    struct ecc_point
    {
        bytes x{};
        bytes y{};

        bool operator==(const ecc_point&) const = default;
    };

    struct ecc_signature
    {
        bytes r{};
        bytes s{};
    };

    struct ecc_curve
    {
        uint16_t id{};
        uint16_t key_bits{};
        bytes p{};
        bytes a{};
        bytes b{};
        ecc_point generator{};
        bytes n{};
        bytes h{};
    };

    constexpr std::array ecc_curves{curve::nist_p256, curve::nist_p384};
    constexpr size_t largest_ecc_number = 48;

    // 0 for a curve the TPM does not have.
    size_t ecc_number_size(uint16_t curve);
    ecc_curve describe_curve(uint16_t curve);

    // A private number between 1 and the curve's order (FIPS 186-4, B.4.1).
    bytes generate_ecc_private(uint16_t curve, random_source& random);
    bool is_on_curve(uint16_t curve, const ecc_point& point);

    // Empty where the number or the point is none of the curve's.
    std::optional<ecc_point> multiply(uint16_t curve, view number, const ecc_point& point, random_source& random);
    std::optional<ecc_point> multiply_generator(uint16_t curve, view number, random_source& random);
    ecc_signature ecdsa_sign(uint16_t curve, view number, view digest, random_source& random);
    bool ecdsa_verify(uint16_t curve, const ecc_point& key, view digest, const ecc_signature& signature);
}
