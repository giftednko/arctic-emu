#pragma once

#include "tpm_crypto.hpp"

#include <cstdint>
#include <optional>
#include <vector>

// The structures of part 2 of the library specification that commands bring and responses take away. A read function
// takes one out of a command and ends the command where a field has a value the TPM does not know.
namespace sogen::tpm
{
    constexpr size_t largest_authorization = largest_digest;
    constexpr size_t largest_symmetric_key = 32;
    constexpr size_t largest_rsa_key = 384;
    constexpr size_t largest_sealed_data = 128;
    constexpr size_t largest_input_buffer = 1024;
    constexpr uint32_t pcr_count = 24;
    constexpr uint8_t pcr_select_size = (pcr_count + 7) / 8;

    // An algorithm with its hash. For the XOR of a parent of derived objects also the function it derives with.
    struct scheme
    {
        uint16_t id{alg::null};
        uint16_t hash{alg::null};
        uint16_t kdf{alg::null};

        bool operator==(const scheme&) const = default;

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(self.id, self.hash, self.kdf);
        }
    };

    // TPMT_PUBLIC
    struct public_area
    {
        uint16_t type{alg::null};
        uint16_t name_algorithm{alg::null};
        uint32_t attributes{};
        bytes policy{};
        symmetric_definition symmetric{};
        scheme signs_with{};
        uint16_t key_bits{};
        uint32_t exponent{};
        uint16_t curve{curve::none};
        scheme kdf{};
        bytes unique{};
        ecc_point point{};

        bool has(const uint32_t attribute) const
        {
            return (this->attributes & attribute) == attribute;
        }

        // A key that keeps other objects, or - of the type that has only a secret - one that they are derived from.
        bool is_parent() const
        {
            return this->has(object_attribute::restricted | object_attribute::decrypt);
        }

        bool derives() const
        {
            return this->type == alg::keyedhash && this->is_parent();
        }

        rsa_public rsa_key() const
        {
            return {.modulus = this->unique, .exponent = this->exponent == 0 ? default_rsa_exponent : this->exponent};
        }

        void write(writer& out) const;
        bytes marshalled() const;

        // The hash of the area behind the number of the algorithm that made it. Empty where the area has no algorithm.
        bytes name() const;

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(
                self.type,
                self.name_algorithm,
                self.attributes,
                self.policy,
                self.symmetric,
                self.signs_with,
                self.key_bits,
                self.exponent,
                self.curve,
                self.kdf,
                self.unique,
                self.point.x,
                self.point.y
            );
        }
    };

    // TPMT_SENSITIVE
    struct sensitive_area
    {
        uint16_t type{alg::null};
        bytes authorization{};
        bytes seed{};
        bytes secret{};

        bytes marshalled() const;

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(self.type, self.authorization, self.seed, self.secret);
        }
    };

    // TPMS_NV_PUBLIC
    struct nv_public
    {
        uint32_t index{};
        uint16_t name_algorithm{alg::null};
        uint32_t attributes{};
        bytes policy{};
        uint16_t size{};

        bool has(const uint32_t attribute) const
        {
            return (this->attributes & attribute) == attribute;
        }

        uint32_t type() const
        {
            return nv_attribute::type_of(this->attributes);
        }

        bytes marshalled() const;
        bytes name() const;

        template <typename Self, typename Visitor>
        static void visit(Self& self, const Visitor& visitor)
        {
            visitor(self.index, self.name_algorithm, self.attributes, self.policy, self.size);
        }
    };

    // TPMS_PCR_SELECTION, with a bit for each PCR.
    struct pcr_selection
    {
        uint16_t hash{alg::null};
        uint32_t pcrs{};
    };

    using pcr_selections = std::vector<pcr_selection>;

    // TPMT_SIGNATURE. The value is the RSA signature, the HMAC, or the first of the two numbers of an elliptic one.
    struct signature
    {
        uint16_t scheme{alg::null};
        uint16_t hash{alg::null};
        bytes value{};
        bytes second{};
    };

    // TPMT_TK_...: what the TPM has found out once and may be told again.
    struct ticket
    {
        uint16_t tag{};
        uint32_t hierarchy{rh::null};
        bytes digest{};
    };

    struct sensitive_create
    {
        bytes authorization{};
        bytes data{};
    };

    bytes without_trailing_zeros(view data);

    // Runs a function over the content of a buffer that has its size in front, all of which it has to take.
    template <typename Function>
    auto read_sized(reader& in, const Function& function)
    {
        const auto content = in.sized();
        require(!content.empty(), rc::size);

        reader inner{content};
        auto result = function(inner);

        require(inner.empty(), rc::size);

        return result;
    }

    enum class null_allowed : uint8_t
    {
        no,
        yes,
    };

    uint16_t read_hash_algorithm(reader& in, null_allowed null = null_allowed::no);
    bytes read_digest(reader& in);
    bytes read_authorization(reader& in);
    bytes read_buffer(reader& in);
    bool read_yes_no(reader& in);

    // The definition an object has, and the one of a session, which may be XOR.
    symmetric_definition read_object_symmetric(reader& in, null_allowed null);
    symmetric_definition read_session_symmetric(reader& in);
    scheme read_keyedhash_scheme(reader& in);
    scheme read_rsa_scheme(reader& in);
    scheme read_ecc_scheme(reader& in);
    scheme read_kdf_scheme(reader& in);
    scheme read_signature_scheme(reader& in);
    scheme read_rsa_decrypt_scheme(reader& in);
    ecc_point read_point(reader& in);

    // The parameters of a type of object without the rest of its public area.
    public_area read_public_parameters(reader& in);
    public_area read_public(reader& in, null_allowed null_name = null_allowed::no);
    sensitive_area read_sensitive(reader& in);
    sensitive_create read_sensitive_create(reader& in);
    nv_public read_nv_public(reader& in);
    pcr_selections read_pcr_selections(reader& in);
    signature read_signature(reader& in);
    ticket read_ticket(reader& in, std::initializer_list<uint16_t> tags);

    void write_symmetric(writer& out, const symmetric_definition& definition);
    void write_pcr_selections(writer& out, const pcr_selections& selections);
    void write_signature(writer& out, const signature& signature);
    void write_ticket(writer& out, const ticket& ticket);
    void write_point(writer& out, const ecc_point& point);

    // The parameters of a scheme that has a hash or nothing.
    void write_scheme(writer& out, const scheme& scheme);
}
