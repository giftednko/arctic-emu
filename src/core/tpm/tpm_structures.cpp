#include "tpm_structures.hpp"

namespace sogen::tpm
{
    namespace
    {
        bool is_one_of(const uint16_t value, const std::initializer_list<uint16_t> values)
        {
            return std::ranges::find(values, value) != values.end();
        }

        bytes read_ecc_number(reader& in)
        {
            return in.sized_bytes(largest_ecc_number);
        }

        // What an algorithm has behind its number: a hash, or nothing.
        scheme read_scheme(
            reader& in,
            const std::initializer_list<uint16_t> with_hash,
            const std::initializer_list<uint16_t> without_hash,
            const uint32_t unknown
        )
        {
            scheme result{.id = in.get<uint16_t>()};

            if (is_one_of(result.id, with_hash))
            {
                result.hash = read_hash_algorithm(in);
                return result;
            }

            require(is_one_of(result.id, without_hash), unknown);

            return result;
        }

        symmetric_definition read_block_cipher(reader& in, const uint16_t algorithm)
        {
            symmetric_definition result{.algorithm = algorithm, .key_bits = in.get<uint16_t>()};
            require(result.key_bits == 128 || result.key_bits == 192 || result.key_bits == 256, rc::value);
            result.mode = in.get<uint16_t>();
            require(is_one_of(result.mode, {alg::ctr, alg::ofb, alg::cbc, alg::cfb, alg::ecb, alg::null}), rc::mode);

            return result;
        }

        size_t most_secret_bytes(const uint16_t type)
        {
            switch (type)
            {
            case alg::rsa:
                return largest_rsa_key / 2;
            case alg::ecc:
                return largest_ecc_number;
            case alg::keyedhash:
                return largest_sealed_data;
            default:
                return largest_symmetric_key;
            }
        }

        uint16_t read_object_type(reader& in)
        {
            const auto type = in.get<uint16_t>();
            require(is_one_of(type, {alg::rsa, alg::keyedhash, alg::ecc, alg::symcipher}), rc::type);

            return type;
        }

        void read_parameters_into(reader& in, public_area& area)
        {
            switch (area.type)
            {
            case alg::keyedhash:
                area.signs_with = read_keyedhash_scheme(in);
                break;

            case alg::symcipher:
                area.symmetric = read_object_symmetric(in, null_allowed::no);
                break;

            case alg::rsa:
                area.symmetric = read_object_symmetric(in, null_allowed::yes);
                area.signs_with = read_rsa_scheme(in);
                area.key_bits = in.get<uint16_t>();

                require(area.key_bits == 2048 || area.key_bits == 3072, rc::value);
                area.exponent = in.get<uint32_t>();
                break;

            default:
                area.symmetric = read_object_symmetric(in, null_allowed::yes);
                area.signs_with = read_ecc_scheme(in);
                area.curve = in.get<uint16_t>();

                require(ecc_number_size(area.curve) != 0, rc::curve);
                area.kdf = read_kdf_scheme(in);
                break;
            }
        }
    }

    bytes without_trailing_zeros(const view data)
    {
        auto size = data.size();

        while (size != 0 && data[size - 1] == 0)
        {
            --size;
        }

        return {data.begin(), data.begin() + static_cast<ptrdiff_t>(size)};
    }

    // --[ Reading ]---------------------------------------------------------------------------------------------------

    uint16_t read_hash_algorithm(reader& in, const null_allowed null)
    {
        const auto algorithm = in.get<uint16_t>();
        require(digest_size(algorithm) != 0 || (algorithm == alg::null && null == null_allowed::yes), rc::hash);

        return algorithm;
    }

    bytes read_digest(reader& in)
    {
        return in.sized_bytes(largest_digest);
    }

    bytes read_authorization(reader& in)
    {
        return without_trailing_zeros(in.sized(largest_authorization));
    }

    bytes read_buffer(reader& in)
    {
        return in.sized_bytes(largest_input_buffer);
    }

    bool read_yes_no(reader& in)
    {
        const auto value = in.get<uint8_t>();
        require(value <= 1, rc::value);

        return value != 0;
    }

    symmetric_definition read_object_symmetric(reader& in, const null_allowed null)
    {
        const auto algorithm = in.get<uint16_t>();

        if (algorithm == alg::null && null == null_allowed::yes)
        {
            return {};
        }

        require(algorithm == alg::aes, rc::symmetric);

        return read_block_cipher(in, algorithm);
    }

    symmetric_definition read_session_symmetric(reader& in)
    {
        const auto algorithm = in.get<uint16_t>();

        if (algorithm == alg::null)
        {
            return {};
        }

        if (algorithm == alg::xor_)
        {
            return {.algorithm = algorithm, .mode = read_hash_algorithm(in)};
        }

        require(algorithm == alg::aes, rc::symmetric);

        return read_block_cipher(in, algorithm);
    }

    scheme read_keyedhash_scheme(reader& in)
    {
        auto result = read_scheme(in, {alg::hmac, alg::xor_}, {alg::null}, rc::value);

        if (result.id == alg::xor_)
        {
            result.kdf = in.get<uint16_t>();
            require(is_one_of(result.kdf, {alg::kdf1_sp800_108, alg::kdf1_sp800_56a, alg::mgf1, alg::null}), rc::kdf);
        }

        return result;
    }

    scheme read_rsa_scheme(reader& in)
    {
        return read_scheme(in, {alg::rsassa, alg::rsapss, alg::oaep}, {alg::rsaes, alg::null}, rc::value);
    }

    scheme read_ecc_scheme(reader& in)
    {
        return read_scheme(in, {alg::ecdsa, alg::ecdh}, {alg::null}, rc::scheme);
    }

    scheme read_kdf_scheme(reader& in)
    {
        return read_scheme(in, {alg::mgf1, alg::kdf1_sp800_56a, alg::kdf1_sp800_108}, {alg::null}, rc::kdf);
    }

    scheme read_signature_scheme(reader& in)
    {
        return read_scheme(in, {alg::hmac, alg::rsassa, alg::rsapss, alg::ecdsa}, {alg::null}, rc::scheme);
    }

    scheme read_rsa_decrypt_scheme(reader& in)
    {
        return read_scheme(in, {alg::oaep}, {alg::rsaes, alg::null}, rc::value);
    }

    ecc_point read_point(reader& in)
    {
        auto x = read_ecc_number(in);
        return {.x = std::move(x), .y = read_ecc_number(in)};
    }

    public_area read_public_parameters(reader& in)
    {
        public_area area{.type = read_object_type(in)};
        read_parameters_into(in, area);

        return area;
    }

    public_area read_public(reader& in, const null_allowed null_name)
    {
        public_area area{.type = read_object_type(in)};
        area.name_algorithm = read_hash_algorithm(in, null_name);
        area.attributes = in.get<uint32_t>();
        require((area.attributes & ~object_attribute::defined) == 0, rc::reserved_bits);
        area.policy = read_digest(in);
        read_parameters_into(in, area);

        switch (area.type)
        {
        case alg::rsa:
            area.unique = in.sized_bytes(largest_rsa_key);
            break;

        case alg::ecc:
            area.point = read_point(in);
            break;

        default:
            area.unique = read_digest(in);
            break;
        }

        return area;
    }

    sensitive_area read_sensitive(reader& in)
    {
        sensitive_area area{.type = read_object_type(in)};
        area.authorization = read_authorization(in);
        area.seed = read_digest(in);
        area.secret = in.sized_bytes(most_secret_bytes(area.type));

        return area;
    }

    sensitive_create read_sensitive_create(reader& in)
    {
        auto authorization = read_authorization(in);
        return {.authorization = std::move(authorization), .data = in.sized_bytes(largest_sealed_data)};
    }

    nv_public read_nv_public(reader& in)
    {
        nv_public area{.index = in.get<uint32_t>()};
        require(handle::type_of(area.index) == handle::nv_index, rc::value);
        area.name_algorithm = read_hash_algorithm(in);
        area.attributes = in.get<uint32_t>();
        require((area.attributes & nv_attribute::reserved) == 0, rc::reserved_bits);
        area.policy = read_digest(in);
        area.size = in.get<uint16_t>();

        return area;
    }

    pcr_selections read_pcr_selections(reader& in)
    {
        const auto count = in.get<uint32_t>();
        require(count <= hash_algorithms.size(), rc::size);

        pcr_selections selections(count);

        for (auto& selection : selections)
        {
            selection.hash = read_hash_algorithm(in);
            require(in.get<uint8_t>() == pcr_select_size, rc::value);

            for (uint32_t byte = 0; byte < pcr_select_size; ++byte)
            {
                selection.pcrs |= uint32_t{in.get<uint8_t>()} << (8 * byte);
            }
        }

        return selections;
    }

    signature read_signature(reader& in)
    {
        const auto algorithm = read_scheme(
            in, {alg::rsassa, alg::rsapss, alg::ecdsa, alg::hmac}, {alg::null}, rc::scheme
        );

        signature result{.scheme = algorithm.id, .hash = algorithm.hash};

        switch (algorithm.id)
        {
        case alg::rsassa:
        case alg::rsapss:
            result.value = in.sized_bytes(largest_rsa_key);
            break;

        case alg::ecdsa:
            result.value = read_ecc_number(in);
            result.second = read_ecc_number(in);
            break;

        case alg::hmac: {
            const auto value = in.take(digest_size(algorithm.hash));
            result.value.assign(value.begin(), value.end());
            break;
        }

        default:
            break;
        }

        return result;
    }

    ticket read_ticket(reader& in, const std::initializer_list<uint16_t> tags)
    {
        ticket result{.tag = in.get<uint16_t>()};
        require(is_one_of(result.tag, tags), rc::tag);
        result.hierarchy = in.get<uint32_t>();

        require(
            result.hierarchy == rh::owner || result.hierarchy == rh::endorsement || result.hierarchy == rh::platform
                || result.hierarchy == rh::null,
            rc::value
        );

        result.digest = read_digest(in);

        return result;
    }

    // --[ Writing ]---------------------------------------------------------------------------------------------------

    void write_symmetric(writer& out, const symmetric_definition& definition)
    {
        out.put(definition.algorithm);

        if (definition.algorithm != alg::null)
        {
            out.put(definition.key_bits).put(definition.mode);
        }
    }

    void write_scheme(writer& out, const scheme& scheme)
    {
        out.put(scheme.id);

        if (scheme.hash != alg::null)
        {
            out.put(scheme.hash);
        }

        if (scheme.id == alg::xor_)
        {
            out.put(scheme.kdf);
        }
    }

    void write_point(writer& out, const ecc_point& point)
    {
        out.put_sized(point.x).put_sized(point.y);
    }

    void write_pcr_selections(writer& out, const pcr_selections& selections)
    {
        out.put(static_cast<uint32_t>(selections.size()));

        for (const auto& selection : selections)
        {
            out.put(selection.hash).put(pcr_select_size);

            for (uint32_t byte = 0; byte < pcr_select_size; ++byte)
            {
                out.put(static_cast<uint8_t>(selection.pcrs >> (8 * byte)));
            }
        }
    }

    void write_signature(writer& out, const signature& signature)
    {
        out.put(signature.scheme);

        switch (signature.scheme)
        {
        case alg::null:
            break;

        case alg::hmac:
            out.put(signature.hash).put_bytes(signature.value);
            break;

        case alg::ecdsa:
            out.put(signature.hash).put_sized(signature.value).put_sized(signature.second);
            break;

        default:
            out.put(signature.hash).put_sized(signature.value);
            break;
        }
    }

    void write_ticket(writer& out, const ticket& ticket)
    {
        out.put(ticket.tag).put(ticket.hierarchy).put_sized(ticket.digest);
    }

    void public_area::write(writer& out) const
    {
        out.put(this->type).put(this->name_algorithm).put(this->attributes).put_sized(this->policy);

        switch (this->type)
        {
        case alg::keyedhash:
            write_scheme(out, this->signs_with);
            out.put_sized(this->unique);
            break;

        case alg::symcipher:
            write_symmetric(out, this->symmetric);
            out.put_sized(this->unique);
            break;

        case alg::rsa:
            write_symmetric(out, this->symmetric);
            write_scheme(out, this->signs_with);
            out.put(this->key_bits).put(this->exponent).put_sized(this->unique);
            break;

        default:
            write_symmetric(out, this->symmetric);
            write_scheme(out, this->signs_with);
            out.put(this->curve);
            write_scheme(out, this->kdf);
            write_point(out, this->point);
            break;
        }
    }

    bytes public_area::marshalled() const
    {
        writer out{};
        this->write(out);

        return out.data();
    }

    bytes public_area::name() const
    {
        if (this->name_algorithm == alg::null)
        {
            return {};
        }

        return join({numbers(this->name_algorithm), digest(this->name_algorithm, {this->marshalled()})});
    }

    bytes sensitive_area::marshalled() const
    {
        writer out{};
        out.put(this->type).put_sized(this->authorization).put_sized(this->seed).put_sized(this->secret);

        return out.data();
    }

    bytes nv_public::marshalled() const
    {
        writer out{};
        out.put(this->index).put(this->name_algorithm).put(this->attributes).put_sized(this->policy).put(this->size);

        return out.data();
    }

    bytes nv_public::name() const
    {
        return join({numbers(this->name_algorithm), digest(this->name_algorithm, {this->marshalled()})});
    }
}
