#include "tpm_objects.hpp"

#include <algorithm>
#include <functional>

namespace sogen::tpm
{
    namespace
    {
        namespace oa = object_attribute;

        constexpr size_t iv_size = aes_block;

        bool is_signature_scheme(const uint16_t type, const uint16_t scheme)
        {
            switch (type)
            {
            case alg::rsa:
                return scheme == alg::rsassa || scheme == alg::rsapss;
            case alg::ecc:
                return scheme == alg::ecdsa;
            case alg::keyedhash:
                return scheme == alg::hmac;
            default:
                return false;
            }
        }

        bool is_encryption_scheme(const uint16_t type, const uint16_t scheme)
        {
            return type == alg::rsa ? scheme == alg::rsaes || scheme == alg::oaep : scheme == alg::ecdh;
        }

        bool is_prime(const uint32_t number)
        {
            for (uint32_t divisor = 2; uint64_t{divisor} * divisor <= number; ++divisor)
            {
                if (number % divisor == 0)
                {
                    return false;
                }
            }

            return number > 1;
        }

        // The largest secret a key of this type and scheme may be given, or 0 for a scheme it cannot have.
        size_t most_secret(const public_area& area)
        {
            return area.signs_with.id == alg::null ? largest_sealed_data : block_size(area.signs_with.hash);
        }

        bytes unique_of(const public_area& area, const sensitive_area& secret)
        {
            return area.is_parent() ? hmac(area.name_algorithm, secret.seed, {secret.secret})
                                    : digest(area.name_algorithm, {secret.seed, secret.secret});
        }

        void check_asymmetric_scheme(const public_area& area)
        {
            const auto signs = area.has(oa::sign);
            const auto decrypts = area.has(oa::decrypt);
            const auto restricted = area.has(oa::restricted);
            const auto scheme = area.signs_with.id;

            if (signs == decrypts)
            {
                require(scheme == alg::null, rc::scheme);
            }
            else if (signs)
            {
                require(is_signature_scheme(area.type, scheme) || (scheme == alg::null && !restricted), rc::scheme);
            }
            else
            {
                require(scheme == alg::null || (!restricted && is_encryption_scheme(area.type, scheme)), rc::scheme);
            }

            require(area.is_parent() || area.symmetric.algorithm == alg::null, rc::symmetric);
            require(area.type != alg::ecc || area.kdf.id == alg::null, rc::kdf);
        }

        void check_keyedhash_scheme(const public_area& area)
        {
            const auto& scheme = area.signs_with;

            if (area.has(oa::sign) == area.has(oa::decrypt))
            {
                require(scheme.id == alg::null, rc::scheme);
            }
            else if (area.has(oa::sign))
            {
                require(scheme.id == alg::hmac, rc::scheme);
            }
            else
            {
                require(
                    scheme.id == alg::xor_ && (!area.has(oa::restricted) || scheme.kdf == alg::kdf1_sp800_108),
                    rc::scheme
                );
            }
        }

        rsa_pair create_rsa(const public_area& area, random_source& random)
        {
            const auto exponent = area.rsa_key().exponent;
            require(exponent >= default_rsa_exponent && exponent <= INT32_MAX && is_prime(exponent), rc::range);

            return generate_rsa(area.key_bits, exponent, random);
        }

        bytes create_symmetric_key(const public_area& area, const sensitive_create& wanted, random_source& random)
        {
            const size_t size = area.symmetric.key_bits / 8;

            if (area.has(oa::sensitive_data_origin))
            {
                return random.take(size);
            }

            require(wanted.data.size() == size, rc::key_size);

            return wanted.data;
        }

        bytes create_keyedhash_secret(const public_area& area, const sensitive_create& wanted, random_source& random)
        {
            if (!area.has(oa::sensitive_data_origin))
            {
                require(wanted.data.size() <= most_secret(area), rc::size);
                return wanted.data;
            }

            const auto algorithm = area.signs_with.hash == alg::null ? area.name_algorithm : area.signs_with.hash;

            return random.take(digest_size(algorithm));
        }

        // The keys a seed gives for what leaves the TPM: one that hides it, and one that seals it.
        bytes hiding_key(
            const uint16_t algorithm,
            const symmetric_definition& symmetric,
            const view seed,
            const view name
        )
        {
            return kdfa(algorithm, seed, "STORAGE", name, {}, symmetric.key_bits);
        }

        bytes seal_of(const uint16_t algorithm, const view seed, const view content, const view name)
        {
            const auto key = kdfa(algorithm, seed, "INTEGRITY", {}, {}, digest_size(algorithm) * 8);
            return hmac(algorithm, key, {content, name});
        }

        bytes derive_ecc_secret(
            const public_area& key,
            const std::string_view label,
            const ecc_point& shared,
            const ecc_point& ephemeral
        )
        {
            return kdfe(
                key.name_algorithm, shared.x, label, ephemeral.x, key.point.x, digest_size(key.name_algorithm) * 8
            );
        }

        // The label of OAEP is a string with its end.
        bytes oaep_label(const std::string_view label)
        {
            bytes data{label.begin(), label.end()};
            data.push_back(0);

            return data;
        }
    }

    // --[ What there can be ]-----------------------------------------------------------------------------------------

    void check_attributes(const object* parent, const public_area& area)
    {
        require(area.name_algorithm != alg::null, rc::hash);
        require(area.policy.empty() || area.policy.size() == digest_size(area.name_algorithm), rc::size);

        const auto fixed_tpm = area.has(oa::fixed_tpm);

        if (parent == nullptr || parent->area.has(oa::fixed_tpm))
        {
            require(area.has(oa::fixed_parent) == fixed_tpm, rc::attributes);
        }
        else
        {
            require(!fixed_tpm, rc::attributes);
        }

        if (area.has(oa::sign) == area.has(oa::decrypt))
        {
            require(!area.has(oa::restricted), rc::attributes);
            require(area.type == alg::keyedhash || area.has(oa::sign), rc::attributes);
        }

        require(!fixed_tpm || !area.has(oa::encrypted_duplication), rc::attributes);

        if (parent != nullptr && !parent->area.has(oa::fixed_tpm))
        {
            require(area.has(oa::encrypted_duplication) == parent->area.has(oa::encrypted_duplication), rc::attributes);
        }

        if (parent != nullptr && parent->area.derives())
        {
            require(fixed_tpm == parent->area.has(oa::fixed_tpm) && area.has(oa::fixed_parent), rc::attributes);
        }

        check_scheme(parent, area);
    }

    void check_scheme(const object* parent, const public_area& area)
    {
        switch (area.type)
        {
        case alg::symcipher:
            break;

        case alg::keyedhash:
            check_keyedhash_scheme(area);
            break;

        default:
            check_asymmetric_scheme(area);
            break;
        }

        if (!area.is_parent() || area.derives())
        {
            return;
        }

        // What is kept below a parent is hidden with a stream of its cipher.
        require(area.symmetric.algorithm != alg::null && area.symmetric.mode == alg::cfb, rc::symmetric);

        if (parent != nullptr && area.has(oa::fixed_parent) && !parent->area.derives())
        {
            require(area.name_algorithm == parent->area.name_algorithm, rc::hash);
            require(area.symmetric == parent->area.symmetric, rc::symmetric);
        }
    }

    void check_template(const object* parent, const public_area& area, const size_t data_size)
    {
        const auto made_here = area.has(oa::sensitive_data_origin);
        require(made_here || data_size != 0, rc::attributes);

        // What a primary key is made of besides its seed may be named in any case.
        require(!made_here || data_size == 0 || parent == nullptr, rc::attributes);

        switch (area.type)
        {
        case alg::keyedhash:
            // What is sealed is somebody's, and not made here.
            require(area.has(oa::sign) || area.has(oa::decrypt) || !made_here, rc::attributes);
            [[fallthrough]];

        case alg::symcipher:
            require(
                !area.has(oa::restricted) || made_here || (!area.has(oa::fixed_parent) && !area.has(oa::fixed_tpm)),
                rc::attributes
            );

            break;

        default:
            require(made_here, rc::attributes);
            break;
        }

        check_attributes(parent, area);
    }

    void check_keys(const public_area& area, const sensitive_area* secret, const blame& blamed, random_source& random)
    {
        const auto name_size = digest_size(area.name_algorithm);
        const auto named = name_size != 0;

        if (secret != nullptr)
        {
            require(secret->type == area.type, rc::type + blamed.secret);
            require(!named || secret->authorization.size() <= name_size, rc::size + blamed.secret);
        }

        switch (area.type)
        {
        case alg::rsa: {
            const size_t size = area.key_bits / 8;
            require(area.unique.size() == size && (area.unique.front() & 0x80) != 0, rc::key + blamed.area);

            constexpr uint32_t least_exponent = 7;

            require(area.exponent == 0 || area.exponent >= least_exponent, rc::value + blamed.area);

            if (secret != nullptr)
            {
                require(
                    secret->secret.size() * 2 == size && (secret->secret.front() & 0x80) != 0,
                    rc::key_size + blamed.secret
                );

                require(is_factor(area.unique, secret->secret), rc::binding);
            }

            break;
        }

        case alg::ecc: {
            const auto size = ecc_number_size(area.curve);

            if (secret == nullptr)
            {
                require(area.point.x.size() == size && area.point.y.size() == size, rc::key + blamed.area);
                require(!named || is_on_curve(area.curve, area.point), rc::ecc_point + blamed.area);
                break;
            }

            const auto point = secret->secret.empty() ? std::nullopt
                                                      : multiply_generator(area.curve, secret->secret, random);

            require(point.has_value(), rc::key_size + blamed.secret);
            require(!named || area.point == *point, rc::binding);
            break;
        }

        default: {
            if (secret == nullptr)
            {
                require(!named || area.unique.size() == name_size, rc::key + blamed.area);
                break;
            }

            if (area.type == alg::symcipher)
            {
                require(secret->secret.size() * 8 == area.symmetric.key_bits, rc::key_size + blamed.secret);
            }
            else
            {
                require(secret->secret.size() <= most_secret(area), rc::key_size + blamed.secret);
            }

            if (named)
            {
                require(secret->seed.size() == name_size, rc::key_size + blamed.secret);
                require(same(area.unique, unique_of(area, *secret)), rc::binding);
            }

            break;
        }
        }

        if (named && secret != nullptr && area.is_parent())
        {
            require(secret->seed.size() * 2 >= name_size && secret->seed.size() <= name_size, rc::size + blamed.secret);
        }
    }

    // --[ Making and loading ]----------------------------------------------------------------------------------------

    sensitive_area create_keys(core& tpm, public_area& area, const sensitive_create& wanted, random_source& random)
    {
        sensitive_area made{.type = area.type, .authorization = wanted.authorization};

        switch (area.type)
        {
        case alg::rsa: {
            auto pair = create_rsa(area, random);
            area.unique = std::move(pair.modulus);
            made.secret = std::move(pair.prime);
            break;
        }

        case alg::ecc:
            made.secret = generate_ecc_private(area.curve, random);
            area.point = multiply_generator(area.curve, made.secret, tpm.kept.random).value();
            break;

        case alg::symcipher:
            made.secret = create_symmetric_key(area, wanted, random);
            break;

        default:
            made.secret = create_keyedhash_secret(area, wanted, random);
            break;
        }

        const auto is_asymmetric = area.type == alg::rsa || area.type == alg::ecc;

        if (!is_asymmetric || area.is_parent())
        {
            made.seed = random.take(digest_size(area.name_algorithm));
        }

        if (!is_asymmetric)
        {
            area.unique = unique_of(area, made);
        }

        return made;
    }

    bytes qualified_name(const uint16_t algorithm, const view parent_name, const view name)
    {
        return join({numbers(algorithm), digest(algorithm, {parent_name, name})});
    }

    object load_object(const core& tpm, const uint32_t parent_handle, public_area area, sensitive_area secret)
    {
        const auto below_object = handle::type_of(parent_handle) != handle::permanent;
        const auto* parent = below_object ? &tpm.find_object(parent_handle) : nullptr;
        object loaded{};

        loaded.name = area.name();
        loaded.qualified_name = qualified_name(area.name_algorithm, tpm.qualified_name_of(parent_handle), loaded.name);
        loaded.hierarchy = parent != nullptr ? parent->hierarchy : parent_handle;
        loaded.st_clear = area.has(oa::st_clear) || (parent != nullptr && parent->st_clear);
        loaded.area = std::move(area);
        loaded.sensitive = std::move(secret);

        return loaded;
    }

    // --[ Outside of the TPM ]----------------------------------------------------------------------------------------

    bytes sized(const view content)
    {
        writer out{};
        out.put_sized(content);

        return out.data();
    }

    sensitive_area read_sized_sensitive(const view content)
    {
        reader in{content};
        auto area = read_sized(in, read_sensitive);

        require(in.empty(), rc::size);

        return area;
    }

    bytes wrap_outer(
        const uint16_t algorithm,
        const symmetric_definition& symmetric,
        const view seed,
        const view name,
        const view content
    )
    {
        std::array<uint8_t, iv_size> no_iv{};
        const auto hidden = aes_crypt(alg::cfb, hiding_key(algorithm, symmetric, seed, name), no_iv, content, true);

        return join({sized(seal_of(algorithm, seed, hidden, name)), hidden});
    }

    bytes unwrap_outer(
        const uint16_t algorithm,
        const symmetric_definition& symmetric,
        const view seed,
        const view name,
        const view wrapped
    )
    {
        reader in{wrapped};
        const auto seal = in.sized(largest_digest);
        const auto hidden = in.rest();

        require(same(seal, seal_of(algorithm, seed, hidden, name)), rc::integrity);

        std::array<uint8_t, iv_size> no_iv{};

        return aes_crypt(alg::cfb, hiding_key(algorithm, symmetric, seed, name), no_iv, hidden, false);
    }

    bytes wrap(core& tpm, const object& parent, const view name, const sensitive_area& secret)
    {
        const auto& seed = parent.sensitive->seed;
        const auto algorithm = parent.area.name_algorithm;
        auto iv = tpm.kept.random.take(iv_size);
        const auto front = sized(iv);

        const auto hidden = aes_crypt(
            alg::cfb, hiding_key(algorithm, parent.area.symmetric, seed, name), iv, sized(secret.marshalled()), true
        );

        const auto content = join({front, hidden});

        return join({sized(seal_of(algorithm, seed, content, name)), content});
    }

    sensitive_area unwrap(const object& parent, const view name, const view wrapped)
    {
        const auto& seed = parent.sensitive->seed;
        const auto algorithm = parent.area.name_algorithm;
        reader in{wrapped};
        const auto seal = in.sized(largest_digest);

        require(same(seal, seal_of(algorithm, seed, in.rest(), name)), rc::integrity);

        auto iv = in.sized_bytes(iv_size);
        require(iv.size() == iv_size, rc::size);

        return read_sized_sensitive(
            aes_crypt(alg::cfb, hiding_key(algorithm, parent.area.symmetric, seed, name), iv, in.rest(), false)
        );
    }

    shared_secret share_secret(core& tpm, const public_area& key, const std::string_view label)
    {
        auto& random = tpm.kept.random;

        require(key.has(oa::decrypt), rc::attributes);

        if (key.type == alg::rsa)
        {
            auto secret = random.take(digest_size(key.name_algorithm));
            auto sealed = rsa_encrypt(key.rsa_key(), alg::oaep, key.name_algorithm, oaep_label(label), secret, random);

            require(sealed.has_value(), rc::key);

            return {.secret = std::move(secret), .sealed = std::move(*sealed)};
        }

        require(key.type == alg::ecc, rc::key);

        const auto number = generate_ecc_private(key.curve, random);
        const auto ephemeral = multiply_generator(key.curve, number, random);
        const auto shared = multiply(key.curve, number, key.point, random);

        require(ephemeral.has_value() && shared.has_value(), rc::key);

        writer sealed{};
        write_point(sealed, *ephemeral);

        return {.secret = derive_ecc_secret(key, label, *shared, *ephemeral), .sealed = sealed.data()};
    }

    bytes recover_secret(core& tpm, const object& key, const std::string_view label, const view sealed)
    {
        auto& random = tpm.kept.random;
        const auto& area = key.area;

        if (area.type == alg::rsa)
        {
            const auto given = area.signs_with.id;
            require(given == alg::null || given == alg::oaep, rc::scheme);

            const auto hash = given == alg::null ? area.name_algorithm : area.signs_with.hash;

            require(sealed.size() == area.unique.size(), rc::size);

            auto secret = rsa_decrypt(
                area.rsa_key(), key.sensitive->secret, alg::oaep, hash, oaep_label(label), sealed, random
            );

            require(secret.has_value() && secret->size() <= digest_size(hash), rc::value);

            return std::move(*secret);
        }

        require(area.type == alg::ecc, rc::type);

        reader in{sealed};
        auto ephemeral = read_point(in);

        require(in.empty(), rc::size);

        const auto shared = multiply(area.curve, key.sensitive->secret, ephemeral, random);
        require(shared.has_value(), rc::ecc_point);

        return derive_ecc_secret(area, label, *shared, ephemeral);
    }

    // --[ Signatures ]------------------------------------------------------------------------------------------------

    std::optional<scheme> choose_signature_scheme(const object* key, const scheme& wanted)
    {
        if (key == nullptr)
        {
            return scheme{};
        }

        const auto& own = key->area.signs_with;
        const auto chosen = own.id == alg::null ? wanted : own;
        const auto fits = own.id == alg::null || wanted.id == alg::null || wanted == own;

        return fits && is_signature_scheme(key->area.type, chosen.id) ? std::optional{chosen} : std::nullopt;
    }

    signature sign_digest(core& tpm, const object* key, const scheme& chosen, const view digest)
    {
        if (key == nullptr)
        {
            return {};
        }

        auto& random = tpm.kept.random;
        const auto& secret = key->sensitive->secret;
        signature result{.scheme = chosen.id, .hash = chosen.hash};

        switch (chosen.id)
        {
        case alg::hmac:
            result.value = hmac(chosen.hash, secret, {digest});
            break;

        case alg::ecdsa: {
            auto pair = ecdsa_sign(key->area.curve, secret, digest, random);
            result.value = std::move(pair.r);
            result.second = std::move(pair.s);
            break;
        }

        default:
            require(digest.size() == digest_size(chosen.hash), rc::size);
            result.value = rsa_sign(key->area.rsa_key(), secret, chosen.id, chosen.hash, digest, random);
            break;
        }

        return result;
    }

    void verify_signature(core&, const object& key, const view digest, const signature& signature)
    {
        require(signature.scheme != alg::null && is_signature_scheme(key.area.type, signature.scheme), rc::scheme);

        auto valid = false;

        switch (signature.scheme)
        {
        case alg::hmac:
            require(key.sensitive.has_value(), rc::handle);
            valid = same(signature.value, hmac(signature.hash, key.sensitive->secret, {digest}));
            break;

        case alg::ecdsa:
            valid = ecdsa_verify(key.area.curve, key.area.point, digest, {.r = signature.value, .s = signature.second});
            break;

        default:
            valid = rsa_verify(key.area.rsa_key(), signature.scheme, signature.hash, digest, signature.value);
            break;
        }

        require(valid, rc::signature);
    }

    bool looks_generated(const view data)
    {
        const auto mark = numbers(generated_value);
        return data.size() >= mark.size() && same(data.first(mark.size()), mark);
    }
}
