#include "tpm_client.hpp"

#include <tpm_objects.hpp>

#include <gtest/gtest.h>

namespace sogen::test
{
    namespace alg = tpm::alg;
    namespace cc = tpm::cc;
    namespace oa = tpm::object_attribute;
    namespace rc = tpm::rc;
    namespace rh = tpm::rh;
    namespace sa = tpm::session_attribute;
    using tpm::bytes;
    using tpm::view;

    const tpm::persistent_state& new_tpm()
    {
        static const auto made = tpm::manufacture(as_bytes("a TPM of the tests"));
        return made;
    }

    bytes from_hex(const std::string_view text)
    {
        bytes data{};

        for (size_t i = 0; i + 1 < text.size(); i += 2)
        {
            data.push_back(static_cast<uint8_t>(std::stoi(std::string{text.substr(i, 2)}, nullptr, 16)));
        }

        return data;
    }

    std::string to_hex(const view data)
    {
        constexpr std::string_view digits{"0123456789abcdef"};
        std::string text{};

        for (const auto byte : data)
        {
            text += digits[byte >> 4];
            text += digits[byte & 0xF];
        }

        return text;
    }

    view as_bytes(const std::string_view text)
    {
        return {reinterpret_cast<const uint8_t*>(text.data()), text.size()};
    }

    bytes sized(const view data)
    {
        return tpm::writer{}.put_sized(data).data();
    }

    tpm_client::tpm_client(tpm::persistent_state kept)
        : chip(std::move(kept))
    {
        this->chip.power_on();
    }

    void tpm_client::start(const uint16_t kind)
    {
        ASSERT_EQ(this->run(cc::startup, {}, tpm::numbers(kind)).code, rc::success);
    }

    void tpm_client::restart(const uint16_t kind)
    {
        this->chip = tpm::core{std::move(this->chip.kept)};
        this->chip.power_on();
        this->start(kind);
    }

    tpm_answer tpm_client::send(
        const uint32_t code,
        const std::vector<uint32_t>& handles,
        const view authorizations,
        const view parameters
    )
    {
        tpm::writer body{};

        for (const auto handle : handles)
        {
            body.put(handle);
        }

        const auto has_sessions = !authorizations.empty();

        if (has_sessions)
        {
            body.put(static_cast<uint32_t>(authorizations.size())).put_bytes(authorizations);
        }

        body.put_bytes(parameters);

        const auto tag = has_sessions ? tpm::tag::sessions : tpm::tag::no_sessions;
        const auto size = static_cast<uint32_t>(tpm::header_size + body.size());
        const auto& command = this->sent.emplace_back(tpm::join({tpm::numbers(tag, size, code), body.data()}));
        const auto response = this->chip.execute(command, this->locality);

        tpm::reader in{response};
        const auto answer_tag = in.get<uint16_t>();

        EXPECT_EQ(in.get<uint32_t>(), response.size());

        tpm_answer answer{.code = in.get<uint32_t>()};
        EXPECT_EQ(answer_tag, answer.code == rc::success ? tag : tpm::tag::no_sessions);

        if (answer.code == rc::success)
        {
            this->succeeded.insert(code);
        }

        const auto* description = tpm::find_command(code);

        if (answer.code == rc::success && description && description->has(tpm::flag::returns_handle))
        {
            answer.handle = in.get<uint32_t>();
        }

        answer.parameters = {in.rest().begin(), in.rest().end()};

        return answer;
    }

    tpm_answer tpm_client::run(const uint32_t code, const std::vector<uint32_t>& handles, const view parameters)
    {
        return this->send(code, handles, {}, parameters);
    }

    tpm_answer tpm_client::run(
        const uint32_t code,
        const std::vector<uint32_t>& handles,
        const view parameters,
        const std::vector<tpm_authorization>& authorizations
    )
    {
        tpm::writer area{};

        for (const auto& entry : authorizations)
        {
            area.put(entry.handle).put_sized(entry.nonce).put(entry.attributes).put_sized(entry.secret);
        }

        auto answer = this->send(code, handles, area.data(), parameters);

        if (answer.code == rc::success)
        {
            // What is behind the parameters is of the sessions.
            const auto whole = std::move(answer.parameters);
            tpm::reader in{whole};
            const auto content = in.take(in.get<uint32_t>());

            answer.parameters = {content.begin(), content.end()};
        }

        return answer;
    }

    tpm_answer tpm_client::run_empty(const uint32_t code, const std::vector<uint32_t>& handles, const view parameters)
    {
        return this->run(code, handles, parameters, {{}});
    }

    tpm_answer tpm_client::run_in(
        tpm_session& session,
        const uint32_t code,
        const std::vector<uint32_t>& handles,
        const view parameters,
        const view secret,
        const uint8_t attributes
    )
    {
        constexpr uint16_t key_bits = 128;

        const auto hash = session.hash;
        const auto key = tpm::join({session.key, secret});
        const auto proves_with = session.bound ? session.key : key;

        const auto crypt = [&](bytes& content, const view newer, const view older, const bool encrypt) {
            auto material = tpm::kdfa(hash, key, "CFB", newer, older, key_bits + 8 * tpm::aes_block);
            const auto size = std::min<size_t>(tpm::reader{content}.get<uint16_t>(), content.size() - sizeof(uint16_t));
            const auto first = std::span{content}.subspan(sizeof(uint16_t), size);

            const auto done = tpm::aes_crypt(
                alg::cfb, view{material}.first(key_bits / 8), std::span{material}.subspan(key_bits / 8), first, encrypt
            );

            std::ranges::copy(done, first.begin());
        };

        session.from_caller = tpm::digest(hash, {session.from_caller, tpm::numbers(code)});

        bytes content{parameters.begin(), parameters.end()};

        if ((attributes & sa::decrypt) != 0)
        {
            crypt(content, session.from_caller, session.from_tpm, true);
        }

        std::vector<bytes> names{};
        bytes all_names{};

        for (const auto handle : handles)
        {
            all_names = tpm::join({all_names, this->chip.name_of(handle)});
        }

        const auto command = tpm::digest(hash, {tpm::numbers(code), all_names, content});

        const auto proof = tpm::hmac(
            hash, proves_with, {command, session.from_caller, session.from_tpm, tpm::numbers(attributes)}
        );

        const auto area =
            tpm::writer{}.put(session.handle).put_sized(session.from_caller).put(attributes).put_sized(proof).data();

        auto answer = this->send(code, handles, area, content);

        if (answer.code != rc::success)
        {
            return answer;
        }

        const auto whole = std::move(answer.parameters);
        tpm::reader in{whole};
        const auto returned = in.take(in.get<uint32_t>());

        answer.parameters = {returned.begin(), returned.end()};
        session.from_tpm = in.sized_bytes();

        const auto answered = in.get<uint8_t>();
        const auto response = tpm::digest(hash, {tpm::numbers(rc::success, code), answer.parameters});

        const auto expected = tpm::hmac(
            hash, proves_with, {response, session.from_tpm, session.from_caller, tpm::numbers(answered)}
        );

        EXPECT_EQ(to_hex(in.sized_bytes()), to_hex(expected))
            << "the response's HMAC of the command " << std::hex << code;

        if ((attributes & sa::encrypt) != 0)
        {
            crypt(answer.parameters, session.from_tpm, session.from_caller, false);
        }

        return answer;
    }

    tpm_session tpm_client::start_session(const uint8_t kind, const bool encrypts, const uint16_t hash)
    {
        tpm_session session{.hash = hash, .encrypts = encrypts, .from_caller = bytes(tpm::smallest_nonce, 0x5A)};
        tpm::writer out{};

        out.put_sized(session.from_caller).put_sized({}).put(kind);

        tpm::write_symmetric(
            out, encrypts ? tpm::symmetric_definition{alg::aes, 128, alg::cfb} : tpm::symmetric_definition{}
        );

        out.put(hash);

        const auto answer = this->run(cc::start_auth_session, {rh::null, rh::null}, out.data());
        EXPECT_EQ(answer.code, rc::success);

        session.handle = answer.handle;
        session.from_tpm = answer.code == rc::success ? answer.read().sized_bytes() : bytes{};

        return session;
    }

    tpm_session tpm_client::start_bound_session(
        const uint32_t salt_key,
        const uint32_t entity,
        const view secret,
        const bool encrypts
    )
    {
        tpm_session session{.encrypts = encrypts, .from_caller = bytes(tpm::smallest_nonce, 0x33)};
        const auto salt = tpm::share_secret(this->chip, this->chip.find_object(salt_key).area, "SECRET");
        tpm::writer out{};

        out.put_sized(session.from_caller).put_sized(salt.sealed).put(hmac_session);

        tpm::write_symmetric(
            out, encrypts ? tpm::symmetric_definition{alg::aes, 128, alg::cfb} : tpm::symmetric_definition{}
        );

        out.put(session.hash);

        const auto answer = this->run(cc::start_auth_session, {salt_key, entity}, out.data());
        EXPECT_EQ(answer.code, rc::success);

        session.handle = answer.handle;
        session.from_tpm = answer.code == rc::success ? answer.read().sized_bytes() : bytes{};

        session.key = tpm::kdfa(
            session.hash, tpm::join({secret, salt.secret}), "ATH", session.from_tpm, session.from_caller, 256
        );

        return session;
    }

    bytes tpm_client::policy_digest(const tpm_session& session)
    {
        const auto answer = this->run(cc::policy_get_digest, {session.handle});
        EXPECT_EQ(answer.code, rc::success);

        return answer.code == rc::success ? answer.read().sized_bytes() : bytes{};
    }

    tpm_answer tpm_client::create_primary(
        const uint32_t hierarchy,
        const tpm::public_area& wanted,
        const view password,
        const view data
    )
    {
        return this->run_empty(cc::create_primary, {hierarchy}, creation(wanted, password, data));
    }

    bytes tpm_client::pcr(const uint16_t algorithm, const uint32_t number)
    {
        const auto answer = this->run(cc::pcr_read, {}, selection(algorithm, 1U << number));
        EXPECT_EQ(answer.code, rc::success);

        auto in = answer.read();
        in.take(sizeof(uint32_t));
        tpm::read_pcr_selections(in);

        return in.get<uint32_t>() == 1 ? in.sized_bytes() : bytes{};
    }

    namespace
    {
        constexpr uint32_t of_this_tpm = oa::fixed_tpm | oa::fixed_parent | oa::sensitive_data_origin
            | oa::user_with_auth;
    }

    tpm::public_area ecc_storage_key(const uint16_t curve)
    {
        return {
            .type = alg::ecc,
            .name_algorithm = alg::sha256,
            .attributes = of_this_tpm | oa::restricted | oa::decrypt | oa::no_da,
            .symmetric = {alg::aes, 128, alg::cfb},
            .curve = curve,
        };
    }

    tpm::public_area ecc_signing_key(const uint16_t curve)
    {
        return {
            .type = alg::ecc,
            .name_algorithm = alg::sha256,
            .attributes = of_this_tpm | oa::sign | oa::no_da,
            .signs_with = {.id = alg::ecdsa, .hash = curve == tpm::curve::nist_p256 ? alg::sha256 : alg::sha384},
            .curve = curve,
        };
    }

    tpm::public_area rsa_signing_key(const uint16_t scheme)
    {
        return {
            .type = alg::rsa,
            .name_algorithm = alg::sha256,
            .attributes = of_this_tpm | oa::sign | oa::no_da | (scheme == alg::null ? oa::decrypt : 0),
            .signs_with = {.id = scheme, .hash = scheme == alg::null ? alg::null : alg::sha256},
            .key_bits = 2048,
        };
    }

    tpm::public_area secret_data()
    {
        return {
            .type = alg::keyedhash,
            .name_algorithm = alg::sha256,
            .attributes = oa::fixed_tpm | oa::fixed_parent | oa::user_with_auth,
        };
    }

    bytes creation(const tpm::public_area& wanted, const view password, const view data)
    {
        return tpm::writer{}
            .put_sized(tpm::join({sized(password), sized(data)}))
            .put_sized(wanted.marshalled())
            .put_sized({})
            .put(uint32_t{0})
            .data();
    }

    bytes selection(const uint16_t algorithm, const uint32_t pcrs)
    {
        tpm::writer out{};
        tpm::write_pcr_selections(out, {{.hash = algorithm, .pcrs = pcrs}});

        return out.data();
    }
}
