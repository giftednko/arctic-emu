#pragma once

#include <tpm_core.hpp>
#include <tpm_manufacturer.hpp>

#include <cstdint>
#include <set>
#include <string>
#include <string_view>
#include <vector>

// A program that talks to a TPM: it marshals commands, and it has the caller's side of the sessions.
namespace sogen::test
{
    // What a new TPM keeps. It is made once: the keys of its certificates take their time.
    const tpm::persistent_state& new_tpm();

    tpm::bytes from_hex(std::string_view text);
    std::string to_hex(tpm::view data);
    tpm::view as_bytes(std::string_view text);
    tpm::bytes sized(tpm::view data);

    struct tpm_answer
    {
        uint32_t code{};
        uint32_t handle{};
        tpm::bytes parameters{};

        tpm::reader read() const&
        {
            return tpm::reader{this->parameters};
        }

        tpm::reader read() const&& = delete;
    };

    // How a command is authorized: with a password, or in a session with the authorization value of what it is about.
    struct tpm_authorization
    {
        uint32_t handle{tpm::rh::password};
        tpm::bytes nonce{};
        uint8_t attributes{};
        tpm::bytes secret{};
    };

    // The caller's side of a session.
    struct tpm_session
    {
        uint32_t handle{};
        uint16_t hash{tpm::alg::sha256};
        bool encrypts{};

        // To the entity the next command is about: its authorization value is in the session's key already.
        bool bound{};
        tpm::bytes key{};
        tpm::bytes from_caller{};
        tpm::bytes from_tpm{};
    };

    class tpm_client
    {
      public:
        tpm::core chip;
        uint8_t locality{};

        // The commands so far, and the codes of those that have succeeded.
        std::vector<tpm::bytes> sent{};
        std::set<uint32_t> succeeded{};

        explicit tpm_client(tpm::persistent_state kept = new_tpm());

        void start(uint16_t kind = tpm::startup_clear);

        // As the reset of the machine does it: the TPM has what it keeps, and nothing else.
        void restart(uint16_t kind = tpm::startup_clear);

        tpm_answer run(uint32_t code, const std::vector<uint32_t>& handles = {}, tpm::view parameters = {});

        tpm_answer run(
            uint32_t code,
            const std::vector<uint32_t>& handles,
            tpm::view parameters,
            const std::vector<tpm_authorization>& authorizations
        );

        // With an empty password for the first handle.
        tpm_answer run_empty(uint32_t code, const std::vector<uint32_t>& handles, tpm::view parameters = {});

        // In an HMAC session, or with a policy session that needs the authorization value. The first parameters are
        // encrypted where the attributes say so, and the response's HMAC is checked: a wrong one is no success.
        tpm_answer run_in(
            tpm_session& session,
            uint32_t code,
            const std::vector<uint32_t>& handles,
            tpm::view parameters,
            tpm::view secret = {},
            uint8_t attributes = tpm::session_attribute::continue_session
        );

        tpm_session start_session(uint8_t kind, bool encrypts = false, uint16_t hash = tpm::alg::sha256);

        // One whose key comes from a secret that is sent to a key of the TPM, and from the entity it is bound to.
        tpm_session start_bound_session(uint32_t salt_key, uint32_t entity, tpm::view secret, bool encrypts);
        tpm::bytes policy_digest(const tpm_session& session);

        tpm_answer create_primary(
            uint32_t hierarchy,
            const tpm::public_area& wanted,
            tpm::view password = {},
            tpm::view data = {}
        );

        tpm::bytes pcr(uint16_t algorithm, uint32_t number);

      private:
        tpm_answer send(
            uint32_t code,
            const std::vector<uint32_t>& handles,
            tpm::view authorizations,
            tpm::view parameters
        );
    };

    constexpr uint8_t hmac_session = 0;
    constexpr uint8_t policy_session = 1;
    constexpr uint8_t trial_session = 3;

    // Templates of keys.
    tpm::public_area ecc_storage_key(uint16_t curve = tpm::curve::nist_p256);
    tpm::public_area ecc_signing_key(uint16_t curve = tpm::curve::nist_p256);
    tpm::public_area rsa_signing_key(uint16_t scheme);
    tpm::public_area secret_data();
    tpm::bytes creation(const tpm::public_area& wanted, tpm::view password = {}, tpm::view data = {});

    // A selection of PCRs of one bank.
    tpm::bytes selection(uint16_t algorithm, uint32_t pcrs);
}
