#pragma once

#include "tpm_core.hpp"

// What the commands on objects share: which objects there can be, how one is made and loaded, how it is kept outside of
// the TPM, how a secret comes to the owner of a key, and signatures.
namespace sogen::tpm
{
    // Trouble with an object is given the number of the parameter it came in: its public area's or its private one's.
    struct blame
    {
        uint32_t area{};
        uint32_t secret{};
    };

    // Whether an object can be what its attributes and its scheme say, below a parent or in a hierarchy (where there is
    // none).
    void check_attributes(const object* parent, const public_area& area);
    void check_scheme(const object* parent, const public_area& area);

    // Whether the two halves of an object belong together, and are keys at all.
    void check_keys(const public_area& area, const sensitive_area* secret, const blame& blamed, random_source& random);

    // Makes the keys of a new object from random numbers of a source, which gives the same key again where it gives the
    // same numbers. The public area gets its unique field, and the private one comes back.
    sensitive_area create_keys(core& tpm, public_area& area, const sensitive_create& wanted, random_source& random);

    // What makes a new object where a program has asked for one: the checks of its template.
    void check_template(const object* parent, const public_area& area, size_t data_size);

    object load_object(const core& tpm, uint32_t parent_handle, public_area area, sensitive_area secret);
    bytes qualified_name(uint16_t algorithm, view parent_name, view name);

    // An object's private area as it leaves the TPM below a parent: sealed with the parent's seed.
    bytes wrap(core& tpm, const object& parent, view name, const sensitive_area& secret);
    sensitive_area unwrap(const object& parent, view name, view wrapped);

    // The outer wrapping by itself, with a seed that two TPMs share, for a duplicate and for a credential.
    bytes wrap_outer(uint16_t algorithm, const symmetric_definition& symmetric, view seed, view name, view content);
    bytes unwrap_outer(uint16_t algorithm, const symmetric_definition& symmetric, view seed, view name, view wrapped);

    // A TPM2B_SENSITIVE and back.
    bytes sized(view content);
    sensitive_area read_sized_sensitive(view content);

    // A secret for the owner of a key alone, and how the owner finds it.
    struct shared_secret
    {
        bytes secret{};
        bytes sealed{};
    };

    shared_secret share_secret(core& tpm, const public_area& key, std::string_view label);
    bytes recover_secret(core& tpm, const object& key, std::string_view label, view sealed);

    // The scheme a key signs with where a command names one. Empty where the two do not fit.
    std::optional<scheme> choose_signature_scheme(const object* key, const scheme& wanted);
    signature sign_digest(core& tpm, const object* key, const scheme& chosen, view digest);
    void verify_signature(core& tpm, const object& key, view digest, const signature& signature);

    // Whether data that is to be signed begins as something the TPM says itself.
    bool looks_generated(view data);
}
