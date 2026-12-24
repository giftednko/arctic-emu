#pragma once

#include "uefi_secure_boot_layout.hpp"

#include <signed_data.hpp>

#include <optional>
#include <vector>

// The signature databases of secure boot (UEFI 2.10, 32.4.1): lists of certificates and digests, which the variables
// PK, KEK, db, dbx, dbt and dbr hold one behind the other.
namespace sogen::uefi
{
    using code_signing::bytes;
    using code_signing::read_field;

    struct signature
    {
        guid type{};

        // EFI_SIGNATURE_DATA: who put the signature into the database, and the signature itself.
        bytes whole{};
        bytes data{};
    };

    // Every signature of a database, or nothing where the lists do not follow one another to the database's end.
    std::optional<std::vector<signature>> read_signatures(bytes database);

    // Those of the signatures that are certificates.
    code_signing::certificate_list certificates_in(const std::vector<signature>& signatures);

    // Whether a database can be written: its lists are whole, of types the specification has, with signatures of the
    // size of their type, and what claims to be a certificate is one.
    bool is_signature_database(bytes database);

    // What the platform key has to be.
    bool is_one_certificate(bytes database);

    std::vector<uint8_t> make_signature_list(const guid& type, const guid& owner, bytes data);

    // What an append brings that the database does not have yet (8.2.2, for the databases of images).
    std::vector<uint8_t> new_signatures(bytes database, bytes added);

    template <typename T>
    void append_field(std::vector<uint8_t>& data, const T& value)
    {
        const auto at = data.size();
        data.resize(at + sizeof(T));
        std::memcpy(data.data() + at, &value, sizeof(T));
    }
}
