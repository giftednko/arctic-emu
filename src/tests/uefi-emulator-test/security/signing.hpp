#pragma once

#include <mbedtls/md.h>
#include <mbedtls/pk.h>

#include <cstdint>
#include <functional>
#include <initializer_list>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

// Keys, certificates and the signatures of PKCS #7 made with them, while a test runs: nothing here reads a signature,
// which is what is tested.
namespace sogen::test
{
    using octets = std::vector<uint8_t>;

    octets join(std::initializer_list<octets> parts);
    octets digest_of(mbedtls_md_type_t algorithm, const octets& data);

    // Who signs: a key, and a certificate of it. A key is made from its owner's name, so that a run is like the last.
    struct identity
    {
        std::string name{};
        std::shared_ptr<mbedtls_pk_context> key{};
        octets certificate{};

        // IssuerAndSerialNumber of PKCS #7, which a signature names the certificate by.
        octets reference{};
    };

    // A certificate with a key of its own, signed by the issuer or by itself.
    identity make_identity(const std::string& name, const identity* issuer = nullptr);

    // Another certificate of the owner's key.
    identity make_certificate(const std::string& name, const identity& owner, const identity& issuer);

    // tbsCertificate, the part of a certificate its issuer signed.
    octets signed_part(const identity& subject);
    std::string to_pem(const identity& subject);

    struct signature_form
    {
        mbedtls_md_type_t digest{MBEDTLS_MD_SHA256};

        // The type of the content, and the tag it is embedded with. Without a tag the signature is one of data that are
        // elsewhere.
        octets content_type{};
        uint8_t content_tag{};

        // The signature is over attributes that hold the digest of the data, not over the data.
        bool attributes{};

        // A ContentInfo is around the SignedData.
        bool content_info{};

        // What comes along with the signer's certificate.
        std::vector<octets> certificates{};

        // The unauthenticated attributes for a signature, which a time stamp is one of.
        std::function<octets(const octets&)> unauthenticated{};
    };

    // SignedData of PKCS #7 over the data.
    octets sign(const identity& signer, const octets& data, const signature_form& form = {});

    // The Authenticode signature of an image with this digest.
    octets sign_digest_of_image(const identity& signer, const octets& digest, signature_form form = {});

    // The two time stamps a signature of Authenticode has, as unauthenticated attributes: a token of RFC 3161 and the
    // counter signature of PKCS #9. The time is as in "20240131120000".
    octets time_stamp_token(const identity& stamper, const octets& signature, std::string_view time);
    octets counter_signature(const identity& stamper, const octets& signature, std::string_view time);
}
