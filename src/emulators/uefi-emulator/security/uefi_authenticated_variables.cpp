#include "uefi_authenticated_variables.hpp"

#include <algorithm>
#include <tuple>

namespace sogen::uefi
{
    namespace
    {
        // Takes a WIN_CERTIFICATE_UEFI_GUID from the front of the data, and the SignedData in it where it is of that
        // type.
        std::optional<bytes> take_certificate(bytes& data, bytes& signature)
        {
            const auto length = size_t{read_field<uint32_t>(data, win_certificate::length)};

            if (length < win_certificate::guid_size || length > data.size())
            {
                return std::nullopt;
            }

            const auto whole = data.first(length);

            const auto is_signed_data = read_field<uint16_t>(whole, win_certificate::type)
                    == win_certificate::type_efi_guid
                && read_field<guid>(whole, win_certificate::guid_type) == guids::certificate_type_pkcs7;

            signature = is_signed_data ? whole.subspan(win_certificate::guid_size) : bytes{};
            data = data.subspan(length);

            return whole;
        }

        // The time stamp of a descriptor, which is always in GMT.
        std::optional<time> take_time(bytes& data)
        {
            if (data.size() < sizeof(time))
            {
                return std::nullopt;
            }

            const auto stamp = read_field<time>(data, 0);

            data = data.subspan(sizeof(time));

            if (stamp.pad1 != 0 || stamp.nanosecond != 0 || stamp.time_zone != 0 || stamp.daylight != 0
                || stamp.pad2 != 0)
            {
                return std::nullopt;
            }

            return stamp;
        }
    }

    status read_time_based_update(bytes data, authenticated_update& update)
    {
        update.freshness = data.first(std::min(data.size(), sizeof(time)));

        const auto stamp = take_time(data);

        if (!stamp || !take_certificate(data, update.signature))
        {
            return security_violation;
        }

        update.time_stamp = *stamp;
        update.value = data;

        return success;
    }

    status read_enhanced_update(const bytes data, authenticated_update& update)
    {
        namespace layout = variable_authentication_3;

        const auto metadata_size = size_t{read_field<uint32_t>(data, layout::metadata_size)};

        if (metadata_size < layout::size || metadata_size > data.size()
            || read_field<uint8_t>(data, layout::version) != layout::current_version)
        {
            return security_violation;
        }

        const auto flags = read_field<uint32_t>(data, layout::flags);

        if ((flags & ~layout::update_certificate) != 0)
        {
            return invalid_parameter;
        }

        auto metadata = data.first(metadata_size).subspan(layout::size);

        update.value = data.subspan(metadata_size);

        switch (read_field<uint8_t>(data, layout::type))
        {
        case layout::time_stamp_type: {
            update.freshness = metadata.first(std::min(metadata.size(), sizeof(time)));

            const auto stamp = take_time(metadata);

            if (!stamp)
            {
                return security_violation;
            }

            update.time_stamp = *stamp;
            break;
        }

        case layout::nonce_type: {
            const auto size = size_t{read_field<uint32_t>(metadata, 0)};

            if (metadata.size() < layout::nonce || size > metadata.size() - layout::nonce)
            {
                return security_violation;
            }

            if (size == 0)
            {
                return invalid_parameter;
            }

            update.freshness = metadata.first(layout::nonce + size);
            update.nonce = update.freshness.subspan(layout::nonce);
            metadata = metadata.subspan(layout::nonce + size);
            break;
        }

        default:
            return security_violation;
        }

        if ((flags & layout::update_certificate) != 0)
        {
            const auto certificate = take_certificate(metadata, update.new_signature);

            if (!certificate)
            {
                return security_violation;
            }

            update.new_certificate = *certificate;
        }

        return take_certificate(metadata, update.signature) && metadata.empty() ? success : security_violation;
    }

    bool is_later(const time& first, const time& second)
    {
        const auto order = [](const time& t) {
            return std::tuple{t.year, t.month, t.day, t.hour, t.minute, t.second};
        };

        return order(first) > order(second);
    }

    status update_signer::verify(const bytes signature, const bytes content)
    {
        const auto parsed = code_signing::parse_signature(signature);

        if (!parsed || parsed->content || parsed->more_signers)
        {
            return security_violation;
        }

        const auto digest = parsed->signer.digest;

        if (digest != MBEDTLS_MD_SHA256 && digest != MBEDTLS_MD_SHA384 && digest != MBEDTLS_MD_SHA512)
        {
            return invalid_parameter;
        }

        for (const auto& der : parsed->certificates)
        {
            code_signing::add_certificate(this->certificates_, der);
        }

        this->signer_ = code_signing::verify_signer(parsed->signer, content, this->certificates_);

        if (!this->signer_)
        {
            return security_violation;
        }

        return mbedtls_pk_get_type(&this->signer_->crt.pk) == MBEDTLS_PK_RSA ? success : invalid_parameter;
    }

    bool update_signer::is_one_of(const std::vector<signature>& keys) const
    {
        return std::ranges::any_of(certificates_in(keys), [&](const auto& key) {
            return code_signing::same(key->raw(), this->signer_->raw());
        });
    }

    bool update_signer::leads_to_one_of(const std::vector<signature>& keys) const
    {
        const auto above = code_signing::with_issuers(*this->signer_, this->certificates_);
        return code_signing::find_anchor(above, certificates_in(keys)) != nullptr;
    }

    std::vector<uint8_t> update_signer::authority() const
    {
        std::vector<const code_signing::certificate*> chain{};
        code_signing::build_chain(*this->signer_, this->certificates_, {}, chain);

        const auto name = code_signing::common_name(this->signer_->crt.subject);
        const auto top = chain.back()->signed_part();
        std::vector<uint8_t> bound(name.begin(), name.end());

        bound.insert(bound.end(), top.begin(), top.end());

        return code_signing::compute_digest(MBEDTLS_MD_SHA256, bound);
    }

    std::vector<uint8_t> update_signer::identity() const
    {
        return code_signing::compute_digest(MBEDTLS_MD_SHA256, this->signer_->signed_part());
    }
}
