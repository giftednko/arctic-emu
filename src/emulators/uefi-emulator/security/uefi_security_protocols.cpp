#include "../uefi_internal.hpp"
#include "uefi_image_verification.hpp"

#include <algorithm>

// The protocols a program verifies signatures and computes digests with (UEFI 2.10, 37.2 and 37.4), and those LoadImage
// asks whether an image is let in (UEFI Platform Initialization 1.8, volume 2, 12.9).

namespace sogen
{
    namespace
    {
        using impl = uefi_emulator::impl;
        using call = uefi_emulator::impl::call;

        std::optional<std::vector<uint8_t>> read_octets(
            const impl& firmware,
            const uint64_t address,
            const uint64_t size
        )
        {
            if (size > firmware.ram_top)
            {
                return std::nullopt;
            }

            std::vector<uint8_t> data(static_cast<size_t>(size));

            if (size != 0 && !firmware.try_read_memory(address, data.data(), data.size()))
            {
                return std::nullopt;
            }

            return data;
        }

        // Adds what a program has in its memory to a digest. False where that cannot be read, and then the digest is
        // worth nothing.
        bool add_memory(
            code_signing::running_digest& digest,
            const impl& firmware,
            const uint64_t address,
            const uint64_t size
        )
        {
            constexpr uint64_t largest_piece = 0x10000;

            if (size > firmware.ram_top)
            {
                return false;
            }

            for (uint64_t done = 0; done < size; done += largest_piece)
            {
                const auto piece = read_octets(firmware, address + done, std::min(size - done, largest_piece));

                if (!piece)
                {
                    return false;
                }

                digest.add(*piece);
            }

            return true;
        }

        // A list of pointers to signature lists, with the zero pointer behind the last.
        struct program_lists
        {
            std::vector<std::vector<uint8_t>> lists{};
            std::vector<uefi::signature> signatures{};
            bool whole{true};
        };

        program_lists read_lists(const impl& firmware, const uint64_t pointers)
        {
            // Many pointers can name one list, and each brings a copy of it: what they bring together is as much as 256
            // of the largest databases.
            constexpr auto most_bytes = 256 * uefi::variable_store::largest_variable;

            program_lists result{};
            uint64_t total{};
            uint64_t list{};

            for (auto pointer = pointers;
                 pointers != 0 && firmware.try_read_memory(pointer, &list, sizeof(list)) && list != 0;
                 pointer += sizeof(list))
            {
                uint32_t size{};

                const auto has_size = firmware.try_read_memory(
                    list + uefi::signature_list::list_size, &size, sizeof(size)
                );

                total += size;

                auto data = has_size && total <= most_bytes ? read_octets(firmware, list, size) : std::nullopt;
                const auto signatures = data ? uefi::read_signatures(*data) : std::nullopt;

                if (!signatures || signatures->empty())
                {
                    result.whole = false;
                    return result;
                }

                result.signatures.insert(result.signatures.end(), signatures->begin(), signatures->end());

                // The signatures point into the data, which stay where they are when the vector moves.
                result.lists.push_back(std::move(*data));
            }

            return result;
        }

        // What VerifyBuffer and VerifySignature have in common: the lists and the signature.
        struct verification
        {
            program_lists allowed{};
            program_lists revoked{};
            program_lists time_stamps{};
            std::vector<uint8_t> data{};
            std::optional<code_signing::signed_data> signature{};
        };

        uefi::status read_verification(
            const impl& firmware,
            const uint64_t signature,
            const uint64_t size,
            const uint64_t allowed,
            const uint64_t revoked,
            const uint64_t time_stamps,
            verification& result
        )
        {
            result.allowed = read_lists(firmware, allowed);
            result.revoked = read_lists(firmware, revoked);
            result.time_stamps = read_lists(firmware, time_stamps);

            if (!result.allowed.whole || !result.revoked.whole || !result.time_stamps.whole)
            {
                return uefi::aborted;
            }

            result.data = read_octets(firmware, signature, size).value_or(std::vector<uint8_t>{});
            result.signature = code_signing::parse_signature(result.data);

            return result.signature && !result.signature->more_signers ? uefi::success : uefi::unsupported;
        }

        // Whether the signature is one of a signer who is allowed and not revoked, over data of this digest.
        uefi::status verify(const verification& request, const uefi::bytes digest)
        {
            const auto& signature = *request.signature;
            code_signing::certificate_list certificates{};

            for (const auto& der : signature.certificates)
            {
                code_signing::add_certificate(certificates, der);
            }

            const auto signer = std::ranges::find_if(certificates, [&](const auto& candidate) {
                return code_signing::is_signer(signature.signer, *candidate);
            });

            if (signer == certificates.end())
            {
                return uefi::security_violation;
            }

            const auto& certificate = **signer;

            if (!code_signing::verify_signer_of_digest(signature.signer, digest, certificates))
            {
                return uefi::compromised_data;
            }

            const uefi::signer_check checker{
                {
                    .authorized = request.allowed.signatures,
                    .forbidden = request.revoked.signatures,
                    .time_stamps = request.time_stamps.signatures,
                },
            };

            const auto trusted = !checker.find_forbidden(signature, certificate, certificates)
                && checker.find_authority(certificate, certificates) != nullptr;

            return trusted ? uefi::success : uefi::security_violation;
        }

        uefi::status verify_buffer(impl& firmware, call& c)
        {
            const auto content = c.arg(8);
            const auto content_size = c.arg(9);

            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(5) == 0 || (content != 0 && content_size == 0))
            {
                return uefi::invalid_parameter;
            }

            verification request{};

            if (const auto refused =
                    read_verification(firmware, c.arg(1), c.arg(2), c.arg(5), c.arg(6), c.arg(7), request);
                refused != uefi::success)
            {
                return refused;
            }

            const auto& signature = *request.signature;

            if (signature.content && c.arg(3) != 0)
            {
                return uefi::unsupported;
            }

            if (!signature.content && c.arg(3) == 0)
            {
                return uefi::not_found;
            }

            const auto separate = signature.content
                ? std::vector<uint8_t>{}
                : read_octets(firmware, c.arg(3), c.arg(4)).value_or(std::vector<uint8_t>{});

            const auto data = signature.content.value_or(uefi::bytes{separate});

            code_signing::digest_cache digests{
                [&](const mbedtls_md_type_t algorithm) { return code_signing::compute_digest(algorithm, data); },
            };

            if (uefi::lists_digest(request.revoked.signatures, digests))
            {
                return uefi::security_violation;
            }

            const auto status = verify(request, digests.of(signature.signer.digest));

            if (status != uefi::success || content == 0)
            {
                return status;
            }

            const auto available = firmware.read<uint64_t>(content_size);

            firmware.write<uint64_t>(content_size, data.size());

            if (available < data.size())
            {
                return uefi::buffer_too_small;
            }

            firmware.write_memory(content, data.data(), data.size());

            return uefi::success;
        }

        uefi::status verify_signature(const impl& firmware, const call& c)
        {
            if (c.arg(1) == 0 || c.arg(2) == 0 || c.arg(3) == 0 || c.arg(4) == 0 || c.arg(5) == 0)
            {
                return uefi::invalid_parameter;
            }

            verification request{};

            if (const auto refused =
                    read_verification(firmware, c.arg(1), c.arg(2), c.arg(5), c.arg(6), c.arg(7), request);
                refused != uefi::success)
            {
                return refused;
            }

            const auto digest = read_octets(firmware, c.arg(3), c.arg(4)).value_or(std::vector<uint8_t>{});

            const auto is_revoked = [&](const uefi::signature& entry) {
                return uefi::digest_algorithm(entry) && code_signing::same(entry.data, digest);
            };

            if (std::ranges::any_of(request.revoked.signatures, is_revoked))
            {
                return uefi::security_violation;
            }

            return verify(request, digest);
        }

        std::optional<mbedtls_md_type_t> algorithm_of_hash(const uefi::guid& hash)
        {
            constexpr std::array<std::pair<uefi::guid, mbedtls_md_type_t>, 6> algorithms{
                {
                    {uefi::guids::hash_algorithm_md5, MBEDTLS_MD_MD5},
                    {uefi::guids::hash_algorithm_sha1, MBEDTLS_MD_SHA1},
                    {uefi::guids::hash_algorithm_sha224, MBEDTLS_MD_SHA224},
                    {uefi::guids::hash_algorithm_sha256, MBEDTLS_MD_SHA256},
                    {uefi::guids::hash_algorithm_sha384, MBEDTLS_MD_SHA384},
                    {uefi::guids::hash_algorithm_sha512, MBEDTLS_MD_SHA512},
                },
            };

            const auto found = std::ranges::find(algorithms, hash, &std::pair<uefi::guid, mbedtls_md_type_t>::first);

            return found == algorithms.end() ? std::nullopt : std::optional{found->second};
        }

        std::optional<mbedtls_md_type_t> hash_algorithm(const impl& firmware, const uint64_t hash)
        {
            return hash != 0 ? algorithm_of_hash(firmware.read<uefi::guid>(hash)) : std::nullopt;
        }

        void write_digest(impl& firmware, const uint64_t address, code_signing::running_digest& running)
        {
            const auto digest = running.finish();
            firmware.write_memory(address, digest.data(), digest.size());
        }
    }

    void uefi_emulator::impl::build_security_protocols()
    {
        this->build_hash_protocol();

        std::map<std::string_view, handler> verifying{};

        verifying["VerifyBuffer"] = [this](call& c) {
            return verify_buffer(*this, c);
        };

        verifying["VerifySignature"] = [this](call& c) {
            return verify_signature(*this, c);
        };

        const auto pkcs7 = this->allocate_firmware(uefi::pkcs7_verify::size);
        this->fill_table(pkcs7, 0, "Pkcs7Verify", uefi::pkcs7_verify::names, verifying);

        uint64_t pkcs7_handle{};
        this->install_protocol(pkcs7_handle, uefi::guids::pkcs7_verify, pkcs7);

        // Where a file comes from can speak against it only on a firmware volume, and this firmware has none.
        std::map<std::string_view, handler> authenticating{};

        authenticating["FileAuthenticationState"] = [](call& c) {
            return c.arg(2) == 0 ? uefi::invalid_parameter : uefi::success;
        };

        authenticating["FileAuthentication"] = [this](call& c) {
            const auto file = c.arg(2) != 0 ? read_octets(*this, c.arg(2), c.arg(3)) : std::nullopt;

            if (!file)
            {
                return uefi::access_denied;
            }

            image_origin origin{};

            if (c.arg(1) != 0)
            {
                origin.path = this->read_device_path(c.arg(1));

                const auto device = this->locate_device(uefi::guids::device_path, *origin.path);
                std::tie(origin.device, origin.device_part) = device.value_or(std::pair<uint64_t, size_t>{});
            }

            return this->authorize_image(std::as_bytes(std::span{*file}), origin);
        };

        const auto security = this->allocate_firmware(uefi::security_architecture::size);
        this->fill_table(security, 0, "SecurityArch", uefi::security_architecture::names, authenticating);
        this->image_security = this->allocate_firmware(uefi::security_architecture::size);

        this->fill_table(
            this->image_security, 0, "Security2Arch", uefi::security_architecture::names_2, authenticating
        );

        this->own_file_authentication = this->read<uint64_t>(this->image_security);

        uint64_t security_handle{};
        this->install_protocol(security_handle, uefi::guids::security_arch, security);
        this->install_protocol(security_handle, uefi::guids::security2_arch, this->image_security);
    }

    void uefi_emulator::impl::judge_image(
        std::vector<std::byte> data,
        const image_origin& origin,
        const uint64_t path,
        const bool boot_policy,
        image_judgement then
    )
    {
        const auto function = this->read<uint64_t>(this->image_security);

        if (function == this->own_file_authentication)
        {
            then(this->authorize_image(data, origin), data);
            return;
        }

        const auto copy = this->allocate_pool(uefi::boot_services_data, data.size());

        if (copy == 0)
        {
            then(uefi::out_of_resources, data);
            return;
        }

        this->emu.write_memory(copy, data.data(), data.size());

        const std::array<uint64_t, 5> arguments{this->image_security, path, copy, data.size(), boot_policy ? 1U : 0U};

        const auto judged = [this, copy, data = std::move(data), then = std::move(then)](const uint64_t status) {
            this->free_pool(copy);
            then(status, data);
        };

        this->call_guest(function, arguments, {own_work{judged}});
    }

    void uefi_emulator::impl::build_hash_protocol()
    {
        std::map<std::string_view, handler> hashing{};

        hashing["GetHashSize"] = [this](call& c) {
            if (c.arg(2) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto algorithm = hash_algorithm(*this, c.arg(1));

            if (!algorithm)
            {
                return uefi::unsupported;
            }

            this->write<uint64_t>(c.arg(2), code_signing::compute_digest(*algorithm, {}).size());

            return uefi::success;
        };

        hashing["Hash"] = [this](call& c) {
            const auto child = c.arg(0);

            if (!this->hash_children.contains(child) || c.arg(4) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto algorithm = hash_algorithm(*this, c.arg(1));

            if (!algorithm)
            {
                return uefi::unsupported;
            }

            this->begun_digests.erase(child);

            code_signing::running_digest digest{*algorithm};

            if (!add_memory(digest, *this, c.arg(2), c.arg(3)))
            {
                return uefi::out_of_resources;
            }

            write_digest(*this, c.arg(4), digest);

            return uefi::success;
        };

        hashing["HashInit"] = [this](call& c) {
            const auto child = c.arg(0);

            if (!this->hash_children.contains(child))
            {
                return uefi::invalid_parameter;
            }

            const auto algorithm = hash_algorithm(*this, c.arg(1));

            if (!algorithm)
            {
                return uefi::unsupported;
            }

            return this->begun_digests.try_emplace(child, *algorithm).second ? uefi::success : uefi::already_started;
        };

        hashing["HashUpdate"] = [this](call& c) {
            if (!this->hash_children.contains(c.arg(0)))
            {
                return uefi::invalid_parameter;
            }

            const auto begun = this->begun_digests.find(c.arg(0));

            if (begun == this->begun_digests.end())
            {
                return uefi::not_ready;
            }

            if (!add_memory(begun->second.digest, *this, c.arg(1), c.arg(2)))
            {
                this->begun_digests.erase(begun);
                return uefi::out_of_resources;
            }

            begun->second.updated = true;

            return uefi::success;
        };

        hashing["HashFinal"] = [this](call& c) {
            if (!this->hash_children.contains(c.arg(0)) || c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto begun = this->begun_digests.find(c.arg(0));

            if (begun == this->begun_digests.end() || !begun->second.updated)
            {
                return uefi::not_ready;
            }

            write_digest(*this, c.arg(1), begun->second.digest);
            this->begun_digests.erase(begun);

            return uefi::success;
        };

        const auto functions = this->allocate_firmware(uefi::hash2::size);
        this->fill_table(functions, 0, "Hash2", uefi::hash2::names, hashing);

        std::map<std::string_view, handler> binding{};

        binding["CreateChild"] = [this, functions](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto child = this->try_allocate_firmware(uefi::hash2::size);

            if (child == 0)
            {
                return uefi::out_of_resources;
            }

            for (size_t i = 0; i < uefi::hash2::names.size(); ++i)
            {
                this->write<uint64_t>(child + i * 8, this->read<uint64_t>(functions + i * 8));
            }

            auto handle = this->read<uint64_t>(c.arg(1));
            const auto status = this->install_protocol(handle, uefi::guids::hash2, child);

            if (status != uefi::success)
            {
                this->free_pool(child);
                return status;
            }

            this->hash_children.insert(child);
            this->write<uint64_t>(c.arg(1), handle);

            return uefi::success;
        };

        binding["DestroyChild"] = [this](call& c) {
            if (c.arg(1) == 0)
            {
                return uefi::invalid_parameter;
            }

            const auto child = this->find_protocol(c.arg(1), uefi::guids::hash2);

            if (!child || this->hash_children.erase(*child) == 0)
            {
                return uefi::unsupported;
            }

            this->begun_digests.erase(*child);
            this->uninstall_protocol(c.arg(1), uefi::guids::hash2, *child);
            this->free_pool(*child);

            return uefi::success;
        };

        const auto service_binding = this->allocate_firmware(uefi::hash2::binding_size);
        this->fill_table(service_binding, 0, "Hash2ServiceBinding", uefi::hash2::binding_names, binding);

        uint64_t handle{};
        this->install_protocol(handle, uefi::guids::hash2_service_binding, service_binding);
    }
}
