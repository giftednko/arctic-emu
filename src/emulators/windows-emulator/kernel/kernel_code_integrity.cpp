#include "kernel_internal.hpp"

#include <authenticode.hpp>

#include <mbedtls/oid.h>

// CI.dll for drivers: the Authenticode signature a file carries is verified as a PKCS #7 SignedData - the signer's
// signature over its authenticated attributes, the digest of the content they name, the certificates from the signer up
// to one of the machine's root stores, and the time stamp - and described in the PolicyInfo structures
// CiCheckSignedFile and CiValidateFileObject fill (Windows 11 24H2). A file that carries no signature is signed when
// one of the system's catalogs lists its digest (CiVerifyHashInCatalog): a catalog is a SignedData as well, over a list
// of digests.
namespace sogen
{
    namespace
    {
        using code_signing::add_certificate;
        using code_signing::attribute_values;
        using code_signing::build_chain;
        using code_signing::bytes;
        using code_signing::certificate;
        using code_signing::certificate_list;
        using code_signing::common_name;
        using code_signing::compute_digest;
        using code_signing::file_time;
        using code_signing::image_digest;
        using code_signing::indirect_data;
        using code_signing::lay_out;
        using code_signing::oid_indirect_data;
        using code_signing::parse_indirect_data;
        using code_signing::parse_signed_data;
        using code_signing::read_field;
        using code_signing::same;
        using code_signing::signed_data;
        using code_signing::signer_chain;

        using code_signing::tag_bit_string;
        using code_signing::tag_octet_string;
        using code_signing::tag_oid;
        using code_signing::tag_sequence;
        using code_signing::tag_set;

        using code_signing::take;
        using code_signing::valid_at;
        using code_signing::verify_signer;
        using kernel::ntstatus;
        using kernel::status_success;

        constexpr ntstatus status_invalid_image_hash = static_cast<ntstatus>(0xC0000428);
        constexpr ntstatus status_image_cert_expired = static_cast<ntstatus>(0xC0000605);

        constexpr std::array<uint8_t, 10>
            oid_nested_signature{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01};

        constexpr std::array<uint8_t, 9> oid_trust_list{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0A, 0x01};

        constexpr std::array<uint8_t, 10>
            oid_catalog_members{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x02};

        constexpr std::array<uint8_t, 10>
            oid_catalog_members_2{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x0C, 0x01, 0x03};

        // CALG_MD5, CALG_SHA1 and the SHA-2 identifiers of wincrypt.h.
        uint32_t algorithm_identifier(const mbedtls_md_type_t algorithm)
        {
            switch (algorithm)
            {
            case MBEDTLS_MD_MD5:
                return 0x8003;
            case MBEDTLS_MD_SHA1:
                return 0x8004;
            case MBEDTLS_MD_SHA256:
                return 0x800C;
            case MBEDTLS_MD_SHA384:
                return 0x800D;
            case MBEDTLS_MD_SHA512:
                return 0x800E;
            default:
                return 0;
            }
        }

        // What CiCheckSignedFile tells of a signature.
        struct verification
        {
            ntstatus status{status_invalid_image_hash};
            certificate_list certificates{};
            signer_chain signer{};
            signer_chain time_stamper{};
            uint64_t signing_time{};
            indirect_data file{};
        };

        // The signer of a SignedData, its certificates and its time stamp.
        void verify_signed_data(
            verification& result,
            const signed_data& signature,
            const certificate_list& roots,
            const uint64_t now
        )
        {
            for (const auto& der : signature.certificates)
            {
                add_certificate(result.certificates, der);
            }

            const auto* owner = verify_signer(signature.signer, *signature.content, result.certificates);

            if (!owner)
            {
                return;
            }

            signer_chain chain{.attributes = signature.signer.attributes};

            if (!build_chain(*owner, result.certificates, roots, chain.certificates))
            {
                return;
            }

            result.signer = std::move(chain);

            // The certificates had to be valid when the file was signed, which only a time stamp tells; without one
            // they have to be valid now.
            if (auto stamp = verify_time_stamp(signature, result.certificates, roots))
            {
                result.time_stamper = std::move(stamp->signer);
                result.signing_time = stamp->time;
            }

            result.status = valid_at(result.signer.certificates, result.signing_time ? result.signing_time : now)
                ? status_success
                : status_image_cert_expired;
        }

        // One signature of a file, which signs the digest of the file.
        void verify_signature(
            verification& result,
            const signed_data& signature,
            const certificate_list& roots,
            const uint64_t now
        )
        {
            const auto file = parse_indirect_data(*signature.content);

            if (!same(signature.content_type, oid_indirect_data) || !file)
            {
                return;
            }

            result.file = *file;
            verify_signed_data(result, signature, roots, now);
        }

        constexpr size_t sha1_size = 20;
        constexpr size_t sha256_size = 32;

        bool is_catalog_digest(const bytes digest)
        {
            return digest.size() == sha1_size || digest.size() == sha256_size;
        }

        // The digest of a member of a catalog: the identifier of the member in a list of the second kind, and in one of
        // the first, which names its members by text, the digest its SpcIndirectDataContent attribute holds.
        bytes member_digest(const bytes identifier, const bytes attributes)
        {
            if (is_catalog_digest(identifier))
            {
                return identifier;
            }

            for (auto value : attribute_values(attributes, oid_indirect_data))
            {
                const auto sequence = take(value, tag_sequence);
                const auto file = sequence ? parse_indirect_data(sequence->value) : std::nullopt;

                if (file && is_catalog_digest(file->digest))
                {
                    return file->digest;
                }
            }

            return {};
        }

        // The members of a catalog, a certificate trust list whose subjects are files: after the kind of list it is
        // comes the list, each member an identifier and attributes that describe the file.
        template <typename Function>
        void for_each_member(bytes list, const Function& function)
        {
            bool is_catalog{};

            while (const auto field = take(list))
            {
                if (field->tag != tag_sequence)
                {
                    continue;
                }

                auto inside = field->value;

                if (!is_catalog)
                {
                    const auto kind = take(inside, tag_oid);

                    is_catalog = kind
                        && (same(kind->value, oid_catalog_members) || same(kind->value, oid_catalog_members_2));

                    continue;
                }

                while (const auto member = take(inside, tag_sequence))
                {
                    auto subject = member->value;
                    const auto identifier = take(subject, tag_octet_string);
                    const auto attributes = take(subject, tag_set);

                    if (const auto digest = identifier
                            ? member_digest(identifier->value, attributes ? attributes->value : bytes{})
                            : bytes{};
                        !digest.empty())
                    {
                        function(digest);
                    }
                }

                return;
            }
        }

        // The signatures of a file's certificate table (WIN_CERTIFICATE entries of PKCS #7), the ones nested in another
        // one's unauthenticated attributes after it.
        std::vector<signed_data> signatures_of(const bytes table)
        {
            using code_signing::attribute_certificate;

            std::vector<signed_data> signatures{};

            for (const auto& entry : code_signing::read_certificate_table(table).entries)
            {
                if (entry.revision != attribute_certificate::revision_2
                    || entry.type != attribute_certificate::pkcs_signed_data)
                {
                    continue;
                }

                if (auto signature = parse_signed_data(entry.contents))
                {
                    const auto nested = attribute_values(signature->signer.unauthenticated, oid_nested_signature);

                    signatures.push_back(std::move(*signature));

                    for (const auto& value : nested)
                    {
                        if (auto inner = parse_signed_data(value))
                        {
                            signatures.push_back(std::move(*inner));
                        }
                    }
                }
            }

            return signatures;
        }
    }

    namespace
    {
        // A catalog of the system. It is read again and verified when a digest is first found in it, and kept from
        // then on, because what was verified points into it.
        struct catalog
        {
            std::u16string name{};
            std::vector<std::byte> contents{};
            std::optional<verification> signature{};
        };

        // A digest a catalog lists. They are kept in the order they are searched in: by size, then by value.
        struct catalog_member
        {
            uint32_t size{};
            std::array<uint8_t, sha256_size> digest{};
            uint32_t catalog{};

            auto operator<=>(const catalog_member&) const = default;
        };
    }

    struct driver_manager::impl::integrity_state
    {
        std::optional<certificate_list> roots{};
        std::optional<std::vector<catalog>> catalogs{};
        std::vector<catalog_member> members{};
    };

    namespace
    {
        driver_manager::impl::integrity_state& integrity(driver_manager::impl& k)
        {
            if (!k.integrity)
            {
                k.integrity = std::make_shared<driver_manager::impl::integrity_state>();
            }

            return *k.integrity;
        }

        // The certificates of the machine's root stores: each is the property 0x20 of the Blob of its key in the
        // registry, a list of properties as identifier, a reserved number, a size and the data.
        const certificate_list& root_certificates(driver_manager::impl& k)
        {
            auto& state = integrity(k);

            if (state.roots)
            {
                return *state.roots;
            }

            constexpr uint32_t certificate_property = 0x20;

            auto& roots = state.roots.emplace();
            auto& registry = k.win_emu.registry;

            for (const std::string_view store : {"ROOT", "AuthRoot"})
            {
                const std::filesystem::path path = R"(\Registry\Machine\Software\Microsoft\SystemCertificates\)"
                    + std::string(store) + R"(\Certificates)";

                const auto key = registry.get_key(utils::path_key{path});

                for (size_t i = 0; key && i < registry.get_sub_key_count(*key); ++i)
                {
                    const auto name = registry.get_sub_key_name(*key, i);

                    const auto entry = name ? registry.get_key(utils::path_key{path / std::string(*name)})
                                            : std::nullopt;

                    const auto blob = entry ? registry.get_value(*entry, "Blob") : std::nullopt;

                    if (!blob)
                    {
                        continue;
                    }

                    const bytes properties{reinterpret_cast<const uint8_t*>(blob->data.data()), blob->data.size()};

                    for (size_t offset = 0; offset + 12 <= properties.size();)
                    {
                        const auto size = size_t{read_field<uint32_t>(properties, offset + 8)};

                        if (size > properties.size() - offset - 12)
                        {
                            break;
                        }

                        if (read_field<uint32_t>(properties, offset) == certificate_property)
                        {
                            add_certificate(roots, properties.subspan(offset + 12, size));
                        }

                        offset += 12 + size;
                    }
                }
            }

            k.log().info("Code integrity: %zu certificates in the machine's root stores\n", roots.size());

            return roots;
        }

        uint64_t system_time(driver_manager::impl& k)
        {
            // KUSER_SHARED_DATA.SystemTime
            return k.read<uint64_t>(kernel::kuser_shared_data + 0x14);
        }

        // The signature of a certificate table that signs with an algorithm, or the first when any will do.
        verification verify_table(driver_manager::impl& k, const bytes table, const mbedtls_md_type_t wanted)
        {
            verification result{};

            for (const auto& signature : signatures_of(table))
            {
                const auto file = parse_indirect_data(*signature.content);

                if (file && (wanted == MBEDTLS_MD_NONE || file->algorithm == wanted))
                {
                    verify_signature(result, signature, root_certificates(k), system_time(k));
                    break;
                }
            }

            return result;
        }

        // Where CI.dll loads the catalogs of the system from, every file there that is named *.cat.
        windows_path catalog_directory(driver_manager::impl& k)
        {
            return k.win_emu.version.get_system_root() / std::string("System32") / std::string("CatRoot")
                / std::string("{F750E6C3-38EE-11D1-85E5-00C04FC295EE}");
        }

        std::optional<signed_data> parse_catalog(const std::vector<std::byte>& contents)
        {
            auto parsed = parse_signed_data({reinterpret_cast<const uint8_t*>(contents.data()), contents.size()});
            return parsed && same(parsed->content_type, oid_trust_list) ? parsed : std::nullopt;
        }

        // The catalogs of the system in the order of their names, and the digests each lists.
        void read_catalogs(driver_manager::impl& k, driver_manager::impl::integrity_state& state)
        {
            auto& catalogs = state.catalogs.emplace();
            const auto directory = catalog_directory(k);
            std::vector<std::u16string> names{};

            for (const auto& entry : k.win_emu.file_sys.list_directory(directory))
            {
                if (!entry.is_directory
                    && utils::string::ends_with_ignore_case(
                        std::u16string_view{entry.name}, std::u16string_view{u".cat"}
                    ))
                {
                    names.push_back(entry.name);
                }
            }

            std::ranges::sort(names, {}, [](const std::u16string& name) { return utils::string::to_lower(name); });

            for (auto& name : names)
            {
                std::vector<std::byte> contents{};

                const auto parsed = k.win_emu.file_sys.read_file(directory / name, &contents) ? parse_catalog(contents)
                                                                                              : std::nullopt;

                if (!parsed)
                {
                    continue;
                }

                const auto index = static_cast<uint32_t>(catalogs.size());

                for_each_member(*parsed->content, [&](const bytes digest) {
                    catalog_member member{.size = static_cast<uint32_t>(digest.size()), .catalog = index};
                    std::ranges::copy(digest, member.digest.begin());
                    state.members.push_back(member);
                });

                catalogs.push_back(catalog{.name = std::move(name)});
            }

            std::ranges::sort(state.members);
            k.log().info("Code integrity: %zu catalogs list %zu digests\n", catalogs.size(), state.members.size());
        }

        void verify_catalog(driver_manager::impl& k, catalog& entry)
        {
            auto& result = entry.signature.emplace();

            const auto parsed = k.win_emu.file_sys.read_file(catalog_directory(k) / entry.name, &entry.contents)
                ? parse_catalog(entry.contents)
                : std::nullopt;

            if (parsed)
            {
                verify_signed_data(result, *parsed, root_certificates(k), system_time(k));
            }
        }

        // The first catalog with a valid signature that lists a digest.
        const catalog* find_in_catalogs(driver_manager::impl& k, const bytes digest)
        {
            auto& state = integrity(k);

            if (!is_catalog_digest(digest))
            {
                return nullptr;
            }

            if (!state.catalogs)
            {
                read_catalogs(k, state);
            }

            catalog_member wanted{.size = static_cast<uint32_t>(digest.size())};
            std::ranges::copy(digest, wanted.digest.begin());

            for (auto member = std::ranges::lower_bound(state.members, wanted);
                 member != state.members.end() && member->size == wanted.size && member->digest == wanted.digest;
                 ++member)
            {
                auto& entry = state.catalogs->at(member->catalog);

                if (!entry.signature)
                {
                    verify_catalog(k, entry);
                }

                if (entry.signature->status == status_success)
                {
                    return &entry;
                }
            }

            return nullptr;
        }

        // Whether a file is signed, by the signature it carries - the digest that signs is the file's - or else by a
        // catalog that lists its digest.
        struct file_verification
        {
            verification embedded{};
            const catalog* listed{};
            mbedtls_md_type_t algorithm{MBEDTLS_MD_NONE};
            std::vector<uint8_t> digest{};
            ntstatus status{status_invalid_image_hash};

            const verification& signature() const
            {
                return this->listed ? *this->listed->signature : this->embedded;
            }
        };

        file_verification verify_file(driver_manager::impl& k, const bytes image)
        {
            file_verification result{};
            const auto layout = lay_out(image);

            // Of a file without an entry for the certificate table Windows has no digest, or one that leaves out what
            // is where the entry would be: this one is in none of its catalogs.
            if (!layout || !layout->table_entry)
            {
                return result;
            }

            if (layout->table_size)
            {
                result.embedded = verify_table(k, image.subspan(layout->table, layout->table_size), MBEDTLS_MD_NONE);
                result.status = result.embedded.status;

                if (result.status == status_success)
                {
                    result.algorithm = result.embedded.file.algorithm;
                    result.digest = image_digest(image, *layout, result.algorithm);

                    if (!result.digest.empty() && same(result.embedded.file.digest, result.digest))
                    {
                        return result;
                    }

                    result.status = status_invalid_image_hash;
                }
            }

            for (const auto algorithm : {MBEDTLS_MD_SHA256, MBEDTLS_MD_SHA1})
            {
                auto digest = image_digest(image, *layout, algorithm);

                if (const auto* found = find_in_catalogs(k, digest))
                {
                    result.listed = found;
                    result.algorithm = algorithm;
                    result.digest = std::move(digest);
                    result.status = status_success;
                    break;
                }
            }

            return result;
        }

        // The roots Windows' own files and the drivers Microsoft signs lead to.
        bool is_microsoft_root(const certificate& root)
        {
            const auto name = common_name(root.crt.subject);
            const std::string_view text{reinterpret_cast<const char*>(name.data()), name.size()};

            return root.self_signed()
                && (text.starts_with("Microsoft Root Certificate Authority") || text == "Microsoft Root Authority"
                    || text.starts_with("Microsoft ECC Product Root Certificate Authority"));
        }
    }

    // SystemCodeIntegrityCertificateInformation, which is SeValidateFileAsImageType on a file that is open for reading
    // alone: whether the file is validly signed as a driver (0), a platform file (1) or a file of dynamic code (2).
    // Here a file is any of them when its signature, or that of the catalog that lists it, leads to one of Microsoft's
    // roots.
    uint32_t driver_manager::validate_image_file(const uint64_t file_handle, const uint32_t type)
    {
        // FILE_WRITE_DATA, FILE_APPEND_DATA, GENERIC_ALL and GENERIC_WRITE
        constexpr uint32_t write_access = 0x2 | 0x4 | 0x10000000 | 0x40000000;
        constexpr auto status_sharing_violation = static_cast<ntstatus>(0xC0000043);

        auto& k = *this->impl_;

        const auto answer = [](const ntstatus status) {
            return static_cast<uint32_t>(status);
        };

        if (type > 2)
        {
            return answer(kernel::status_invalid_parameter);
        }

        handle value{};
        value.bits = file_handle;

        const auto* file = k.win_emu.process.files.get(value);

        if (!file)
        {
            return answer(kernel::status_invalid_handle);
        }

        if ((file->access_mask & write_access) != 0)
        {
            return answer(status_sharing_violation);
        }

        std::vector<std::byte> contents{};

        if (!k.win_emu.file_sys.read_file(file->name, &contents))
        {
            return answer(status_invalid_image_hash);
        }

        const auto result = verify_file(k, {reinterpret_cast<const uint8_t*>(contents.data()), contents.size()});

        if (result.status != status_success)
        {
            return answer(result.status);
        }

        return answer(
            is_microsoft_root(*result.signature().signer.certificates.back()) ? status_success
                                                                              : status_invalid_image_hash
        );
    }

    namespace kernel
    {
        namespace
        {
            // PolicyInfo, CertChainInfoHeader and CertChainMember, which CI.dll does not document.
            struct policy_layout
            {
                static constexpr uint64_t size_field = 0x0;
                static constexpr uint64_t verification_status = 0x4;
                static constexpr uint64_t chain_info = 0x10;
                static constexpr uint64_t not_before = 0x20;
                static constexpr uint64_t not_after = 0x28;
                static constexpr uint64_t size = 0x30;
            };

            struct chain_layout
            {
                static constexpr uint64_t buffer_size = 0x0;
                static constexpr uint64_t public_keys = 0x8;
                static constexpr uint64_t public_key_count = 0x10;
                static constexpr uint64_t usages = 0x18;
                static constexpr uint64_t usage_count = 0x20;
                static constexpr uint64_t members = 0x28;
                static constexpr uint64_t member_count = 0x30;
                static constexpr uint64_t attributes = 0x38;
                static constexpr uint64_t size = 0x48;

                // An ASN.1 blob: its size, then where it is.
                static constexpr uint64_t blob_size = 0x10;
                static constexpr uint64_t blob_pointer = 0x8;

                static constexpr uint64_t member_digest_algorithm = 0x0;
                static constexpr uint64_t member_digest_size = 0x4;
                static constexpr uint64_t member_digest = 0x8;
                static constexpr uint64_t member_subject = 0x48;
                static constexpr uint64_t member_issuer = 0x58;
                static constexpr uint64_t member_certificate = 0x68;
                static constexpr uint64_t member_size = 0x78;
            };

            constexpr uint64_t largest_table = 0x4000000;

            uint64_t status(const ntstatus value)
            {
                return static_cast<uint32_t>(value);
            }

            std::optional<std::vector<uint8_t>> read_bytes(api_call& c, const uint64_t address, const uint64_t size)
            {
                std::vector<uint8_t> data(static_cast<size_t>(size));

                if (size > largest_table
                    || (size && !c.win_emu.memory.try_read_memory(address, data.data(), data.size())))
                {
                    return std::nullopt;
                }

                return data;
            }

            // The key of a certificate: what its SubjectPublicKeyInfo has in its bit string.
            bytes public_key(const certificate& member)
            {
                bytes info{member.crt.pk_raw.p, member.crt.pk_raw.len};
                const auto sequence = take(info, tag_sequence);
                auto fields = sequence ? sequence->value : bytes{};
                const auto algorithm = take(fields, tag_sequence);
                const auto key = take(fields, tag_bit_string);

                return algorithm && key && !key->value.empty() ? key->value.subspan(1) : bytes{};
            }

            // CertChainInfoHeader in one block of pool: the header, a member for each certificate with the signer's
            // first, their keys, the uses the signer's certificate is for, and behind them the certificates and the
            // signer's authenticated attributes, which all of it points into.
            uint64_t write_chain(api_call& c, const signer_chain& chain)
            {
                auto& k = c.kernel;
                const auto count = chain.certificates.size();
                std::vector<bytes> usages{};

                for (const auto* usage = &chain.certificates.front()->crt.ext_key_usage; usage && usage->buf.p;
                     usage = usage->next)
                {
                    usages.emplace_back(usage->buf.p, usage->buf.len);
                }

                const auto members = chain_layout::size;
                const auto keys = members + count * chain_layout::member_size;
                const auto usage_blobs = keys + count * chain_layout::blob_size;
                auto data = usage_blobs + usages.size() * chain_layout::blob_size;
                std::vector<uint64_t> certificate_offsets{};

                for (const auto* member : chain.certificates)
                {
                    certificate_offsets.push_back(data);
                    data += (member->raw().size() + 7) & ~size_t{7};
                }

                const auto attributes = data;
                const auto total = attributes + chain.attributes.size();

                const auto block = k.allocate(static_cast<size_t>(total));

                const auto write_blob = [&](const uint64_t blob, const uint64_t pointer, const size_t size) {
                    k.write<uint32_t>(blob, static_cast<uint32_t>(size));
                    k.write<uint64_t>(blob + chain_layout::blob_pointer, pointer);
                };

                k.write<uint32_t>(block + chain_layout::buffer_size, static_cast<uint32_t>(total));
                k.write<uint64_t>(block + chain_layout::public_keys, block + keys);
                k.write<uint32_t>(block + chain_layout::public_key_count, static_cast<uint32_t>(count));
                k.write<uint64_t>(block + chain_layout::usages, usages.empty() ? 0 : block + usage_blobs);
                k.write<uint32_t>(block + chain_layout::usage_count, static_cast<uint32_t>(usages.size()));
                k.write<uint64_t>(block + chain_layout::members, block + members);
                k.write<uint32_t>(block + chain_layout::member_count, static_cast<uint32_t>(count));

                if (!chain.attributes.empty())
                {
                    c.win_emu.memory.write_memory(block + attributes, chain.attributes.data(), chain.attributes.size());
                    write_blob(block + chain_layout::attributes, block + attributes, chain.attributes.size());
                }

                for (size_t i = 0; i < count; ++i)
                {
                    const auto& certificate = *chain.certificates.at(i);
                    const auto raw = certificate.raw();
                    const auto copy = block + certificate_offsets.at(i);

                    c.win_emu.memory.write_memory(copy, raw.data(), raw.size());

                    // Where something inside the certificate is in the copy of it.
                    const auto inside = [&](const bytes part) {
                        return copy + static_cast<uint64_t>(part.data() - raw.data());
                    };

                    auto algorithm = MBEDTLS_MD_NONE;
                    auto key_type = MBEDTLS_PK_NONE;

                    mbedtls_oid_get_sig_alg(&certificate.crt.sig_oid, &algorithm, &key_type);

                    const auto digest = compute_digest(algorithm, {certificate.crt.tbs.p, certificate.crt.tbs.len});
                    const auto member = block + members + i * chain_layout::member_size;

                    k.write<uint32_t>(member + chain_layout::member_digest_algorithm, algorithm_identifier(algorithm));
                    k.write<uint32_t>(member + chain_layout::member_digest_size, static_cast<uint32_t>(digest.size()));
                    c.win_emu.memory.write_memory(member + chain_layout::member_digest, digest.data(), digest.size());

                    const auto write_name = [&](const uint64_t name, const bytes text) {
                        k.write<uint64_t>(name, text.empty() ? 0 : inside(text));
                        k.write<uint16_t>(name + 8, static_cast<uint16_t>(text.size()));
                    };

                    write_name(member + chain_layout::member_subject, common_name(certificate.crt.subject));
                    write_name(member + chain_layout::member_issuer, common_name(certificate.crt.issuer));
                    write_blob(member + chain_layout::member_certificate, copy, raw.size());

                    const auto key = public_key(certificate);
                    write_blob(block + keys + i * chain_layout::blob_size, key.empty() ? 0 : inside(key), key.size());
                }

                const auto signer_copy = block + certificate_offsets.front();
                const auto signer_raw = chain.certificates.front()->raw();

                for (size_t i = 0; i < usages.size(); ++i)
                {
                    write_blob(
                        block + usage_blobs + i * chain_layout::blob_size,
                        signer_copy + static_cast<uint64_t>(usages.at(i).data() - signer_raw.data()),
                        usages.at(i).size()
                    );
                }

                return block;
            }

            void write_policy(api_call& c, const uint64_t policy, const signer_chain& chain, const ntstatus result)
            {
                auto& k = c.kernel;

                if (!policy)
                {
                    return;
                }

                const std::array<std::byte, policy_layout::size> zeros{};
                c.win_emu.memory.write_memory(policy, zeros.data(), zeros.size());

                if (chain.certificates.empty())
                {
                    return;
                }

                k.write<uint32_t>(policy + policy_layout::size_field, static_cast<uint32_t>(policy_layout::size));
                k.write<uint32_t>(policy + policy_layout::verification_status, static_cast<uint32_t>(result));
                k.write<uint64_t>(policy + policy_layout::chain_info, write_chain(c, chain));

                k.write<uint64_t>(
                    policy + policy_layout::not_before, file_time(chain.certificates.front()->crt.valid_from)
                );

                k.write<uint64_t>(
                    policy + policy_layout::not_after, file_time(chain.certificates.front()->crt.valid_to)
                );
            }

            void write_results(
                api_call& c,
                const verification& result,
                const uint64_t signer_policy,
                const uint64_t time,
                const uint64_t stamper_policy
            )
            {
                write_policy(c, signer_policy, result.signer, result.status);
                write_policy(c, stamper_policy, result.time_stamper, status_success);

                if (time)
                {
                    c.kernel.write<uint64_t>(time, result.signing_time);
                }
            }

            mbedtls_md_type_t digest_algorithm(const uint32_t identifier)
            {
                for (const auto algorithm :
                     {MBEDTLS_MD_MD5, MBEDTLS_MD_SHA1, MBEDTLS_MD_SHA256, MBEDTLS_MD_SHA384, MBEDTLS_MD_SHA512})
                {
                    if (algorithm_identifier(algorithm) == identifier)
                    {
                        return algorithm;
                    }
                }

                return MBEDTLS_MD_NONE;
            }

            // CiCheckSignedFile(Digest, DigestSize, DigestIdentifier, WinCertificate, SizeOfSecurityDirectory,
            // PolicyInfoForSigner, SigningTime, PolicyInfoForTimestampingAuthority): the signature is verified first,
            // and then the digest it signs has to be the one the caller computed.
            uint64_t ci_check_signed_file(api_call& c)
            {
                const auto digest = read_bytes(c, c.arg(0), static_cast<uint32_t>(c.arg(1)));
                const auto table = read_bytes(c, c.arg(3), static_cast<uint32_t>(c.arg(4)));
                const auto algorithm = digest_algorithm(static_cast<uint32_t>(c.arg(2)));

                if (!digest || !table)
                {
                    return status(status_invalid_parameter);
                }

                const auto result = verify_table(
                    c.kernel, *table, algorithm == MBEDTLS_MD_NONE ? MBEDTLS_MD_SHA256 : algorithm
                );

                write_results(c, result, c.arg(5), c.arg(6), c.arg(7));

                if (result.status != status_success)
                {
                    return status(result.status);
                }

                return status(
                    result.file.algorithm == algorithm && same(result.file.digest, *digest) ? status_success
                                                                                            : status_invalid_image_hash
                );
            }

            // CiFreePolicyInfo(PolicyInfo): frees what a PolicyInfo that was filled points to, and empties it.
            uint64_t ci_free_policy_info(api_call& c)
            {
                auto& k = c.kernel;
                const auto policy = c.arg(0);

                if (!policy || !k.read<uint32_t>(policy + policy_layout::size_field))
                {
                    return policy;
                }

                if (const auto chain = k.read<uint64_t>(policy + policy_layout::chain_info);
                    k.pool_blocks.contains(chain))
                {
                    k.free(chain);
                }

                const std::array<std::byte, policy_layout::size> zeros{};
                c.win_emu.memory.write_memory(policy, zeros.data(), zeros.size());

                return policy;
            }

            // CiVerifyHashInCatalog(Digest, DigestSize, DigestIdentifier, AttachToSystemProcess, Restriction,
            // CatalogKinds, PolicyInfoForSigner, CatalogName, SigningTime, PolicyInfoForTimestampingAuthority): a
            // digest of SHA-1 or of SHA-256, whose size the algorithm tells and not the caller, is looked up in the
            // catalogs. Windows searches those of the kinds the mask names; here the kinds are not told apart, and a
            // mask that names none finds nothing. What is told of the catalog that lists the digest is told of its
            // signature, and the name of its file is a copy the caller frees (RtlFreeUnicodeString).
            uint64_t ci_verify_hash_in_catalog(api_call& c)
            {
                constexpr uint32_t weakest_algorithm = 0x8004;

                auto& k = c.kernel;
                const auto identifier = static_cast<uint32_t>(c.arg(2));

                if (identifier < weakest_algorithm)
                {
                    return status(status_invalid_image_hash);
                }

                if (c.arg(8))
                {
                    k.write<uint64_t>(c.arg(8), 0);
                }

                const auto algorithm = digest_algorithm(identifier);

                if ((algorithm != MBEDTLS_MD_SHA1 && algorithm != MBEDTLS_MD_SHA256)
                    || static_cast<uint32_t>(c.arg(5)) == 0)
                {
                    return status(status_invalid_image_hash);
                }

                const auto digest = read_bytes(c, c.arg(0), algorithm == MBEDTLS_MD_SHA1 ? sha1_size : sha256_size);

                if (!digest)
                {
                    return status(status_invalid_parameter);
                }

                const auto* found = find_in_catalogs(k, *digest);

                if (!found)
                {
                    return status(status_invalid_image_hash);
                }

                write_results(c, *found->signature, c.arg(6), c.arg(8), c.arg(9));

                if (const auto name = c.arg(7))
                {
                    const auto bytes_of_name = found->name.size() * sizeof(char16_t);
                    const auto buffer = k.allocate(bytes_of_name, false);

                    c.win_emu.memory.write_memory(buffer, found->name.data(), bytes_of_name);

                    k.write<uint16_t>(name + unicode_string_layout::length, static_cast<uint16_t>(bytes_of_name));

                    k.write<uint16_t>(
                        name + unicode_string_layout::maximum_length, static_cast<uint16_t>(bytes_of_name)
                    );

                    k.write<uint64_t>(name + unicode_string_layout::buffer, buffer);
                }

                return status(status_success);
            }

            // CiValidateFileObject(FileObject, Flags, Level, PolicyInfoForSigner, PolicyInfoForTimestampingAuthority,
            // SigningTime, DigestBuffer, DigestSize, DigestIdentifier): the file's own signature, with the digest of
            // the file computed here by the algorithm the signature names, or else the catalog that lists the file's
            // digest.
            uint64_t ci_validate_file_object(api_call& c)
            {
                auto& k = c.kernel;
                const auto record = k.file_objects.find(c.arg(0));
                const auto* file = record == k.file_objects.end() ? nullptr : record->second.opened.get();
                std::vector<std::byte> contents{};

                if (!file || !c.win_emu.file_sys.read_file(file->name, &contents))
                {
                    return status(status_invalid_parameter);
                }

                const auto result = verify_file(
                    k, {reinterpret_cast<const uint8_t*>(contents.data()), contents.size()}
                );

                write_results(c, result.signature(), c.arg(3), c.arg(5), c.arg(4));

                if (result.digest.empty())
                {
                    return status(result.status);
                }

                if (c.arg(6) && c.arg(7))
                {
                    if (k.read<uint32_t>(c.arg(7)) < result.digest.size())
                    {
                        return status(status_buffer_too_small);
                    }

                    c.win_emu.memory.write_memory(c.arg(6), result.digest.data(), result.digest.size());
                    k.write<uint32_t>(c.arg(7), static_cast<uint32_t>(result.digest.size()));
                }

                if (c.arg(8))
                {
                    k.write<uint32_t>(c.arg(8), algorithm_identifier(result.algorithm));
                }

                return status(result.status);
            }
        }

        std::vector<api_definition> code_integrity_api_definitions()
        {
            const auto ci = [](const std::string_view name, const api_function function) {
                return api_definition{.module = "CI.dll", .name = name, .function = function};
            };

            return {
                ci("CiCheckSignedFile", ci_check_signed_file),
                ci("CiFreePolicyInfo", ci_free_policy_info),
                ci("CiValidateFileObject", ci_validate_file_object),
                ci("CiVerifyHashInCatalog", ci_verify_hash_in_catalog),
            };
        }
    }
}
