#include "../std_include.hpp"
#include "lsa_policy_lookup.hpp"

#include "binary_writer.hpp"
#include "../registry/registry_utils.hpp"
#include "../windows_emulator.hpp"
#include <utils/finally.hpp>

#ifdef OS_WINDOWS
#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS

#include <ntsecapi.h>
#include <sspi.h>
#include <schannel.h>
#include <ntsecpkg.h>
#endif

namespace sogen
{
    struct host_schannel_credential
    {
        uint64_t package_index{};

#ifdef OS_WINDOWS
        CredHandle handle{};
        bool active{};

        ~host_schannel_credential()
        {
            if (this->active)
            {
                FreeCredentialsHandle(&this->handle);
            }
        }
#endif
    };

    struct host_schannel_context
    {
        std::shared_ptr<host_schannel_credential> credential;

#ifdef OS_WINDOWS
        CtxtHandle handle{};
        bool mapped{};
        bool state_requested{};
        ULONG attributes{};
        TimeStamp expiry{};
        bool active{};

        ~host_schannel_context()
        {
            if (this->active)
            {
                DeleteSecurityContext(&this->handle);
            }
        }
#endif
    };

    namespace
    {

#ifdef OS_WINDOWS
        void restore_schannel_state(CtxtHandle& context, const std::span<const uint8_t> state, SecBuffer& packed)
        {
            if (state.size() < 61)
            {
                throw std::runtime_error("Truncated Schannel state return");
            }

            const auto exported = ExportSecurityContext(&context, 0, &packed, nullptr);

            if (exported != SEC_E_OK)
            {
                throw std::runtime_error(
                    "Host Schannel state export failed: " + std::to_string(static_cast<uint32_t>(exported))
                );
            }

            auto bytes = std::span(static_cast<uint8_t*>(packed.pvBuffer), packed.cbBuffer);

            const auto read32 = [](const std::span<const uint8_t> data, const size_t offset) {
                uint32_t value{};
                std::memcpy(&value, data.data() + offset, sizeof(value));

                return value;
            };

            if (bytes.size() < 216 || read32(bytes, 0) != 1 || read32(bytes, 4) != 200 || read32(bytes, 8) != 0)
            {
                throw std::runtime_error("Unsupported Schannel packed-context format");
            }

            std::array<std::span<const uint8_t>, 4> keys;
            size_t offset = 61;

            for (size_t i = 0; i < keys.size(); ++i)
            {
                const auto length = read32(state, 45 + i * 4);

                if (length > state.size() - offset)
                {
                    throw std::runtime_error("Truncated Schannel state key");
                }

                keys[i] = state.subspan(offset, length);
                offset += length;
            }

            if (offset != state.size())
            {
                throw std::runtime_error("Trailing Schannel state data");
            }

            // Callback 7 returns counters and keys; the exported context keeps the other package state.
            for (const auto [source, destination, size] :
                 {std::array<size_t, 3>{0, 64, 16}, {16, 192, 4}, {20, 176, 16}, {36, 196, 8}, {44, 208, 1}})
            {
                std::memcpy(bytes.data() + destination, state.data() + source, size);
            }

            constexpr std::array<uint32_t, 4> key_types{2, 3, 16, 17};

            offset = 216;

            bool ended = false;

            while (offset < bytes.size())
            {
                if (bytes.size() - offset < 16)
                {
                    throw std::runtime_error("Truncated Schannel packed-context item");
                }

                const auto type = read32(bytes, offset);
                const auto capacity = read32(bytes, offset + 4);
                const auto length = read32(bytes, offset + 8);

                if ((capacity & 7) || length > capacity || capacity > bytes.size() - offset - 16)
                {
                    throw std::runtime_error("Invalid Schannel packed-context item");
                }

                for (size_t i = 0; i < keys.size(); ++i)
                {
                    if (type == key_types[i])
                    {
                        if (keys[i].size() != length || !length)
                        {
                            throw std::runtime_error("Schannel state key does not match the exported context");
                        }

                        std::memcpy(bytes.data() + offset + 16, keys[i].data(), length);
                        keys[i] = {};
                    }
                }

                offset += 16 + capacity;

                if (!type)
                {
                    ended = !capacity && offset == bytes.size();
                    break;
                }
            }

            if (!ended || std::ranges::any_of(keys, [](const auto key) { return !key.empty(); }))
            {
                throw std::runtime_error("Incomplete Schannel packed-context state");
            }

            auto* const provider = LoadLibraryExW(L"schannel.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);

            if (!provider)
            {
                throw std::runtime_error("Cannot load the host Schannel provider");
            }

            const auto unload = utils::finally([&] { FreeLibrary(provider); });

            const auto initialize = reinterpret_cast<SpUserModeInitializeFn>(
                GetProcAddress(provider, "SpUserModeInitialize")
            );

            ULONG version{};
            ULONG count{};
            PSECPKG_USER_FUNCTION_TABLE tables{};

            if (!initialize || initialize(SECPKG_INTERFACE_VERSION, &version, &tables, &count) != STATUS_SUCCESS
                || version != SECPKG_INTERFACE_VERSION_2 || !count || !tables || !tables[0].InitUserModeContext)
            {
                throw std::runtime_error("Unsupported host Schannel user interface");
            }

            for (ULONG i = 1; i < count; ++i)
            {
                if (tables[i].InitUserModeContext != tables[0].InitUserModeContext)
                {
                    throw std::runtime_error("Ambiguous host Schannel user interface");
                }
            }

            const auto restored = tables[0].InitUserModeContext(context.dwUpper, &packed);

            if (restored != STATUS_SUCCESS)
            {
                throw std::runtime_error(
                    "Host Schannel state restore failed: " + std::to_string(static_cast<uint32_t>(restored))
                );
            }
        }
#endif

        constexpr NTSTATUS k_status_none_mapped = static_cast<NTSTATUS>(0xC0000073);
        constexpr ULONG k_open_policy_reply_size_32 = 0x40;
        constexpr ULONG k_open_policy_reply_size_64 = 0x44;
        constexpr ULONG k_lookup_sids_min_success_reply_size_32 = 0xCC;
        constexpr ULONG k_lookup_sids_min_success_reply_size_64 = 0x10C;
        constexpr ULONG k_close_policy_reply_size_32 = 0x40;
        constexpr ULONG k_close_policy_reply_size_64 = 0x44;
        constexpr ULONG k_lookup_account_reply_size_32 = 0xDC;
        constexpr ULONG k_lookup_account_reply_size_64 = 0x11C;
        constexpr ULONG k_get_user_name_reply_size_32 = 0x78;
        constexpr ULONG k_get_user_name_reply_size_64 = 0x8C;

        constexpr uint32_t k_lsa_max_referenced_domains = 0x20;
        constexpr uint32_t k_sid_type_user = 1;
        constexpr uint32_t k_policy_lookup_account_procedure = 3;
        constexpr uint32_t k_sspi_get_user_name_procedure = 15;

        constexpr std::array<uint8_t, 16> k_lsarpc_interface = {
            0x78, 0x57, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
        };

        constexpr std::array<uint8_t, 16> k_policy_context_uuid = {
            0xBA, 0xA3, 0xDA, 0x01, 0x6E, 0x16, 0x62, 0x49, 0x81, 0x46, 0x13, 0x9B, 0x8A, 0x70, 0x69, 0xE7,
        };

        ULONG select_by_pointer_size(
            const utils::aligned_binary_writer& writer,
            const ULONG size_32,
            const ULONG size_64
        )
        {
            return writer.pointer_size() == utils::aligned_binary_writer::pointer_size_32 ? size_32 : size_64;
        }

        void pad_to_reply_size(utils::aligned_binary_writer& writer, const ULONG size_32, const ULONG size_64)
        {
            const auto reply_size = static_cast<size_t>(select_by_pointer_size(writer, size_32, size_64));
            const auto offset = static_cast<size_t>(writer.offset());

            if (offset < reply_size)
            {
                writer.pad(reply_size - offset);
            }
        }

        bool request_contains_sid(
            windows_emulator& win_emu,
            const lpc_request_context& c,
            const std::span<const uint8_t> sid
        )
        {
            if (sid.empty() || c.send_buffer_length < sid.size())
            {
                return false;
            }

            std::vector<uint8_t> request(c.send_buffer_length, 0);
            win_emu.emu().read_memory(c.send_buffer, request.data(), request.size());

            const auto it = std::ranges::search(request, sid);

            return it.begin() != request.end();
        }

        bool is_domain_user_sid(const std::span<const uint8_t> sid)
        {
            if (sid.size() < 12)
            {
                return false;
            }

            const auto sub_authority_count = sid[1];

            if (sub_authority_count < 2
                || sid.size() < static_cast<size_t>(8 + (sub_authority_count * sizeof(uint32_t))))
            {
                return false;
            }

            constexpr std::array<uint8_t, 6> nt_authority = {0, 0, 0, 0, 0, 5};

            if (!std::ranges::equal(nt_authority, sid.subspan(2, nt_authority.size())))
            {
                return false;
            }

            uint32_t first_sub_authority{};
            std::memcpy(&first_sub_authority, sid.data() + 8, sizeof(first_sub_authority));

            return first_sub_authority == 21;
        }

        std::vector<uint8_t> derive_account_domain_sid(const std::span<const uint8_t> sid)
        {
            if (!is_domain_user_sid(sid))
            {
                return {sid.begin(), sid.end()};
            }

            std::vector<uint8_t> domain_sid(sid.begin(), sid.end() - sizeof(uint32_t));
            --domain_sid[1];

            return domain_sid;
        }

        void write_lsa_unicode_string_header(utils::aligned_binary_writer& writer, const std::u16string_view value)
        {
            writer.write(static_cast<uint16_t>(value.size() * sizeof(char16_t)));
            writer.write(static_cast<uint16_t>((value.size() + 1) * sizeof(char16_t)));
            writer.write_ndr_pointer(true);
        }

        void write_lsa_translated_name(utils::aligned_binary_writer& writer, const std::u16string_view value)
        {
            writer.write(k_sid_type_user);
            writer.align_to(writer.pointer_size());
            write_lsa_unicode_string_header(writer, value);

            writer.write<int32_t>(0);
            writer.write<int32_t>(0);
            writer.align_to(writer.pointer_size());
            writer.write_ndr_u16string(value, false);
        }

        void write_lookup_sids_success_reply(
            utils::aligned_binary_writer& writer,
            const std::u16string_view domain,
            const std::span<const uint8_t> domain_sid,
            const std::u16string_view user
        )
        {
            writer.write_ndr_pointer(true);

            writer.write<uint32_t>(1);
            writer.write_ndr_pointer(true);
            writer.write(k_lsa_max_referenced_domains);

            writer.write_pointer_sized(1);

            write_lsa_unicode_string_header(writer, domain);

            writer.write_ndr_pointer(true);
            writer.write_ndr_u16string(domain, false);
            writer.align_to(writer.pointer_size());

            writer.write(static_cast<uint32_t>(domain_sid.empty() ? 0 : domain_sid[1]));
            writer.align_to(writer.pointer_size());
            writer.write(domain_sid.data(), domain_sid.size(), alignof(uint32_t));
            writer.align_to(writer.pointer_size());

            writer.write<uint32_t>(1);
            writer.write_ndr_pointer(true);
            writer.write_pointer_sized(1);

            write_lsa_translated_name(writer, user);

            writer.write<uint32_t>(1);
            writer.write(STATUS_SUCCESS);

            const auto min_reply_size = select_by_pointer_size(
                writer, k_lookup_sids_min_success_reply_size_32, k_lookup_sids_min_success_reply_size_64
            );

            if (writer.offset() < min_reply_size)
            {
                writer.pad(static_cast<size_t>(min_reply_size - writer.offset()));
            }
        }

        struct sspi_package_service
        {
            static NTSTATUS credentials_rpc(
                windows_emulator& emu,
                const uint32_t procedure,
                const lpc_request_context& c,
                utils::aligned_binary_writer& writer
            )
            {
                if (!emu.process.host_schannel_enabled)
                {
                    throw std::runtime_error("SSPI credentials require the explicit host Schannel backend");
                }

#ifndef OS_WINDOWS
                throw std::runtime_error("The host Schannel backend requires Windows");
#else
                const auto read64 = [&](const size_t offset) {
                    return emu.memory.read_memory<uint64_t>(c.send_buffer + offset);
                };

                const auto zero = [&](const size_t offset, const size_t length) {
                    for (size_t i = offset; i < offset + length; ++i)
                    {
                        if (emu.memory.read_memory<uint8_t>(c.send_buffer + i) != 0)
                        {
                            return false;
                        }
                    }

                    return true;
                };

                if (procedure == 5)
                {
                    if (c.send_buffer_length != 56 || c.recv_buffer_length < 52)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }

                    const auto found = emu.process.sspi_credentials.find(read64(48));
                    SECURITY_STATUS status = SEC_E_INVALID_HANDLE;

                    if (found != emu.process.sspi_credentials.end() && found->second->package_index == read64(40))
                    {
                        status = FreeCredentialsHandle(&found->second->handle);

                        if (status == SEC_E_OK)
                        {
                            found->second->active = false;
                            emu.process.sspi_credentials.erase(found);
                        }
                    }

                    writer.pad(48);
                    writer.write(status);

                    return STATUS_SUCCESS;
                }

                if (c.send_buffer_length < 104 || c.recv_buffer_length < 76 || !read64(40) || !zero(48, 16)
                    || !read64(72) || read64(88) != 0)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto length = emu.memory.read_memory<uint16_t>(c.send_buffer + 64);
                const auto maximum = emu.memory.read_memory<uint16_t>(c.send_buffer + 66);
                const auto tail = (104 + static_cast<size_t>(length) + 7) & ~size_t{7};

                if ((length & 1) || maximum < length || read64(80) != maximum / 2 || read64(96) != length / 2
                    || tail + 112 > c.send_buffer_length)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                std::u16string name(length / 2, u'\0');
                emu.memory.read_memory(c.send_buffer + 104, name.data(), length);

                if (name != u"Microsoft Unified Security Protocol Provider" && name != u"Schannel")
                {
                    throw std::runtime_error("Host SSPI supports only outbound Schannel credentials");
                }

                const auto package = std::ranges::find(emu.process.sspi_packages, name, &sspi_package_snapshot::name);

                if (package == emu.process.sspi_packages.end() || package->status != 0)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto auth = read64(tail + 24);
                const auto has_auth = read64(tail + 32) != 0;

                if (read64(tail) != SECPKG_CRED_OUTBOUND || !zero(tail + 8, 16) || has_auth != (auth != 0)
                    || c.send_buffer_length != tail + 112 + (has_auth ? 8 : 0)
                    || !zero(tail + 40, c.send_buffer_length - tail - 40))
                {
                    throw std::runtime_error(
                        "Unsupported SSPI credential principal, identity, callback or marshalled input"
                    );
                }

                SCH_CREDENTIALS credentials{};
                TLS_PARAMETERS parameters{};

                if (auth)
                {
                    static_assert(sizeof(SCH_CREDENTIALS) == 72 && sizeof(TLS_PARAMETERS) == 40);

                    emu.memory.read_memory(auth, &credentials, sizeof(credentials));

                    if ((credentials.dwVersion != SCH_CREDENTIALS_VERSION && credentials.dwVersion != 0)
                        || credentials.dwCredFormat || credentials.cCreds || credentials.paCred
                        || credentials.hRootStore || credentials.cMappers || credentials.aphMappers
                        || credentials.cTlsParameters > 1)
                    {
                        throw std::runtime_error(
                            "Unsupported Schannel credential version, certificate, store or mapper input"
                        );
                    }

                    if (credentials.cTlsParameters)
                    {
                        if (!credentials.pTlsParameters)
                        {
                            return STATUS_INVALID_PARAMETER;
                        }

                        emu.memory.read_memory(
                            reinterpret_cast<uint64_t>(credentials.pTlsParameters), &parameters, sizeof(parameters)
                        );

                        if (parameters.cAlpnIds || parameters.rgstrAlpnIds || parameters.cDisabledCrypto)
                        {
                            throw std::runtime_error("Unsupported nested Schannel ALPN or crypto restrictions");
                        }

                        parameters.pDisabledCrypto = nullptr;
                        credentials.pTlsParameters = &parameters;
                    }
                    else
                    {
                        credentials.pTlsParameters = nullptr;
                    }
                }

                if (emu.process.service_handle_serial == UINT64_MAX)
                {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }

                auto owner = std::make_shared<host_schannel_credential>();
                owner->package_index = static_cast<uint64_t>(package - emu.process.sspi_packages.begin());

                std::wstring host_name(name.begin(), name.end());
                TimeStamp expiry{};

                const auto status = AcquireCredentialsHandleW(
                    nullptr,
                    host_name.data(),
                    SECPKG_CRED_OUTBOUND,
                    nullptr,
                    auth ? &credentials : nullptr,
                    nullptr,
                    nullptr,
                    &owner->handle,
                    &expiry
                );

                uint64_t serial{};

                if (status == SEC_E_OK)
                {
                    owner->active = true;
                    serial = ++emu.process.service_handle_serial;
                    emu.process.sspi_credentials.emplace(serial, owner);
                }

                writer.write(status == SEC_E_OK ? owner->package_index : uint64_t{});
                writer.write(serial);
                writer.write(expiry.QuadPart);
                writer.pad(48);
                writer.write(status);

                return STATUS_SUCCESS;
#endif
            }

            static NTSTATUS context_rpc(
                windows_emulator& emu,
                const uint32_t procedure,
                const lpc_request_context& c,
                utils::aligned_binary_writer& writer
            )
            {
                if (!emu.process.host_schannel_enabled)
                {
                    throw std::runtime_error("SSPI contexts require the explicit host Schannel backend");
                }

#ifndef OS_WINDOWS
                throw std::runtime_error("The host Schannel backend requires Windows");
#else
                std::vector<uint8_t> request(c.send_buffer_length);

                emu.memory.read_memory(c.send_buffer, request.data(), request.size());

                const auto require = [&](const size_t offset, const size_t size) {
                    if (offset > request.size() || size > request.size() - offset)
                    {
                        throw std::runtime_error("Truncated SSPI context request");
                    }
                };

                const auto read32 = [&](const size_t offset) {
                    require(offset, sizeof(uint32_t));

                    uint32_t value{};
                    std::memcpy(&value, request.data() + offset, sizeof(value));

                    return value;
                };

                const auto read64 = [&](const size_t offset) {
                    require(offset, sizeof(uint64_t));

                    uint64_t value{};
                    std::memcpy(&value, request.data() + offset, sizeof(value));

                    return value;
                };

                size_t cursor = 0;

                const auto read_buffers = [&](const bool payloads) {
                    const auto version = read32(cursor);
                    const auto count = read32(cursor + 4);
                    const auto pointer = read64(cursor + 8);

                    cursor += 16;

                    if (version != SECBUFFER_VERSION || count > 18 || (!pointer && count))
                    {
                        throw std::runtime_error("Invalid SSPI context buffer descriptor");
                    }

                    std::vector<SecBuffer> buffers(count);

                    if (pointer)
                    {
                        if (read64(cursor) != count)
                        {
                            throw std::runtime_error("SSPI context buffer count mismatch");
                        }

                        cursor += 8;

                        const auto records = cursor;
                        const size_t stride = payloads ? 16 : 8;

                        require(records, count * stride);
                        cursor += count * stride;

                        for (size_t i = 0; i < count; ++i)
                        {
                            auto& buffer = buffers[i];
                            buffer.cbBuffer = read32(records + i * stride);
                            buffer.BufferType = read32(records + i * stride + 4);

                            if (payloads && read64(records + i * stride + 8))
                            {
                                if (read64(cursor) != buffer.cbBuffer)
                                {
                                    throw std::runtime_error("SSPI context payload size mismatch");
                                }

                                cursor += 8;
                                require(cursor, buffer.cbBuffer);
                                buffer.pvBuffer = request.data() + cursor;
                                cursor = (cursor + buffer.cbBuffer + 7) & ~size_t{7};
                            }
                            else if (buffer.cbBuffer)
                            {
                                throw std::runtime_error("Unsupported SSPI context buffer without payload");
                            }
                        }
                    }

                    return buffers;
                };

                if (procedure == 11)
                {
                    cursor = 56;

                    auto buffers = read_buffers(true);

                    if (((request.size() + 7) & ~size_t{7}) != cursor || c.recv_buffer_length < sizeof(SECURITY_STATUS))
                    {
                        return STATUS_INVALID_PARAMETER;
                    }

                    SECURITY_STATUS status = SEC_E_INVALID_HANDLE;
                    const auto found = emu.process.sspi_contexts.find(read64(48));

                    if (found != emu.process.sspi_contexts.end()
                        && found->second->credential->package_index == read64(40))
                    {
                        SecBufferDesc input{SECBUFFER_VERSION, static_cast<ULONG>(buffers.size()), buffers.data()};
                        status = ApplyControlToken(&found->second->handle, &input);
                    }

                    writer.write(status);

                    return STATUS_SUCCESS;
                }

                if (procedure == 7)
                {
                    if (request.size() != 56 || c.recv_buffer_length < 52)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }

                    SECURITY_STATUS status = SEC_E_INVALID_HANDLE;
                    const auto found = emu.process.sspi_contexts.find(read64(48));

                    if (found != emu.process.sspi_contexts.end()
                        && found->second->credential->package_index == read64(40))
                    {
                        status = DeleteSecurityContext(&found->second->handle);

                        if (status == SEC_E_OK)
                        {
                            found->second->active = false;
                            emu.process.sspi_contexts.erase(found);
                        }
                    }

                    writer.pad(48);
                    writer.write(status);

                    return STATUS_SUCCESS;
                }

                if (read64(40) || !read64(48))
                {
                    throw std::runtime_error("Unsupported SSPI context flags or target descriptor");
                }

                const auto lengths = read32(56);
                const auto name_bytes = lengths & 0xffffu;
                std::vector<SEC_WCHAR> target;
                size_t tail = 72;

                if (read64(64))
                {
                    if ((name_bytes & 1) || (lengths >> 16) < name_bytes || read64(72) != (lengths >> 16) / 2
                        || read64(80) || read64(88) != name_bytes / 2)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }

                    require(96, name_bytes);
                    target.resize(name_bytes / 2 + 1);
                    std::memcpy(target.data(), request.data() + 96, name_bytes);
                    tail = (96 + name_bytes + 7) & ~size_t{7};
                }
                else if (lengths)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto credential = emu.process.sspi_credentials.find(read64(tail + 8));

                if (credential == emu.process.sspi_credentials.end()
                    || credential->second->package_index != read64(tail))
                {
                    throw std::runtime_error("SSPI context requires a live acquired credential");
                }

                const auto previous = read64(tail + 24);
                auto owner = std::make_shared<host_schannel_context>();

                owner->credential = credential->second;

                if (previous)
                {
                    const auto found = emu.process.sspi_contexts.find(previous);

                    if (found == emu.process.sspi_contexts.end() || found->second->credential != credential->second
                        || read64(tail + 16) != credential->second->package_index)
                    {
                        throw std::runtime_error("SSPI context handle does not belong to the credential");
                    }

                    owner = found->second;
                }
                else if (read64(tail + 16))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto flags = read32(tail + 32);
                const auto representation = read32(tail + 36);

                if (!(flags & ISC_REQ_ALLOCATE_MEMORY) || read64(tail + 40) || read64(tail + 48))
                {
                    throw std::runtime_error("Unsupported SSPI context allocation or auxiliary input");
                }

                cursor = tail + 56;

                auto inputs = read_buffers(true);
                auto outputs = read_buffers(false);

                require(cursor, 48);

                const auto callback = read64(cursor);
                std::span<const uint8_t> returned_state;

                if (callback)
                {
                    if (!owner->mapped || !owner->state_requested || callback != 7 || read64(cursor + 8) != previous
                        || read64(cursor + 16) != 11 || read32(cursor + 28) != SECBUFFER_DATA || !read64(cursor + 32)
                        || read64(cursor + 40))
                    {
                        throw std::runtime_error("Unexpected SSPI context state return");
                    }

                    const auto length = read32(cursor + 24);

                    if (read64(cursor + 48) != length)
                    {
                        throw std::runtime_error("SSPI context state size mismatch");
                    }

                    cursor += 56;
                    require(cursor, length);
                    returned_state = std::span(request).subspan(cursor, length);
                    cursor += length;
                }
                else
                {
                    if (owner->state_requested
                        || std::ranges::any_of(std::span(request).subspan(cursor, 48), [](const uint8_t byte) {
                               return byte != 0;
                           }))
                    {
                        throw std::runtime_error("Unsupported SSPI context callback record");
                    }

                    cursor += 48;
                }

                if (cursor != request.size())
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto request_state = owner->mapped && !callback;

                if (!previous && emu.process.service_handle_serial == UINT64_MAX)
                {
                    return STATUS_INSUFFICIENT_RESOURCES;
                }

                SecBufferDesc input{SECBUFFER_VERSION, static_cast<ULONG>(inputs.size()), inputs.data()};
                SecBufferDesc output{SECBUFFER_VERSION, static_cast<ULONG>(outputs.size()), outputs.data()};
                SecBuffer packed{};

                const auto release_outputs = utils::finally([&] {
                    if (packed.pvBuffer)
                    {
                        FreeContextBuffer(packed.pvBuffer);
                    }

                    for (const auto& buffer : outputs)
                    {
                        if (buffer.pvBuffer)
                        {
                            FreeContextBuffer(buffer.pvBuffer);
                        }
                    }
                });

                ULONG attributes = owner->attributes;
                TimeStamp expiry = owner->expiry;
                SECURITY_STATUS status = SEC_E_OK;
                uint64_t serial = previous;

                if (!request_state)
                {
                    if (callback)
                    {
                        restore_schannel_state(owner->handle, returned_state, packed);
                        owner->state_requested = false;
                    }

                    status = InitializeSecurityContextW(
                        &credential->second->handle,
                        previous ? &owner->handle : nullptr,
                        target.empty() ? nullptr : target.data(),
                        flags,
                        0,
                        representation,
                        &input,
                        0,
                        &owner->handle,
                        &output,
                        &attributes,
                        &expiry
                    );

                    owner->active = owner->handle.dwLower || owner->handle.dwUpper;
                    owner->attributes = attributes;
                    owner->expiry = expiry;

                    if (!serial && owner->active)
                    {
                        serial = ++emu.process.service_handle_serial;
                        emu.process.sspi_contexts.emplace(serial, owner);
                    }

                    if (status == SEC_E_OK)
                    {
                        const auto exported = ExportSecurityContext(&owner->handle, 0, &packed, nullptr);

                        if (exported != SEC_E_OK && exported != SEC_E_CONTEXT_EXPIRED)
                        {
                            throw std::runtime_error(
                                "Host Schannel context export failed: "
                                + std::to_string(static_cast<uint32_t>(exported))
                            );
                        }
                    }
                    else if (status != SEC_I_CONTINUE_NEEDED && status != SEC_E_INCOMPLETE_MESSAGE)
                    {
                        throw std::runtime_error(
                            "SSPI context terminal error is not implemented: "
                            + std::to_string(static_cast<uint32_t>(status))
                        );
                    }
                }

                writer.write<uint64_t>(packed.pvBuffer ? 0x2000 : 0);
                writer.write<uint32_t>(SECBUFFER_VERSION);
                writer.write(static_cast<uint32_t>(outputs.size()));
                writer.write_ndr_pointer(!outputs.empty());

                if (!outputs.empty())
                {
                    writer.write(static_cast<uint64_t>(outputs.size()));

                    for (const auto& buffer : outputs)
                    {
                        writer.write(buffer.cbBuffer);
                        writer.write(buffer.BufferType);
                        writer.write_ndr_pointer(buffer.pvBuffer != nullptr);
                    }

                    for (const auto& buffer : outputs)
                    {
                        if (buffer.pvBuffer)
                        {
                            writer.write(static_cast<uint64_t>(buffer.cbBuffer));
                            writer.write(buffer.pvBuffer, buffer.cbBuffer);
                            writer.align_to(8);
                        }
                    }
                }

                const auto extra = std::ranges::any_of(inputs, [](const SecBuffer& buffer) {
                    return buffer.BufferType == SECBUFFER_MISSING || buffer.BufferType == SECBUFFER_EXTRA;
                });

                writer.write_ndr_pointer(extra);

                if (extra)
                {
                    writer.write<uint32_t>(SECBUFFER_VERSION);
                    writer.write(static_cast<uint32_t>(inputs.size()));
                    writer.write_ndr_pointer(true);
                    writer.write(static_cast<uint64_t>(inputs.size()));

                    for (const auto& buffer : inputs)
                    {
                        const auto changed = buffer.BufferType == SECBUFFER_MISSING
                            || buffer.BufferType == SECBUFFER_EXTRA;

                        writer.write(changed ? buffer.cbBuffer : ULONG{});
                        writer.write(changed ? buffer.BufferType : ULONG{});
                    }
                }

                writer.write(packed.cbBuffer);
                writer.write(packed.BufferType);
                writer.write_ndr_pointer(packed.pvBuffer != nullptr);

                if (packed.pvBuffer)
                {
                    writer.write(static_cast<uint64_t>(packed.cbBuffer));
                    writer.write(packed.pvBuffer, packed.cbBuffer);
                    writer.align_to(8);
                }

                writer.write(owner->credential->package_index);
                writer.write(serial);
                writer.write(attributes);
                writer.write(expiry.QuadPart);
                writer.write(status);
                writer.align_to(8);

                if (request_state)
                {
                    writer.write<uint64_t>(7);
                    writer.write(serial);
                    writer.write<uint64_t>(11);
                    writer.write<uint32_t>(0);
                    writer.write<uint32_t>(SECBUFFER_DATA);
                    writer.write_ndr_pointer(false);
                    writer.write<uint64_t>(1);
                }
                else
                {
                    writer.pad(48);
                }

                writer.write(STATUS_SUCCESS);

                if (writer.offset() > c.recv_buffer_length + 24)
                {
                    throw std::runtime_error("SSPI context reply exceeds the ALPC receive capacity");
                }

                owner->mapped = request_state || packed.pvBuffer;
                owner->state_requested = request_state;

                return STATUS_SUCCESS;
#endif
            }

            static NTSTATUS handle_rpc(
                windows_emulator& emu,
                const std::array<uint8_t, 16>& bound_interface,
                const uint32_t procedure,
                const lpc_request_context& c,
                utils::aligned_binary_writer& writer
            )
            {
                constexpr std::array<uint8_t, 16> interface_id = {
                    0xc8, 0xad, 0x32, 0x4f, 0x52, 0x60, 0x04, 0x4a, 0x87, 0x01, 0x29, 0x3c, 0xcf, 0x20, 0x96, 0xf0
                };

                if (bound_interface != interface_id || emu.process.is_wow64_process)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                if (!emu.process.sspi_packages_enabled)
                {
                    throw std::runtime_error("SSPI service requires an explicit package catalogue");
                }

                if (procedure == 0)
                {
                    if (c.send_buffer_length != 12 || c.recv_buffer_length < 32
                        || emu.memory.read_memory<uint64_t>(c.send_buffer) != 0
                        || emu.memory.read_memory<uint32_t>(c.send_buffer + 8) != 2)
                    {
                        return STATUS_INVALID_PARAMETER;
                    }

                    if (emu.process.service_handle_serial == UINT64_MAX)
                    {
                        return STATUS_INSUFFICIENT_RESOURCES;
                    }

                    std::array<uint8_t, 20> context{0, 0, 0, 0, 'S', 'o', 'g', 'e', 'n', 'S', 's', 'p'};
                    const auto serial = ++emu.process.service_handle_serial;

                    std::memcpy(context.data() + 12, &serial, sizeof(serial));

                    writer.write<uint32_t>(0);
                    writer.write(static_cast<uint32_t>(emu.process.sspi_packages.size()));
                    writer.write(context.data(), context.size());
                    writer.write(STATUS_SUCCESS);

                    emu.process.sspi_connections.push_back(context);

                    return STATUS_SUCCESS;
                }

                if (c.send_buffer_length < 20)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                std::array<uint8_t, 20> context{};
                emu.memory.read_memory(c.send_buffer, context.data(), context.size());

                if (std::ranges::find(emu.process.sspi_connections, context) == emu.process.sspi_connections.end())
                {
                    return STATUS_INVALID_HANDLE;
                }

                if (procedure == 4 || procedure == 5)
                {
                    return credentials_rpc(emu, procedure, c, writer);
                }

                if (procedure == 6 || procedure == 7 || procedure == 11)
                {
                    return context_rpc(emu, procedure, c, writer);
                }

                if (procedure != 3)
                {
                    throw std::runtime_error("Unsupported SSPI service procedure " + std::to_string(procedure));
                }

                // SPM dispatch 4 returns a 216-byte message, followed in NDR by a
                // six-word callback record and the RPC status. The three strings
                // share one guest VM allocation released by LsaFreeReturnBuffer.
                constexpr uint32_t message_size = 216;
                constexpr uint32_t reply_size = 24 + message_size + 48 + 4;

                if (c.send_buffer_length != 32 + message_size || c.recv_buffer_length < reply_size)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                if (emu.memory.read_memory<uint32_t>(c.send_buffer + 20) != message_size
                    || emu.memory.read_memory<uint64_t>(c.send_buffer + 24) != message_size)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto request = c.send_buffer + 32;
                const auto dispatch = emu.memory.read_memory<uint32_t>(request + 40);

                if (dispatch != 4)
                {
                    throw std::runtime_error("Unsupported SSPI SPM dispatch " + std::to_string(dispatch));
                }

                if (emu.memory.read_memory<uint32_t>(request) != (message_size << 16 | (message_size - 40)))
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto index = emu.memory.read_memory<uint64_t>(request + 64);

                if (index >= emu.process.sspi_packages.size())
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto& package = emu.process.sspi_packages[index];
                std::vector<uint8_t> message(message_size);

                emu.memory.read_memory(request, message.data(), 72);

                utils::aligned_binary_writer body(message);
                body.write_at(44, package.status);

                uint64_t allocation{};
                size_t extent{};

                try
                {
                    if ((package.status & 0x80000000u) == 0)
                    {
                        const auto bytes = (package.name.size() + package.comment.size() + package.dll.size() + 3)
                            * sizeof(char16_t);

                        extent = (bytes + 0xfff) & ~size_t{0xfff};
                        allocation = emu.memory.allocate_memory(extent, memory_permission::read_write);

                        if (!allocation)
                        {
                            return STATUS_NO_MEMORY;
                        }

                        auto address = allocation;
                        uint64_t field = 72;

                        for (const auto* text : {&package.name, &package.comment, &package.dll})
                        {
                            const auto length = static_cast<uint16_t>(text->size() * sizeof(char16_t));
                            const auto capacity = static_cast<uint16_t>(length + sizeof(char16_t));

                            body.write_at(field, length);
                            body.write_at(field + 2, capacity);
                            body.write_at(field + 8, address);

                            emu.memory.write_memory(address, text->c_str(), capacity);
                            address += capacity;
                            field += 16;
                        }

                        body.write_at(120, package.binding_fields.data(), sizeof(package.binding_fields));
                    }

                    writer.write(message_size);
                    writer.write_ndr_pointer(true);
                    writer.write_pointer_sized(message_size);
                    writer.write(message.data(), message.size());
                    writer.pad(48);
                    writer.write(STATUS_SUCCESS);

                    return STATUS_SUCCESS;
                }
                catch (...)
                {
                    if (allocation)
                    {
                        emu.memory.release_memory(allocation, extent);
                    }

                    throw;
                }
            }
        };

        struct lsa_policy_lookup_port : rpc_port
        {
            /*
             * The layout for this RPC port seems to be all documented here:
             * https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-lsad/1b5471ef-4c33-4a91-b079-dfcbb82f05cc
             */
            NTSTATUS handle_rpc(
                windows_emulator& win_emu,
                const uint32_t procedure_id,
                const lpc_request_context& c,
                utils::aligned_binary_writer& writer,
                std::vector<alpc_reply_handle>& /*reply_handles*/
            ) override
            {
                if (this->bound_interface() == k_lsarpc_interface)
                {
                    switch (procedure_id)
                    {
                    case 0:
                        return handle_close_policy(win_emu, writer);

                    case 44:
                        return handle_open_policy(win_emu, writer);

                    case 7:
                    case 46:
                        return handle_query_policy(win_emu, c, writer);

                    case 57:
                        return handle_lookup_sids(win_emu, c, writer);

                    default:
                        return STATUS_NOT_SUPPORTED;
                    }
                }

                switch (procedure_id)
                {
                case 0:
                    return handle_open_policy(win_emu, writer);
                case 1:
                    return handle_close_policy(win_emu, writer);
                case 2:
                    return handle_lookup_sids(win_emu, c, writer);
                case 5:
                    return handle_query_policy(win_emu, c, writer);
                case k_policy_lookup_account_procedure:
                    return handle_lookup_account(win_emu, writer);
                case k_sspi_get_user_name_procedure:
                    return handle_get_user_name(win_emu, writer);
                default:
                    return STATUS_NOT_SUPPORTED;
                }
            }

          private:
            static NTSTATUS handle_query_policy(
                windows_emulator& win_emu,
                const lpc_request_context& c,
                utils::aligned_binary_writer& writer
            )
            {
                if (c.send_buffer_length < 22)
                {
                    return STATUS_INVALID_PARAMETER;
                }

                const auto information_class = win_emu.memory.read_memory<uint16_t>(c.send_buffer + 20);

                if (information_class != 3 && information_class != 5)
                {
                    writer.write_ndr_pointer(false);
                    writer.write(STATUS_INVALID_INFO_CLASS);

                    return STATUS_SUCCESS;
                }

                const auto domain = information_class == 3 ? u"WORKGROUP"s
                                                           : registry_utils::get_account_domain(win_emu.registry);

                const auto sid = information_class == 3 ? std::vector<uint8_t>{}
                                                        : derive_account_domain_sid(win_emu.process.sid);

                writer.write_ndr_pointer(true);
                writer.write(information_class);
                writer.align_to(writer.pointer_size());

                write_lsa_unicode_string_header(writer, domain);
                writer.write_ndr_pointer(!sid.empty());
                writer.write_ndr_u16string(domain, false);

                if (!sid.empty())
                {
                    writer.align_to(writer.pointer_size());
                    writer.write(static_cast<uint32_t>(sid[1]));
                    writer.align_to(writer.pointer_size());
                    writer.write(sid.data(), sid.size(), alignof(uint32_t));
                }

                writer.write(STATUS_SUCCESS);

                return STATUS_SUCCESS;
            }

            static NTSTATUS handle_lookup_account(windows_emulator& win_emu, utils::aligned_binary_writer& writer)
            {
                const auto domain = utils::string::to_lower(registry_utils::get_account_domain(win_emu.registry));
                const auto domain_sid = derive_account_domain_sid(win_emu.process.sid);

                writer.write_ndr_pointer(true);
                writer.write<uint32_t>(1);
                writer.write_ndr_pointer(true);
                writer.write(k_lsa_max_referenced_domains);

                writer.write_pointer_sized(1);

                write_lsa_unicode_string_header(writer, domain);

                writer.write_ndr_pointer(true);
                writer.write_ndr_u16string(domain, false);

                writer.align_to(writer.pointer_size());

                writer.write(static_cast<uint32_t>(domain_sid[1]));
                writer.align_to(writer.pointer_size());
                writer.write(domain_sid.data(), domain_sid.size(), alignof(uint32_t));
                writer.align_to(writer.pointer_size());

                writer.write<uint32_t>(1);
                writer.write_ndr_pointer(true);
                writer.write_pointer_sized(1);
                writer.write(k_sid_type_user);
                writer.write_ndr_pointer(true);
                writer.write<uint32_t>(0);
                writer.write<uint32_t>(0);
                writer.write(static_cast<uint32_t>(win_emu.process.sid[1]));
                writer.align_to(writer.pointer_size());
                writer.write(win_emu.process.sid.data(), win_emu.process.sid.size(), alignof(uint32_t));
                writer.write<uint32_t>(1);

                pad_to_reply_size(writer, k_lookup_account_reply_size_32, k_lookup_account_reply_size_64);

                return STATUS_SUCCESS;
            }

            static NTSTATUS handle_get_user_name(windows_emulator& win_emu, utils::aligned_binary_writer& writer)
            {
                const auto domain = registry_utils::get_account_domain(win_emu.registry);
                const auto user = registry_utils::get_user_name(win_emu.registry);
                const auto name = domain + u"\\" + user;
                const auto length = static_cast<uint16_t>(name.size() * sizeof(char16_t));

                writer.write(length);
                writer.write(static_cast<uint16_t>(length + sizeof(char16_t)));
                writer.write_ndr_pointer(true);
                writer.write_ndr_u16string(name, false);

                pad_to_reply_size(writer, k_get_user_name_reply_size_32, k_get_user_name_reply_size_64);

                return STATUS_SUCCESS;
            }

            static NTSTATUS handle_open_policy(windows_emulator& win_emu, utils::aligned_binary_writer& writer)
            {
                (void)win_emu;

                const auto reply_offset = writer.offset();

                writer.pad(select_by_pointer_size(writer, k_open_policy_reply_size_32, k_open_policy_reply_size_64));
                writer.write_at(reply_offset + 0x04, k_policy_context_uuid.data(), k_policy_context_uuid.size());

                return STATUS_SUCCESS;
            }

            static NTSTATUS handle_lookup_sids(
                windows_emulator& win_emu,
                const lpc_request_context& c,
                utils::aligned_binary_writer& writer
            )
            {
                if (request_contains_sid(win_emu, c, win_emu.process.sid))
                {
                    const auto domain = registry_utils::get_account_domain(win_emu.registry);
                    const auto domain_sid = derive_account_domain_sid(win_emu.process.sid);
                    const auto user = registry_utils::get_user_name(win_emu.registry);

                    write_lookup_sids_success_reply(writer, domain, domain_sid, user);

                    return STATUS_SUCCESS;
                }

                return write_lookup_not_mapped_reply(writer);
            }

            static NTSTATUS write_lookup_not_mapped_reply(utils::aligned_binary_writer& writer)
            {
                writer.write_ndr_pointer(false);
                writer.write<uint32_t>(0);
                writer.write_ndr_pointer(false);
                writer.write<uint32_t>(0);
                writer.write(k_status_none_mapped);

                return STATUS_SUCCESS;
            }

            static NTSTATUS handle_close_policy(windows_emulator& win_emu, utils::aligned_binary_writer& writer)
            {
                (void)win_emu;
                writer.pad(select_by_pointer_size(writer, k_close_policy_reply_size_32, k_close_policy_reply_size_64));

                return STATUS_SUCCESS;
            }
        };
    }

    std::unique_ptr<port> create_lsa_policy_lookup_port()
    {
        return std::make_unique<lsa_policy_lookup_port>();
    }

    NTSTATUS handle_sspi_package_rpc(
        windows_emulator& emu,
        const std::array<uint8_t, 16>& bound_interface,
        const uint32_t procedure,
        const lpc_request_context& c,
        utils::aligned_binary_writer& writer
    )
    {
        return sspi_package_service::handle_rpc(emu, bound_interface, procedure, c, writer);
    }

} // namespace sogen
