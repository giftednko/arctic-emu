#include "../std_include.hpp"
#include "api_port.hpp"

#include "../windowing/win32k_userconnect.hpp"
#include "../windows_emulator.hpp"
#include "../sxs/activation_context_request.hpp"

namespace sogen
{

    namespace
    {
        bool is_user_server_dll_index(const uint64_t server_dll_index)
        {
            return server_dll_index <= std::numeric_limits<uint32_t>::max()
                && static_cast<uint32_t>(server_dll_index) == win32k_userconnect::k_user_server_dll_index;
        }

        constexpr uint32_t k_base_srv_nls_get_user_info_api = 0x0001001b;
        constexpr uint32_t k_base_srv_sxs_create_activation_context_api = 0x0001001e;

        // Retained KERNEL32 CsrBasepCreateActCtxCommon and the native CSR capture
        // qualify this x64 0x1F8 layout. Offsets below are relative to the body,
        // after the 0x40-byte CSR header; no other SxS request layout is admitted.
        constexpr size_t k_actctx_body_size = 0x1f8;
        constexpr std::array<size_t, 4> k_actctx_strings{0x08, 0x20, 0x58, 0x88};
        constexpr std::array<size_t, 7> k_actctx_pointers{0x10, 0x28, 0x30, 0x40, 0x60, 0x90, 0xb8};

        template <typename T>
        T context_field(const std::vector<uint8_t>& bytes, const size_t offset)
        {
            T value{};
            std::memcpy(&value, bytes.data() + offset, sizeof(value));

            return value;
        }

        void normalize_actctx_body(std::vector<uint8_t>& body)
        {
            for (const auto offset : k_actctx_pointers)
            {
                std::fill_n(body.data() + offset, 8, uint8_t{});
            }

            for (const auto offset : k_actctx_strings)
            {
                std::fill_n(body.data() + offset + 2, 6, uint8_t{});
            }
        }

        lpc_request_result handle_create_actctx(windows_emulator& emu, const lpc_request_context& c)
        {
            if (emu.process.is_wow64_process || c.send_buffer_length != k_actctx_body_size + 0x18
                || c.recv_buffer_length < c.send_buffer_length)
            {
                throw std::runtime_error("Unsupported CSR activation-context request layout");
            }

            std::vector<uint8_t> payload(c.send_buffer_length);

            if (!emu.memory.try_read_memory(c.send_buffer, payload.data(), payload.size()))
            {
                throw std::runtime_error("Unreadable CSR activation-context request");
            }

            std::vector<uint8_t> body(payload.begin() + 0x18, payload.end());
            auto normalized = body;

            normalize_actctx_body(normalized);

            std::array<std::vector<uint8_t>, 4> strings;

            for (size_t index = 0; index < strings.size(); ++index)
            {
                const auto offset = k_actctx_strings[index];
                const auto length = context_field<uint16_t>(body, offset);
                const auto capacity = context_field<uint16_t>(body, offset + 2);
                const auto address = context_field<uint64_t>(body, offset + 8);

                if ((length & 1) != 0 || length > 4096 || length > capacity)
                {
                    throw std::runtime_error("Unsupported CSR activation-context string");
                }

                strings[index].resize(length);

                if (length && !emu.memory.try_read_memory(address, strings[index].data(), length))
                {
                    throw std::runtime_error("Unreadable CSR activation-context string");
                }
            }

            const auto manifest_size = context_field<uint64_t>(body, 0x48);
            const auto manifest_address = context_field<uint64_t>(body, 0x40);

            if (manifest_size == 0 || manifest_size > 8 * 1024 * 1024)
            {
                throw std::runtime_error("Unsupported CSR activation-context manifest extent");
            }

            std::vector<uint8_t> manifest(static_cast<size_t>(manifest_size));

            if (!emu.memory.try_read_memory(manifest_address, manifest.data(), manifest.size()))
            {
                throw std::runtime_error("Unreadable CSR activation-context manifest");
            }

            const auto& entries = emu.process.activation_contexts;

            const auto found = std::ranges::find_if(entries, [&](const activation_context_snapshot& entry) {
                return entry.request == normalized && entry.strings == strings && entry.manifest == manifest;
            });

            if (found == entries.end())
            {
                throw std::runtime_error("Missing captured CSR activation-context response");
            }

            const auto output = context_field<uint64_t>(body, 0xb8);
            uint64_t previous{};

            if (!emu.memory.try_read_memory(output, &previous, sizeof(previous)) || previous != 0)
            {
                throw std::runtime_error("Unsupported CSR activation-context output slot");
            }

            const auto region = emu.memory.get_region_info(output);

            if (!region.is_committed
                || (region.permissions.common & memory_permission::write) == memory_permission::none
                || region.permissions.is_guarded() || output < region.start || output - region.start > region.length
                || region.length - (output - region.start) < sizeof(uint64_t))
            {
                throw std::runtime_error("Unwritable CSR activation-context output slot");
            }

            const auto extent = (found->context.size() + 0xfff) & ~size_t{0xfff};

            const auto address = emu.memory.allocate_memory(
                extent, memory_permission::read, false, 0, memory_region_kind::server_section_view
            );

            if (!address)
            {
                return {STATUS_NO_MEMORY};
            }

            try
            {
                emu.memory.write_memory(address, found->context.data(), found->context.size());

                // Keep the caller's pointers, handles and descriptor padding. Only
                // native-observed service output bytes differ in the normalized reply.
                for (size_t index = 0; index < body.size(); ++index)
                {
                    if (found->request[index] != found->reply[index])
                    {
                        payload[0x18 + index] = found->reply[index];
                    }
                }

                std::fill_n(payload.begin() + 0x0c, sizeof(uint32_t), uint8_t{});
                emu.memory.write_memory(output, &address, sizeof(address));
            }
            catch (...)
            {
                emu.memory.release_memory(address, 0);
                throw;
            }

            return {STATUS_SUCCESS, std::move(payload)};
        }

        bool is_api_request(windows_emulator& win_emu, const lpc_request_context& c, const uint32_t expected_api)
        {
            const ULONG api_number_offset = 0x08u;

            if (c.send_buffer_length < api_number_offset + sizeof(uint32_t))
            {
                return false;
            }

            uint32_t api_number{};

            return win_emu.memory.try_read_memory(c.send_buffer + api_number_offset, &api_number, sizeof(api_number))
                && api_number == expected_api;
        }

        struct wow64_userconnect_payload
        {
            uint64_t request_capture_handle{};
            uint64_t request_reserved0{};
            uint64_t capture_buffer_ptr{};
            uint64_t server_dll_index{};
            uint64_t user_connect_ptr{};
            uint64_t user_connect_length{};
        };

        static_assert(sizeof(wow64_userconnect_payload) == 0x30);
        static_assert(offsetof(wow64_userconnect_payload, capture_buffer_ptr) == 0x10);
        static_assert(offsetof(wow64_userconnect_payload, server_dll_index) == 0x18);
        static_assert(offsetof(wow64_userconnect_payload, user_connect_ptr) == 0x20);
        static_assert(offsetof(wow64_userconnect_payload, user_connect_length) == 0x28);

        bool try_read_wow64_payload(
            windows_emulator& win_emu,
            const lpc_request_context& c,
            wow64_userconnect_payload& payload
        )
        {
            if (c.send_buffer_length < sizeof(payload))
            {
                return false;
            }

            if (!win_emu.memory.try_read_memory(c.send_buffer, &payload, sizeof(payload)))
            {
                return false;
            }

            if (!is_user_server_dll_index(payload.server_dll_index))
            {
                return false;
            }

            if (payload.user_connect_ptr == 0 || payload.user_connect_ptr > std::numeric_limits<uint32_t>::max())
            {
                return false;
            }

            if (payload.user_connect_length != sizeof(USER_SHAREDINFO)
                && payload.user_connect_length
                    != (sizeof(USER_SHAREDINFO) + win32k_userconnect::k_wow64_userconnect_header_size))
            {
                return false;
            }

            return true;
        }

        bool try_read_reply_server_dll_index(
            windows_emulator& win_emu,
            const lpc_request_context& c,
            uint32_t& server_dll_index
        )
        {
            server_dll_index = 0;
            return win_emu.memory.try_read_memory(c.recv_buffer + 0x18, &server_dll_index, sizeof(server_dll_index));
        }

        NTSTATUS try_write_wow64_userconnect_response(
            windows_emulator& win_emu,
            const wow64_userconnect_payload& payload
        )
        {
            uint32_t destination{};

            const auto destination_status = win32k_userconnect::resolve_wow64_destination(
                payload.user_connect_ptr, payload.user_connect_length, destination
            );

            if (destination_status != STATUS_SUCCESS)
            {
                return destination_status;
            }

            // user32's UserClientDllInitialize raw-copies this reply verbatim into _gSharedInfo, and
            // the WoW64 client slots SHAREDINFO the same way the 64-bit one does.
            if (!win32k_userconnect::try_write_user_shared_info(win_emu.memory, destination, win_emu.process))
            {
                return STATUS_INVALID_PARAMETER;
            }

            return STATUS_SUCCESS;
        }

        struct api_port : port
        {
            static bool resolve_reply_base(windows_emulator& win_emu, const lpc_request_context& c, uint64_t& base)
            {
                base = 0;

                // CSRSS ApiPort connect reply has PORT_DATA_ENTRY @ +0x20.
                if (c.recv_buffer_length < (0x20 + sizeof(PORT_DATA_ENTRY<EmulatorTraits<Emu64>>)))
                {
                    return false;
                }

                PORT_DATA_ENTRY<EmulatorTraits<Emu64>> direct_entry{};

                if (!win_emu.memory.try_read_memory(c.recv_buffer + 0x20, &direct_entry, sizeof(direct_entry)))
                {
                    return false;
                }

                if (direct_entry.Base == 0)
                {
                    return false;
                }

                base = direct_entry.Base;

                return true;
            }

            lpc_request_result handle_request(windows_emulator& win_emu, const lpc_request_context& c) override
            {
                if (is_api_request(win_emu, c, k_base_srv_sxs_create_activation_context_api))
                {
                    if (!win_emu.process.activation_contexts.empty())
                    {
                        return handle_create_actctx(win_emu, c);
                    }

                    return sxs::handle_create_activation_context(win_emu, c);
                }

                if (is_api_request(win_emu, c, k_base_srv_nls_get_user_info_api))
                {
                    // BASESRV BaseSrvNlsGetUserInfo, called by kernelbase's GetCurrentNlsCache.
                    // Sogen does not emulate the private 0x67c-byte NLS server cache. Returning
                    // a failing status here intentionally selects GetCurrentNlsCache's native
                    // registry-backed fallback (Control Panel\International / NlsUpdateCacheInfo)
                    // instead of reporting success with an uninitialized capture buffer.
                    return {STATUS_NOT_SUPPORTED, lpc_request_result::reply_in_place};
                }

                wow64_userconnect_payload payload{};

                if (try_read_wow64_payload(win_emu, c, payload))
                {
                    const auto status = try_write_wow64_userconnect_response(win_emu, payload);

                    if (status != STATUS_SUCCESS)
                    {
                        win_emu.log.warn(
                            "ApiPort WOW64 userconnect write failed: status=0x%X, ptr=0x%llX, len=0x%llX\n",
                            status,
                            static_cast<unsigned long long>(payload.user_connect_ptr),
                            static_cast<unsigned long long>(payload.user_connect_length)
                        );

                        return {status, lpc_request_result::reply_in_place};
                    }

                    if (!win32k_userconnect::try_bootstrap_client_pfn_arrays_from_ntdll(win_emu))
                    {
                        win_emu.log.warn("ApiPort userconnect callback-table bootstrap failed\n");
                    }

                    return {STATUS_SUCCESS, lpc_request_result::reply_in_place};
                }

                uint32_t server_dll_index{};

                if (!try_read_reply_server_dll_index(win_emu, c, server_dll_index)
                    || server_dll_index != win32k_userconnect::k_user_server_dll_index)
                {
                    return {STATUS_SUCCESS, lpc_request_result::reply_in_place};
                }

                uint64_t base{};

                if (!resolve_reply_base(win_emu, c, base))
                {
                    win_emu.log.warn("ApiPort userconnect reply base resolution failed\n");
                    return {STATUS_INVALID_PARAMETER, lpc_request_result::reply_in_place};
                }

                if (!win32k_userconnect::try_write_api_port_userconnect_reply(win_emu.memory, base, win_emu.process))
                {
                    win_emu.log.warn("ApiPort userconnect shared info write failed\n");
                    return {STATUS_INVALID_PARAMETER, lpc_request_result::reply_in_place};
                }

                if (!win32k_userconnect::try_bootstrap_client_pfn_arrays_from_ntdll(win_emu))
                {
                    win_emu.log.warn("ApiPort userconnect callback-table bootstrap failed\n");
                }

                return {STATUS_SUCCESS, lpc_request_result::reply_in_place};
            }
        };
    }

    void validate_activation_context_snapshots(const std::vector<activation_context_snapshot>& entries)
    {
        if (entries.size() > 16)
        {
            throw std::invalid_argument("Activation-context capture count exceeded");
        }

        size_t total{};

        for (const auto& entry : entries)
        {
            if (entry.request.size() != k_actctx_body_size || entry.reply.size() != k_actctx_body_size
                || entry.manifest.empty() || entry.manifest.size() > 8 * 1024 * 1024 || entry.context.size() < 32
                || entry.context.size() > 8 * 1024 * 1024)
            {
                throw std::invalid_argument("Invalid activation-context capture extent");
            }

            auto request = entry.request;
            auto reply = entry.reply;

            normalize_actctx_body(request);
            normalize_actctx_body(reply);

            if (request != entry.request || reply != entry.reply || context_field<uint32_t>(request, 0) != 0x41
                || context_field<uint32_t>(request, 4) != 9 || context_field<uint64_t>(request, 0x18) != 0x10101
                || context_field<uint64_t>(request, 0x38) != UINT64_MAX
                || context_field<uint64_t>(request, 0x48) != entry.manifest.size()
                || context_field<uint64_t>(request, 0xb0) != 2)
            {
                throw std::invalid_argument("Unsupported activation-context capture layout");
            }

            for (size_t index = 0; index < request.size(); ++index)
            {
                if (request[index] != reply[index] && !(index >= 0xa8 && index < 0xb0)
                    && !(index >= 0xc8 && index < 0xd8))
                {
                    throw std::invalid_argument("Unqualified activation-context reply mutation");
                }
            }

            for (size_t index = 0; index < entry.strings.size(); ++index)
            {
                const auto size = entry.strings[index].size();

                if (size > 4096 || (size & 1) != 0 || size != context_field<uint16_t>(request, k_actctx_strings[index]))
                {
                    throw std::invalid_argument("Invalid activation-context captured string");
                }

                total += size;
            }

            if (context_field<uint32_t>(entry.context, 0) != 0x78746341
                || context_field<uint32_t>(entry.context, 4) != 32 || context_field<uint32_t>(entry.context, 8) != 1
                || context_field<uint32_t>(entry.context, 12) != entry.context.size()
                || context_field<uint32_t>(entry.context, 16) >= entry.context.size()
                || context_field<uint32_t>(entry.context, 24) >= entry.context.size())
            {
                throw std::invalid_argument("Invalid captured activation-context data header");
            }

            total += entry.manifest.size() + entry.context.size();

            if (total > 16 * 1024 * 1024)
            {
                throw std::invalid_argument("Activation-context capture byte limit exceeded");
            }
        }
    }

    std::unique_ptr<port> create_api_port()
    {
        return std::make_unique<api_port>();
    }

} // namespace sogen
