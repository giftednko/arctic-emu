#include "../std_include.hpp"
#include "service_control.hpp"

#include "binary_writer.hpp"
#include "../windows_emulator.hpp"

namespace sogen
{

    namespace
    {
        // The \RPC Control\ntsvcs ALPC port hosts several RPC interfaces. The one that matters here is svcctl
        // (the Service Control Manager), {367ABB81-9844-35F1-AD32-98F038001003}: while creating a render audio
        // client, mmdevapi opens the "AudioSrv" service through it (OpenSCManagerW -> OpenServiceW ->
        // SubscribeServiceChangeNotifications) so it can react to the audio service restarting. The same port
        // also carries the PnP / Plug-and-Play interface (CM_* config-manager notifications); those callers
        // tolerate an empty success reply, which is the fallback below.
        constexpr std::array<uint8_t, 16> k_iface_svcctl = {0x81, 0xbb, 0x7a, 0x36, 0x44, 0x98, 0xf1, 0x35,
                                                            0xad, 0x32, 0x98, 0xf0, 0x38, 0x00, 0x10, 0x03};

        // svcctl opnums. NOTE: this Windows build's svcctl client uses opnum numbers shifted from the classic
        // MS-SCMR table - observed on the wire: ROpenSCManagerW arrives as opnum 64 (its [in] is the
        // "ServicesActive" database string + access, with no input handle). Follow-on opnums are discovered the
        // same way; the classic numbers are kept as fallbacks.
        constexpr uint32_t k_svcctl_close_handle = 0;       // RCloseServiceHandle ([in,out] handle)
        constexpr uint32_t k_svcctl_query_status = 6;       // RQueryServiceStatus (service handle -> SERVICE_STATUS)
        constexpr uint32_t k_svcctl_open_service_w = 16;    // ROpenServiceW (SCM handle + name + access)
        constexpr uint32_t k_svcctl_subscribe = 55;         // SubscribeServiceChangeNotifications (handle + mask)
        constexpr uint32_t k_svcctl_open_sc_manager_w = 64; // ROpenSCManagerW (database string + access)

        constexpr uint32_t k_error_success = 0;
        constexpr uint32_t k_error_access_denied = 5; // mmdevapi treats this from the subscribe as non-fatal

        // Fabricated SC_RPC_HANDLEs. The SCM is fully stubbed, so the bytes only need to round-trip: the client
        // stores the handle from Open* and hands it back on the follow-on Open/Close/Notify calls.
        constexpr std::array<uint8_t, 16> k_scm_handle_uuid = {0x53, 0x6f, 0x67, 0x65, 0x6e, 0x53, 0x43, 0x4d,
                                                               0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
        constexpr std::array<uint8_t, 16> k_service_handle_uuid = {0x53, 0x6f, 0x67, 0x65, 0x6e, 0x53, 0x76, 0x63,
                                                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02};
        constexpr std::array<uint8_t, 16> k_null_handle_uuid = {};

        // An NDR [out] context handle: a 4-byte attributes field followed by the 16-byte handle UUID.
        void write_context_handle(utils::aligned_binary_writer& writer, const std::array<uint8_t, 16>& uuid)
        {
            writer.write<uint32_t>(0); // context handle attributes
            writer.write(uuid.data(), uuid.size(), 1);
        }

        void write_return(utils::aligned_binary_writer& writer, const uint32_t win32_error)
        {
            writer.align_to(sizeof(uint32_t));
            writer.write<uint32_t>(win32_error);
        }

        struct service_control_port : rpc_port
        {
            using context_handle = std::array<uint8_t, 20>;

            struct open_context
            {
                std::u16string name; // Empty names identify the service-control manager.
                uint32_t access{};

                void serialize(utils::buffer_serializer& buffer) const
                {
                    buffer.write(name);
                    buffer.write(access);
                }

                void deserialize(utils::buffer_deserializer& buffer)
                {
                    buffer.read(name);
                    buffer.read(access);
                }
            };

            std::map<context_handle, open_context> contexts;

            void serialize_object(utils::buffer_serializer& buffer) const override
            {
                rpc_port::serialize_object(buffer);
                buffer.write_map(contexts);
            }

            void deserialize_object(utils::buffer_deserializer& buffer) override
            {
                rpc_port::deserialize_object(buffer);
                buffer.read_map(contexts);
                if (contexts.size() > 256)
                {
                    throw std::runtime_error("Service context limit exceeded");
                }
            }

            context_handle open(windows_emulator& emu, std::u16string name, const uint32_t access)
            {
                // A process-wide serial prevents another port's context from aliasing this one.
                context_handle handle{0, 0, 0, 0, 'S', 'o', 'g', 'e', 'n', 'S', 'v', 'c'};
                const auto serial = ++emu.process.service_handle_serial;
                std::memcpy(handle.data() + 12, &serial, sizeof(serial));
                contexts.emplace(handle, open_context{.name = std::move(name), .access = access});
                return handle;
            }

            NTSTATUS handle_snapshot(windows_emulator& emu, const uint32_t procedure, const lpc_request_context& c,
                                     utils::aligned_binary_writer& writer)
            {
                if (bound_interface() != k_iface_svcctl || emu.process.is_wow64_process)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                if (procedure != 0 && procedure != 6 && procedure != 16 && procedure != 64)
                {
                    return STATUS_NOT_SUPPORTED;
                }

                // Validate capacity before opening or closing a context.
                const ULONG reply_size = procedure == 6 ? 32 : 24;
                if (c.recv_buffer_length < reply_size)
                {
                    return STATUS_BUFFER_TOO_SMALL;
                }
                if (c.send_buffer_length > 552)
                {
                    return STATUS_INVALID_PARAMETER;
                }
                std::vector<uint8_t> input(c.send_buffer_length);
                if (!emu.emu().try_read_memory(c.send_buffer, input.data(), input.size()))
                {
                    return STATUS_ACCESS_VIOLATION;
                }
                const auto word = [&input](const size_t offset) {
                    uint32_t value{};
                    std::memcpy(&value, input.data() + offset, sizeof(value));
                    return value;
                };
                context_handle output{};
                uint32_t error = 0;
                if (procedure == 64)
                {
                    // Qualified local x64 ROpenSCManagerW variant: NULL database, access mask.
                    if (input.size() != 8 || word(0) != 0 || (word(4) & ~1u) != 0)
                    {
                        return STATUS_NOT_SUPPORTED;
                    }
                    if (contexts.size() >= 256 || emu.process.service_handle_serial == UINT64_MAX)
                    {
                        return STATUS_INSUFFICIENT_RESOURCES;
                    }
                    output = open(emu, {}, word(4));
                }
                else
                {
                    if (input.size() < 20 || (procedure != 16 && input.size() != 20))
                    {
                        return STATUS_INVALID_PARAMETER;
                    }
                    context_handle handle{};
                    std::copy_n(input.begin(), handle.size(), handle.begin());
                    const auto found = contexts.find(handle);
                    error = found == contexts.end() ? 6 : 0; // ERROR_INVALID_HANDLE
                    if (procedure == 0)
                    {
                        if (found != contexts.end())
                        {
                            contexts.erase(found);
                        }
                    }
                    else if (procedure == 16)
                    {
                        if (input.size() < 36)
                        {
                            return STATUS_INVALID_PARAMETER;
                        }
                        const auto count = word(28);
                        if (count < 2 || count > 257 || word(20) != count || word(24) != 0)
                        {
                            return STATUS_INVALID_PARAMETER;
                        }
                        const size_t access_offset = (32 + size_t(count) * 2 + 3) & ~size_t(3);
                        if (input.size() != access_offset + 4)
                        {
                            return STATUS_INVALID_PARAMETER;
                        }
                        std::u16string name(count, u'\0');
                        std::memcpy(name.data(), input.data() + 32, size_t(count) * 2);
                        if (name.back() != u'\0' || name.find(u'\0') != count - 1)
                        {
                            return STATUS_INVALID_PARAMETER;
                        }
                        name.pop_back();
                        const auto access = word(access_offset);
                        if ((access & ~0xF01FFu) != 0)
                        {
                            return STATUS_NOT_SUPPORTED;
                        }
                        if (!error && !found->second.name.empty())
                        {
                            error = 6;
                        }
                        if (!error && (found->second.access & 1) == 0)
                        {
                            error = 5;
                        }
                        if (!error)
                        {
                            const auto& entries = emu.process.service_snapshot;
                            const auto entry = std::ranges::find_if(
                                entries, [&name](const auto& value) { return utils::string::equals_ignore_case(value.name, name); });
                            if (entry == entries.end())
                            {
                                return STATUS_NOT_SUPPORTED;
                            }
                            if (!entry->present)
                            {
                                error = 1060; // ERROR_SERVICE_DOES_NOT_EXIST is explicit profile evidence.
                            }
                            else
                            {
                                if ((access & ~entry->allowed_access) != 0)
                                {
                                    return STATUS_NOT_SUPPORTED;
                                }
                                if (contexts.size() >= 256 || emu.process.service_handle_serial == UINT64_MAX)
                                {
                                    return STATUS_INSUFFICIENT_RESOURCES;
                                }
                                output = open(emu, entry->name, access);
                            }
                        }
                    }
                    else
                    {
                        std::array<uint32_t, 7> status{};
                        if (!error && found->second.name.empty())
                        {
                            error = 6;
                        }
                        if (!error && (found->second.access & 4) == 0)
                        {
                            error = 5;
                        }
                        if (!error)
                        {
                            const auto& entries = emu.process.service_snapshot;
                            const auto entry = std::ranges::find_if(entries, [&found](const auto& value) {
                                return utils::string::equals_ignore_case(value.name, found->second.name);
                            });
                            if (entry == entries.end() || !entry->present)
                            {
                                return STATUS_NOT_SUPPORTED;
                            }
                            status = entry->status;
                        }
                        writer.write(status.data(), sizeof(status), 4);
                        write_return(writer, error);
                        return STATUS_SUCCESS;
                    }
                }
                writer.write(output.data(), output.size(), 4);
                write_return(writer, error);
                return STATUS_SUCCESS;
            }

            NTSTATUS handle_rpc(windows_emulator& win_emu, const uint32_t procedure_id, const lpc_request_context& c,
                                utils::aligned_binary_writer& writer, std::vector<alpc_reply_handle>& /*reply_handles*/) override
            {
                if (win_emu.process.service_snapshot_enabled)
                {
                    return handle_snapshot(win_emu, procedure_id, c, writer);
                }
                if (this->bound_interface() != k_iface_svcctl)
                {
                    // PnP / other ntsvcs interfaces (e.g. CM_Register_Notification): an empty success reply is
                    // enough for the current callers to continue.
                    return STATUS_SUCCESS;
                }

                switch (procedure_id)
                {
                case k_svcctl_open_sc_manager_w:
                    write_context_handle(writer, k_scm_handle_uuid);
                    write_return(writer, k_error_success);
                    return STATUS_SUCCESS;

                case k_svcctl_open_service_w:
                    write_context_handle(writer, k_service_handle_uuid);
                    write_return(writer, k_error_success);
                    return STATUS_SUCCESS;

                case k_svcctl_subscribe:
                    // I_ScQueryServiceConfig, the worker behind SubscribeServiceChangeNotifications. Its [out]
                    // (classic NDR) is a non-encapsulated union discriminated by the change-mask; for the masks
                    // used here the arm is a unique pointer to an 8-byte WNF_STATE_NAME the client would
                    // subscribe to. NDR order is: the pointer referent, then the return value, then the deferred
                    // pointee. We return ERROR_ACCESS_DENIED, which SubscribeServiceChangeNotifications passes
                    // straight back without dereferencing the (unused) WNF name, and mmdevapi treats that as a
                    // non-fatal "no notifications" and proceeds with the render audio client. The union arm is
                    // selected by the change-mask, which the client passes in right after the 20-byte service
                    // handle - echo it back as the discriminant.
                    {
                        uint32_t change_mask = 0;
                        if (c.send_buffer_length >= 24)
                        {
                            change_mask = win_emu.emu().read_memory<uint32_t>(c.send_buffer + 20);
                        }
                        writer.write<uint32_t>(change_mask);           // union discriminant (the change-mask)
                        writer.write<uint32_t>(0x00020000);            // union arm: unique pointer referent (non-null)
                        writer.write<uint32_t>(k_error_access_denied); // return value
                        writer.write<uint64_t>(0);                     // deferred pointee: WNF_STATE_NAME (8 bytes)
                    }
                    return STATUS_SUCCESS;

                case k_svcctl_query_status:
                    // RQueryServiceStatus([in] service handle, [out] SERVICE_STATUS). The [out] struct is seven
                    // inline DWORDs. mmdevapi queries the AudioSrv service state while bringing up a render
                    // client; report it as a running shared-process service so the caller proceeds.
                    writer.write<uint32_t>(0x20); // dwServiceType = SERVICE_WIN32_SHARE_PROCESS
                    writer.write<uint32_t>(4);    // dwCurrentState = SERVICE_RUNNING
                    writer.write<uint32_t>(0x5);  // dwControlsAccepted = STOP | SHUTDOWN
                    writer.write<uint32_t>(0);    // dwWin32ExitCode
                    writer.write<uint32_t>(0);    // dwServiceSpecificExitCode
                    writer.write<uint32_t>(0);    // dwCheckPoint
                    writer.write<uint32_t>(0);    // dwWaitHint
                    write_return(writer, k_error_success);
                    return STATUS_SUCCESS;

                case k_svcctl_close_handle:
                    // [in, out] SC_RPC_HANDLE: the client expects the handle nulled out on a successful close.
                    write_context_handle(writer, k_null_handle_uuid);
                    write_return(writer, k_error_success);
                    return STATUS_SUCCESS;

                default:
                    return STATUS_NOT_SUPPORTED;
                }
            }
        };
    }

    std::unique_ptr<port> create_service_control_port()
    {
        return std::make_unique<service_control_port>();
    }

} // namespace sogen
