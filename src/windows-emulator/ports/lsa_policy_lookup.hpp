#pragma once

#include "../port.hpp"

namespace sogen
{

    std::unique_ptr<port> create_lsa_policy_lookup_port();

    NTSTATUS handle_sspi_package_rpc(
        windows_emulator& emu,
        const std::array<uint8_t, 16>& bound_interface,
        uint32_t procedure,
        const lpc_request_context& c,
        utils::aligned_binary_writer& writer
    );

} // namespace sogen
