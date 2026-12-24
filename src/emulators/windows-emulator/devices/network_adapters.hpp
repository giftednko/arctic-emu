#pragma once

#include "../std_include.hpp"

namespace sogen
{
    class windows_emulator;
    struct io_device_context;

    // The network interfaces of the emulated machine (hardware_profile.hpp), as the network store interface serves
    // them: the loopback interface and the board's Ethernet adapter, on a local network behind a router. iphlpapi makes
    // GetAdaptersInfo, GetAdaptersAddresses, GetIfTable2 and their kin out of these tables.
    //
    // The layouts are the ones of Windows 11 24H2, which is where the tables' row sizes come from; a request for rows
    // of another size gets the part that fits.
    namespace network_adapters
    {
        // Answers a request to \Device\Nsi. Nothing for a request this does not describe - a 32-bit caller's, or one of
        // a module of the store that has nothing to do with interfaces - which the device then answers as it used to.
        std::optional<NTSTATUS> handle_request(windows_emulator& win_emu, const io_device_context& context);
    }
}
