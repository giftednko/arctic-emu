#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace sogen
{
    // The other end of the cable that is in the machine's serial port, on the host. No call waits for the host: a run
    // goes on whatever somebody at the other end does.
    class uefi_serial_line
    {
      public:
        uefi_serial_line() = default;
        virtual ~uefi_serial_line() = default;

        uefi_serial_line(const uefi_serial_line&) = delete;
        uefi_serial_line& operator=(const uefi_serial_line&) = delete;

        // Somebody is there: the machine sees the lines of its modem held.
        virtual bool is_connected() = 0;

        // Bytes can still come, now or later.
        virtual bool may_send() = 0;
        virtual void take(std::span<const uint8_t> bytes) = 0;

        // What has come since the last time, some kilobytes of it at most: the rest waits at the host until it is asked
        // for. It is asked for often, and mostly in vain.
        virtual std::vector<uint8_t> received() = 0;
    };

    // The end a command line names: `stdio`, the standard output and input; `pipe:<name>`, a named pipe that a debugger
    // or a terminal of the host connects to, as virtual machines offer one (on other hosts than Windows a local socket
    // at that path); or else a file, which takes what the machine sends. The name is in UTF-8. Throws when it cannot be
    // made.
    std::unique_ptr<uefi_serial_line> open_serial_line(std::string_view where);

    // The file such a name stands for, or an empty path where it is none.
    std::filesystem::path file_of_serial_line(std::string_view where);
}
