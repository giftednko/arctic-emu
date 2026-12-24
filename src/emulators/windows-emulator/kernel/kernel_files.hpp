#pragma once

#include "../filesystem/windows_path.hpp"

namespace sogen
{
    class file_system;
    class module_manager;

    namespace kernel
    {
        // Puts the kernel's files into the system directory where the emulation root has none: ntoskrnl.exe and
        // hal.dll as the emulated kernel maps them, and the drivers that the list of loaded modules names
        // (system_population.hpp), as images of their size with nothing in them. An emulation root is made from what a
        // process loads, and that is never the kernel; but a Windows without its kernel on disk is no Windows, and a
        // program that looks for an export of the kernel reads it from the file.
        void provide_system_files(
            file_system& file_sys,
            const windows_path& system_root,
            const module_manager& modules
        );
    }
}
