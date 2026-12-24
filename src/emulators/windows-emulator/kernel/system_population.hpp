#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <initializer_list>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

#include "kernel_address_space.hpp"

namespace sogen::system_population
{
    // What a Windows 11 desktop shows around the one emulated process when emulator_settings::populated_system is set:
    // the usual system processes, with the shell as the parent of the emulated process, and the usual kernel modules.
    // A machine with a single process and a single kernel module is what a bare emulator looks like, and programs that
    // look for a sandbox count both.

    struct process
    {
        uint32_t id;
        uint32_t parent_id;
        uint32_t session_id;
        uint32_t thread_count;
        std::u16string_view name;
    };

    constexpr uint32_t shell_process_id = 6184;

    // The program is one of the newest processes of such a system: its ids come after those of the others. Windows
    // hands out no id that is a multiple of 0x400, which the emulator's own default for a process is.
    constexpr uint32_t program_process_id = 9412;
    constexpr uint32_t program_first_thread_id = 9416;

    constexpr std::array processes{
        process{.id = 0, .parent_id = 0, .session_id = 0, .thread_count = 4, .name = u""},
        process{.id = 4, .parent_id = 0, .session_id = 0, .thread_count = 212, .name = u"System"},
        process{.id = 172, .parent_id = 4, .session_id = 0, .thread_count = 4, .name = u"Registry"},
        process{.id = 584, .parent_id = 4, .session_id = 0, .thread_count = 2, .name = u"smss.exe"},
        process{.id = 820, .parent_id = 808, .session_id = 0, .thread_count = 12, .name = u"csrss.exe"},
        process{.id = 916, .parent_id = 808, .session_id = 0, .thread_count = 2, .name = u"wininit.exe"},
        process{.id = 924, .parent_id = 908, .session_id = 1, .thread_count = 14, .name = u"csrss.exe"},
        process{.id = 1008, .parent_id = 908, .session_id = 1, .thread_count = 5, .name = u"winlogon.exe"},
        process{.id = 1060, .parent_id = 916, .session_id = 0, .thread_count = 8, .name = u"services.exe"},
        process{.id = 1084, .parent_id = 916, .session_id = 0, .thread_count = 10, .name = u"lsass.exe"},
        process{.id = 1200, .parent_id = 1060, .session_id = 0, .thread_count = 14, .name = u"svchost.exe"},
        process{.id = 1228, .parent_id = 916, .session_id = 0, .thread_count = 5, .name = u"fontdrvhost.exe"},
        process{.id = 1236, .parent_id = 1008, .session_id = 1, .thread_count = 5, .name = u"fontdrvhost.exe"},
        process{.id = 1320, .parent_id = 1060, .session_id = 0, .thread_count = 9, .name = u"svchost.exe"},
        process{.id = 1372, .parent_id = 1060, .session_id = 0, .thread_count = 6, .name = u"svchost.exe"},
        process{.id = 1464, .parent_id = 1008, .session_id = 1, .thread_count = 21, .name = u"dwm.exe"},
        process{.id = 1528, .parent_id = 1060, .session_id = 0, .thread_count = 4, .name = u"svchost.exe"},
        process{.id = 1536, .parent_id = 1060, .session_id = 0, .thread_count = 7, .name = u"svchost.exe"},
        process{.id = 1692, .parent_id = 1060, .session_id = 0, .thread_count = 11, .name = u"svchost.exe"},
        process{.id = 1772, .parent_id = 1060, .session_id = 0, .thread_count = 5, .name = u"svchost.exe"},
        process{.id = 1880, .parent_id = 1060, .session_id = 0, .thread_count = 13, .name = u"svchost.exe"},
        process{.id = 1964, .parent_id = 1060, .session_id = 0, .thread_count = 3, .name = u"svchost.exe"},
        process{.id = 2056, .parent_id = 1060, .session_id = 0, .thread_count = 8, .name = u"svchost.exe"},
        process{.id = 2140, .parent_id = 1060, .session_id = 0, .thread_count = 6, .name = u"svchost.exe"},
        process{.id = 2264, .parent_id = 1060, .session_id = 0, .thread_count = 17, .name = u"svchost.exe"},
        process{.id = 2412, .parent_id = 4, .session_id = 0, .thread_count = 36, .name = u"Memory Compression"},
        process{.id = 2500, .parent_id = 1060, .session_id = 0, .thread_count = 5, .name = u"svchost.exe"},
        process{.id = 2620, .parent_id = 1060, .session_id = 0, .thread_count = 9, .name = u"svchost.exe"},
        process{.id = 2788, .parent_id = 1060, .session_id = 0, .thread_count = 7, .name = u"spoolsv.exe"},
        process{.id = 2892, .parent_id = 1060, .session_id = 0, .thread_count = 4, .name = u"svchost.exe"},
        process{.id = 3020, .parent_id = 1060, .session_id = 0, .thread_count = 12, .name = u"svchost.exe"},
        process{.id = 3148, .parent_id = 1060, .session_id = 0, .thread_count = 27, .name = u"MsMpEng.exe"},
        process{.id = 3276, .parent_id = 1060, .session_id = 0, .thread_count = 6, .name = u"svchost.exe"},
        process{.id = 3404, .parent_id = 1060, .session_id = 0, .thread_count = 4, .name = u"WmiPrvSE.exe"},
        process{.id = 3640, .parent_id = 1060, .session_id = 0, .thread_count = 8, .name = u"svchost.exe"},
        process{.id = 3832, .parent_id = 1060, .session_id = 0, .thread_count = 14, .name = u"SearchIndexer.exe"},
        process{.id = 4120, .parent_id = 1060, .session_id = 0, .thread_count = 5, .name = u"NisSrv.exe"},
        process{
            .id = 4388,
            .parent_id = 1060,
            .session_id = 0,
            .thread_count = 4,
            .name = u"SecurityHealthService.exe",
        },
        process{.id = 4712, .parent_id = 1060, .session_id = 0, .thread_count = 6, .name = u"svchost.exe"},
        process{.id = 5076, .parent_id = 2056, .session_id = 1, .thread_count = 11, .name = u"sihost.exe"},
        process{.id = 5132, .parent_id = 1060, .session_id = 1, .thread_count = 7, .name = u"svchost.exe"},
        process{.id = 5244, .parent_id = 2056, .session_id = 1, .thread_count = 9, .name = u"taskhostw.exe"},
        process{.id = 5540, .parent_id = 1060, .session_id = 1, .thread_count = 5, .name = u"svchost.exe"},
        process{.id = 5796, .parent_id = 1008, .session_id = 1, .thread_count = 3, .name = u"userinit.exe"},
        process{
            .id = shell_process_id,
            .parent_id = 5796,
            .session_id = 1,
            .thread_count = 83,
            .name = u"explorer.exe",
        },
        process{
            .id = 6452,
            .parent_id = 1200,
            .session_id = 1,
            .thread_count = 16,
            .name = u"StartMenuExperienceHost.exe",
        },
        process{.id = 6608, .parent_id = 1200, .session_id = 1, .thread_count = 9, .name = u"RuntimeBroker.exe"},
        process{.id = 6744, .parent_id = 1200, .session_id = 1, .thread_count = 38, .name = u"SearchHost.exe"},
        process{.id = 6920, .parent_id = 1200, .session_id = 1, .thread_count = 6, .name = u"RuntimeBroker.exe"},
        process{.id = 7164, .parent_id = 5132, .session_id = 1, .thread_count = 12, .name = u"ctfmon.exe"},
        process{.id = 7388, .parent_id = 1200, .session_id = 1, .thread_count = 15, .name = u"TextInputHost.exe"},
        process{
            .id = 7604,
            .parent_id = shell_process_id,
            .session_id = 1,
            .thread_count = 3,
            .name = u"SecurityHealthSystray.exe",
        },
        process{.id = 7920, .parent_id = 1200, .session_id = 1, .thread_count = 4, .name = u"RuntimeBroker.exe"},
        process{.id = 8212, .parent_id = 1060, .session_id = 0, .thread_count = 5, .name = u"svchost.exe"},
        process{.id = 8468, .parent_id = 1200, .session_id = 1, .thread_count = 7, .name = u"dllhost.exe"},
        process{.id = 8736, .parent_id = 1060, .session_id = 0, .thread_count = 3, .name = u"audiodg.exe"},
    };

    // The processes that are the kernel's own: all their threads are system threads, and they have no PEB, no
    // image and no TEBs.
    constexpr bool is_kernel_process(const process& process)
    {
        return process.id == 4 || process.name == u"Registry" || process.name == u"Memory Compression";
    }

    struct thread
    {
        uint32_t process_id;
        uint32_t id;
    };

    // Windows 11 24H2 has three threads of the idle process for each processor: the idle thread, whose id is 0, a
    // thread that takes over long DPCs and one for the isolation of a core's two threads. The last two have ids like
    // any thread, the first that are handed out after those of the first threads of the System process: two for
    // each processor, in the order of the processors.
    constexpr size_t processors_with_threads = 64;
    constexpr uint32_t first_processor_thread_id = 32;

    constexpr std::array<uint32_t, processors_with_threads * 2> processor_thread_ids = [] {
        std::array<uint32_t, processors_with_threads * 2> ids{};
        uint32_t id = first_processor_thread_id - 4;

        for (auto& entry : ids)
        {
            do
            {
                id += 4;
            } while ((id & 0x3FF) == 0
                     || std::ranges::any_of(processes, [&](const process& listed) { return listed.id == id; }));

            entry = id;
        }

        return ids;
    }();

    constexpr size_t thread_count = [] {
        size_t count = 0;

        for (const auto& process : processes)
        {
            count += process.id != 0 ? process.thread_count : 0;
        }

        return count;
    }();

    // The threads of those processes, process by process. Windows takes the ids of processes and of threads from
    // one table, so no two are the same and none is a multiple of 0x400: a thread has the lowest id after its
    // process's that nothing else has. The threads of the idle process are not here.
    constexpr std::array<thread, thread_count> threads = [] {
        std::array<thread, thread_count> result{};
        std::array<bool, program_process_id / 4> taken{};

        for (const auto& process : processes)
        {
            taken.at(process.id / 4) = true;
        }

        for (const auto id : processor_thread_ids)
        {
            taken.at(id / 4) = true;
        }

        size_t count = 0;

        for (const auto& process : processes)
        {
            auto id = process.id;

            for (uint32_t i = 0; process.id != 0 && i < process.thread_count; ++i)
            {
                do
                {
                    id += 4;
                } while ((id & 0x3FF) == 0 || taken.at(id / 4));

                taken.at(id / 4) = true;
                result.at(count++) = thread{.process_id = process.id, .id = id};
            }
        }

        return result;
    }();

    static_assert(std::ranges::is_sorted(processes, {}, &process::id));

    // Every listed thread waits (KTHREAD_STATE Waiting): a thread of the kernel's own for work in a queue (WrQueue),
    // another for an object it asked to wait for (UserRequest). They have waited for long, in a wait Windows takes
    // the stack out of memory in - all but the first thread of the System process, which waits in the kernel
    // (Executive) and keeps its stack, as some thread of that process always does.
    constexpr uint32_t thread_state_waiting = 5;

    constexpr bool keeps_its_stack(const thread& thread)
    {
        return thread.process_id == 4 && thread.id == threads.front().id;
    }

    constexpr uint8_t wait_reason_of(const process& process, const thread& thread)
    {
        constexpr uint8_t executive = 0;
        constexpr uint8_t user_request = 6;
        constexpr uint8_t queue = 15;

        if (keeps_its_stack(thread))
        {
            return executive;
        }

        return is_kernel_process(process) ? queue : user_request;
    }

    constexpr std::span<const thread> threads_of(const uint32_t process_id)
    {
        const auto range = std::ranges::equal_range(threads, process_id, {}, &thread::process_id);
        return {range.begin(), range.end()};
    }

    // What the header of a module's file says of the file.
    struct image_identity
    {
        uint32_t size;
        uint32_t time_date_stamp;
        uint32_t checksum;
    };

    struct kernel_module
    {
        std::string_view path;
        uint32_t size;
        uint32_t time_date_stamp;
        uint32_t checksum;
    };

    struct loaded_kernel_module
    {
        std::string_view path;
        uint64_t base;
        uint32_t size;
        uint32_t time_date_stamp;
        uint32_t checksum;
    };

    // The kernel comes first, as it does in every list of loaded modules, and hal.dll second. Those two and the other
    // modules the emulator has functions of are at the addresses of kernel_address_space.hpp; the others follow one
    // another from kernel_space::listed_driver_base. Once a driver is loaded the emulated kernel maps what it lists:
    // images with nothing in them but what the emulator has of the module. The paths, the sizes, the time stamps and
    // the checksums are those of the files of one Windows 11 and of their headers (ntoskrnl.exe 10.0.26100.9711), so
    // that a module's entry, its header and its file tell the same.
    constexpr std::array kernel_modules{
        kernel_module{
            .path = R"(\SystemRoot\system32\ntoskrnl.exe)",
            .size = 0x01450000,
            .time_date_stamp = 0xAFF6531F,
            .checksum = 0x00C8AD9C,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\hal.dll)",
            .size = 0x00006000,
            .time_date_stamp = 0xEB9DEAA9,
            .checksum = 0x00009D94,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\kdcom.dll)",
            .size = 0x00010000,
            .time_date_stamp = 0xAF9BBE4B,
            .checksum = 0x00017EA9,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\mcupdate_GenuineIntel.dll)",
            .size = 0x00372000,
            .time_date_stamp = 0x65BC13E0,
            .checksum = 0x00375FEC,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\CLFS.SYS)",
            .size = 0x0008D000,
            .time_date_stamp = 0x9A56643B,
            .checksum = 0x0008F3E9,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\tm.sys)",
            .size = 0x0002A000,
            .time_date_stamp = 0x60FD2AE0,
            .checksum = 0x0003A2EF,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\PSHED.dll)",
            .size = 0x0001D000,
            .time_date_stamp = 0xD5240205,
            .checksum = 0x0001F4FE,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\BOOTVID.dll)",
            .size = 0x0000D000,
            .time_date_stamp = 0x6E4A77D6,
            .checksum = 0x000178AC,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\FLTMGR.SYS)",
            .size = 0x0009A000,
            .time_date_stamp = 0x54AD72BC,
            .checksum = 0x0009BF1B,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\msrpc.sys)",
            .size = 0x00065000,
            .time_date_stamp = 0x027C7094,
            .checksum = 0x0006D23D,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\ksecdd.sys)",
            .size = 0x00036000,
            .time_date_stamp = 0xB8EF9A42,
            .checksum = 0x000441E1,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\clipsp.sys)",
            .size = 0x00118000,
            .time_date_stamp = 0x6AC9F239,
            .checksum = 0x00124754,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\cmimcext.sys)",
            .size = 0x00012000,
            .time_date_stamp = 0xA419E7AB,
            .checksum = 0x0001DDA1,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\ntosext.sys)",
            .size = 0x0000D000,
            .time_date_stamp = 0x33F8A971,
            .checksum = 0x000171DA,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\CI.dll)",
            .size = 0x0011B000,
            .time_date_stamp = 0x18DC3FE0,
            .checksum = 0x0012FE92,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\cng.sys)",
            .size = 0x000E9000,
            .time_date_stamp = 0x0A8F4AC2,
            .checksum = 0x000FA766,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\Wdf01000.sys)",
            .size = 0x000F0000,
            .time_date_stamp = 0x32893066,
            .checksum = 0x000F5EF7,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\WDFLDR.SYS)",
            .size = 0x00017000,
            .time_date_stamp = 0x7296F1B3,
            .checksum = 0x0001E4C6,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\WppRecorder.sys)",
            .size = 0x00013000,
            .time_date_stamp = 0xE3C6511C,
            .checksum = 0x00020B8A,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\acpiex.sys)",
            .size = 0x0002A000,
            .time_date_stamp = 0xFFB0E915,
            .checksum = 0x0002DF1D,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\ACPI.sys)",
            .size = 0x000D6000,
            .time_date_stamp = 0x2536487D,
            .checksum = 0x000DE23E,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\WMILIB.SYS)",
            .size = 0x0000D000,
            .time_date_stamp = 0xBF8195C9,
            .checksum = 0x0001C823,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\intelpep.sys)",
            .size = 0x0009F000,
            .time_date_stamp = 0xACCCA7DA,
            .checksum = 0x000AF794,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\pci.sys)",
            .size = 0x00092000,
            .time_date_stamp = 0xE7D55220,
            .checksum = 0x0009F3F9,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\partmgr.sys)",
            .size = 0x00036000,
            .time_date_stamp = 0xD498C927,
            .checksum = 0x00043448,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\spaceport.sys)",
            .size = 0x000F8000,
            .time_date_stamp = 0x27C788F1,
            .checksum = 0x000FE508,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\volmgr.sys)",
            .size = 0x0001E000,
            .time_date_stamp = 0x639FEFD3,
            .checksum = 0x0002DAF3,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\volmgrx.sys)",
            .size = 0x00067000,
            .time_date_stamp = 0xA844399A,
            .checksum = 0x0007484C,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\mountmgr.sys)",
            .size = 0x00023000,
            .time_date_stamp = 0x429104A8,
            .checksum = 0x00036E72,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\storahci.sys)",
            .size = 0x00037000,
            .time_date_stamp = 0x66A8E242,
            .checksum = 0x0004873A,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\storport.sys)",
            .size = 0x0027C000,
            .time_date_stamp = 0x5B433B7B,
            .checksum = 0x0028FA48,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\stornvme.sys)",
            .size = 0x0004F000,
            .time_date_stamp = 0xFDAA5EFB,
            .checksum = 0x0005F775,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\EhStorClass.sys)",
            .size = 0x00028000,
            .time_date_stamp = 0xDF47D69C,
            .checksum = 0x0003BAA2,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\fileinfo.sys)",
            .size = 0x0001D000,
            .time_date_stamp = 0xE7D4AA87,
            .checksum = 0x00029659,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\Wof.sys)",
            .size = 0x00047000,
            .time_date_stamp = 0xEF0B09C1,
            .checksum = 0x0005580C,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\WdFilter.sys)",
            .size = 0x0009B000,
            .time_date_stamp = 0x6DE7A78C,
            .checksum = 0x000A10CE,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\Ntfs.sys)",
            .size = 0x0037D000,
            .time_date_stamp = 0x160BFDE7,
            .checksum = 0x0037A300,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\Fs_Rec.sys)",
            .size = 0x0000F000,
            .time_date_stamp = 0x1671DC59,
            .checksum = 0x00013F9C,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\ndis.sys)",
            .size = 0x001CA000,
            .time_date_stamp = 0x21D1FBEC,
            .checksum = 0x001D76DF,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\NETIO.SYS)",
            .size = 0x000B7000,
            .time_date_stamp = 0xECCE13D7,
            .checksum = 0x000C3C4D,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\ksecpkg.sys)",
            .size = 0x00038000,
            .time_date_stamp = 0xDB1E195F,
            .checksum = 0x00040AE2,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\tcpip.sys)",
            .size = 0x0035A000,
            .time_date_stamp = 0xD26770CA,
            .checksum = 0x00355D78,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\fwpkclnt.sys)",
            .size = 0x0008B000,
            .time_date_stamp = 0x5A1CC564,
            .checksum = 0x000996F6,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\wfplwfs.sys)",
            .size = 0x0003B000,
            .time_date_stamp = 0xADDD4E0F,
            .checksum = 0x0004B059,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\DRIVERS\fvevol.sys)",
            .size = 0x000EC000,
            .time_date_stamp = 0xB2E492E1,
            .checksum = 0x000F7FCB,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\volume.sys)",
            .size = 0x0000B000,
            .time_date_stamp = 0xB2729186,
            .checksum = 0x00012A1D,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\volsnap.sys)",
            .size = 0x00084000,
            .time_date_stamp = 0x18A9CAAB,
            .checksum = 0x0009677F,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\rdyboost.sys)",
            .size = 0x00050000,
            .time_date_stamp = 0xC00F97D7,
            .checksum = 0x00059074,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\mup.sys)",
            .size = 0x0002B000,
            .time_date_stamp = 0x6B23AB88,
            .checksum = 0x00037F63,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\disk.sys)",
            .size = 0x00021000,
            .time_date_stamp = 0x24CD627B,
            .checksum = 0x00028CF2,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\CLASSPNP.SYS)",
            .size = 0x0007C000,
            .time_date_stamp = 0xF6DBC2AD,
            .checksum = 0x0008A279,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\crashdmp.sys)",
            .size = 0x00028000,
            .time_date_stamp = 0xCFC962B2,
            .checksum = 0x00030E53,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\cdrom.sys)",
            .size = 0x00039000,
            .time_date_stamp = 0xB5763501,
            .checksum = 0x0003E9FF,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\filecrypt.sys)",
            .size = 0x00018000,
            .time_date_stamp = 0xCFBA6C6B,
            .checksum = 0x0001A1B7,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\tbs.sys)",
            .size = 0x00010000,
            .time_date_stamp = 0x645DA327,
            .checksum = 0x000236AD,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\Null.SYS)",
            .size = 0x0000D000,
            .time_date_stamp = 0xB4E46DA9,
            .checksum = 0x00019204,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\Beep.SYS)",
            .size = 0x0000A000,
            .time_date_stamp = 0x59390532,
            .checksum = 0x00010915,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\dxgkrnl.sys)",
            .size = 0x00511000,
            .time_date_stamp = 0x78519F80,
            .checksum = 0x00515AB8,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\watchdog.sys)",
            .size = 0x00020000,
            .time_date_stamp = 0xF3C582F0,
            .checksum = 0x00026A83,
        },
        kernel_module{
            .path =
                R"(\SystemRoot\System32\DriverStore\FileRepository\basicdisplay.inf_amd64_9f34636ebdd89def\BasicDisplay.sys)",
            .size = 0x0001A000,
            .time_date_stamp = 0xB0DDBE8B,
            .checksum = 0x00023309,
        },
        kernel_module{
            .path =
                R"(\SystemRoot\System32\DriverStore\FileRepository\basicrender.inf_amd64_a779d7425d822522\BasicRender.sys)",
            .size = 0x00013000,
            .time_date_stamp = 0x5893A917,
            .checksum = 0x0001AD04,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\Npfs.SYS)",
            .size = 0x0001C000,
            .time_date_stamp = 0xD2E1F0D0,
            .checksum = 0x0001DE53,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\Msfs.SYS)",
            .size = 0x00013000,
            .time_date_stamp = 0x51F93C00,
            .checksum = 0x0001F87E,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\DRIVERS\tdx.sys)",
            .size = 0x0002A000,
            .time_date_stamp = 0x20346F22,
            .checksum = 0x0003930B,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\DRIVERS\TDI.SYS)",
            .size = 0x00011000,
            .time_date_stamp = 0x370A2188,
            .checksum = 0x0001769D,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\DRIVERS\netbt.sys)",
            .size = 0x00059000,
            .time_date_stamp = 0x85CF9EB7,
            .checksum = 0x0005DA20,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\afunix.sys)",
            .size = 0x00015000,
            .time_date_stamp = 0x1A287830,
            .checksum = 0x00019D32,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\afd.sys)",
            .size = 0x000B3000,
            .time_date_stamp = 0xD929C8A9,
            .checksum = 0x000C18CA,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\vwififlt.sys)",
            .size = 0x0001E000,
            .time_date_stamp = 0x5684B951,
            .checksum = 0x0001EC2B,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\pacer.sys)",
            .size = 0x00031000,
            .time_date_stamp = 0x13A48932,
            .checksum = 0x000410D3,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\ndiscap.sys)",
            .size = 0x00018000,
            .time_date_stamp = 0x0499AB3C,
            .checksum = 0x0001CFC5,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\netbios.sys)",
            .size = 0x00018000,
            .time_date_stamp = 0xD71A4964,
            .checksum = 0x000229BA,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\DRIVERS\rdbss.sys)",
            .size = 0x0008E000,
            .time_date_stamp = 0x0D182FB7,
            .checksum = 0x0008FECA,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\nsiproxy.sys)",
            .size = 0x00013000,
            .time_date_stamp = 0x6647F415,
            .checksum = 0x0001496D,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\npsvctrig.sys)",
            .size = 0x0000F000,
            .time_date_stamp = 0x0FBC183A,
            .checksum = 0x0001BC45,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\mssmbios.sys)",
            .size = 0x00011000,
            .time_date_stamp = 0xC7C306A0,
            .checksum = 0x00014CBF,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\dfsc.sys)",
            .size = 0x00031000,
            .time_date_stamp = 0xDC77C9A1,
            .checksum = 0x00045109,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\Drivers\fastfat.SYS)",
            .size = 0x0006B000,
            .time_date_stamp = 0x503B5386,
            .checksum = 0x0007AB80,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\bam.sys)",
            .size = 0x0001C000,
            .time_date_stamp = 0xDC9A409A,
            .checksum = 0x0002E2C3,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\DRIVERS\ahcache.sys)",
            .size = 0x0005D000,
            .time_date_stamp = 0x3ED60B53,
            .checksum = 0x0005EC05,
        },
        kernel_module{
            .path =
                R"(\SystemRoot\System32\DriverStore\FileRepository\compositebus.inf_amd64_8cf6fa9d3afdfa25\CompositeBus.sys)",
            .size = 0x00014000,
            .time_date_stamp = 0xACD7DA51,
            .checksum = 0x0002333F,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\kdnic.sys)",
            .size = 0x00011000,
            .time_date_stamp = 0xC95CF3EB,
            .checksum = 0x0001585F,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\DriverStore\FileRepository\umbus.inf_amd64_914dd46b4b013b1b\umbus.sys)",
            .size = 0x00016000,
            .time_date_stamp = 0x74744632,
            .checksum = 0x0001E6A2,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\i8042prt.sys)",
            .size = 0x00026000,
            .time_date_stamp = 0x72755524,
            .checksum = 0x0002D3B4,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\kbdclass.sys)",
            .size = 0x00015000,
            .time_date_stamp = 0x590094FC,
            .checksum = 0x00021854,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\mouclass.sys)",
            .size = 0x00015000,
            .time_date_stamp = 0x45D9B600,
            .checksum = 0x0001B1DD,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\USBXHCI.SYS)",
            .size = 0x000C1000,
            .time_date_stamp = 0x4181287C,
            .checksum = 0x000CBDDD,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\ucx01000.sys)",
            .size = 0x00048000,
            .time_date_stamp = 0x95C88791,
            .checksum = 0x000537EE,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\HDAudBus.sys)",
            .size = 0x00032000,
            .time_date_stamp = 0x01997F26,
            .checksum = 0x0004116F,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\portcls.sys)",
            .size = 0x00075000,
            .time_date_stamp = 0xBB88A76C,
            .checksum = 0x00076D3B,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\ks.sys)",
            .size = 0x00087000,
            .time_date_stamp = 0x5FD1A849,
            .checksum = 0x00090AD6,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\intelppm.sys)",
            .size = 0x00050000,
            .time_date_stamp = 0x31305756,
            .checksum = 0x0004F0A6,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\win32k.sys)",
            .size = 0x000C7000,
            .time_date_stamp = 0x0EF46532,
            .checksum = 0x000D719A,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\win32kbase.sys)",
            .size = 0x00345000,
            .time_date_stamp = 0xAB1DFC97,
            .checksum = 0x003518F8,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\win32kfull.sys)",
            .size = 0x00434000,
            .time_date_stamp = 0xB0926ADB,
            .checksum = 0x00442716,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\cdd.dll)",
            .size = 0x00052000,
            .time_date_stamp = 0x7984AA38,
            .checksum = 0x0005C758,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\luafv.sys)",
            .size = 0x00034000,
            .time_date_stamp = 0x6939ACBD,
            .checksum = 0x000352B2,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\HTTP.sys)",
            .size = 0x00217000,
            .time_date_stamp = 0xAC6B1965,
            .checksum = 0x0021D3C7,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\DRIVERS\bowser.sys)",
            .size = 0x0002A000,
            .time_date_stamp = 0x4C13FA61,
            .checksum = 0x0002A8AB,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\DRIVERS\mrxsmb.sys)",
            .size = 0x000E2000,
            .time_date_stamp = 0x08B698DB,
            .checksum = 0x000F4D2C,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\DRIVERS\srv2.sys)",
            .size = 0x000F8000,
            .time_date_stamp = 0xE94ED8B5,
            .checksum = 0x000F7D88,
        },
        kernel_module{
            .path = R"(\SystemRoot\system32\drivers\peauth.sys)",
            .size = 0x000D5000,
            .time_date_stamp = 0xA7623FFA,
            .checksum = 0x000D89CD,
        },
        kernel_module{
            .path = R"(\SystemRoot\System32\drivers\condrv.sys)",
            .size = 0x00016000,
            .time_date_stamp = 0x9909D0E5,
            .checksum = 0x0002A695,
        },
    };

    // A module of the list at a place of its own.
    constexpr loaded_kernel_module placed(const std::string_view path, const uint64_t base)
    {
        for (const auto& module : kernel_modules)
        {
            if (module.path == path)
            {
                return {
                    .path = path,
                    .base = base,
                    .size = module.size,
                    .time_date_stamp = module.time_date_stamp,
                    .checksum = module.checksum,
                };
            }
        }

        throw std::logic_error("A module with a place of its own is not in the list");
    }

    // The modules the emulated kernel builds with their functions, the kernel itself first: they are in every list, at
    // their address.
    constexpr std::array mapped_kernel_modules{
        placed(R"(\SystemRoot\system32\ntoskrnl.exe)", kernel_space::kernel_image_base),
        placed(R"(\SystemRoot\system32\hal.dll)", kernel_space::hal_image_base),
        placed(R"(\SystemRoot\system32\CI.dll)", kernel_space::code_integrity_image_base),
        placed(R"(\SystemRoot\System32\drivers\cng.sys)", kernel_space::cng_image_base),
        placed(R"(\SystemRoot\system32\drivers\WDFLDR.SYS)", kernel_space::wdfldr_image_base),
        placed(R"(\SystemRoot\system32\drivers\tbs.sys)", kernel_space::tbs_image_base),
        placed(R"(\SystemRoot\system32\drivers\WppRecorder.sys)", kernel_space::wpp_recorder_image_base),
    };

    // The kernel the emulator builds for a root that has none is the first of them.
    constexpr image_identity built_kernel_identity{
        .size = mapped_kernel_modules.front().size,
        .time_date_stamp = mapped_kernel_modules.front().time_date_stamp,
        .checksum = mapped_kernel_modules.front().checksum,
    };

    // The framework itself is listed until the real one is loaded, which then is there as the driver it is.
    constexpr std::string_view framework_path = R"(\SystemRoot\system32\drivers\Wdf01000.sys)";

    // The drivers of Windows the emulated kernel plays itself (kernel/kernel_file_objects.cpp): the file system and the
    // volume manager behind a file, and the drivers of the devices the emulator has for programs. Each is in its
    // module, which every system lists. The major functions are the ones the DriverEntry of the driver fills in on
    // Windows 11 (build 26200): 0 for a function it leaves at the kernel's routine that refuses a request, n for the
    // n-th dispatch routine of the driver, so that functions with one routine on Windows have one here.
    constexpr size_t major_function_count = 28;

    // FAST_IO_DISPATCH, as the kernel of Windows 11 24H2 has it: the size and 27 routines, FastIoCheckIfPossible first.
    // A driver that has one fills in some of them, with routines of its own or with the two the kernel exports for
    // finishing a transfer through a memory descriptor list (FsRtlMdlReadCompleteDev, FsRtlMdlWriteCompleteDev), and
    // keeps the table in its image or in the pool. Read from the same drivers as the major functions; Ntfs.sys of
    // build 26200 has two routines more after these, which the kernel's type does not have.
    constexpr size_t fast_io_routine_count = 27;
    constexpr uint32_t fast_io_dispatch_size = 0xE0;

    enum class fast_io_routine : uint8_t
    {
        none,
        own,
        kernel,
    };

    enum class fast_io_place : uint8_t
    {
        none,
        image,
        pool,
    };

    using fast_io_table = std::array<fast_io_routine, fast_io_routine_count>;

    // The table from the offsets of the routines in FAST_IO_DISPATCH.
    constexpr fast_io_table fast_io_routines(
        const std::initializer_list<size_t> own,
        const std::initializer_list<size_t> kernel = {}
    )
    {
        fast_io_table routines{};

        for (const auto offset : own)
        {
            routines.at(offset / 8 - 1) = fast_io_routine::own;
        }

        for (const auto offset : kernel)
        {
            routines.at(offset / 8 - 1) = fast_io_routine::kernel;
        }

        return routines;
    }

    struct system_driver
    {
        std::u16string_view name;
        std::string_view module;
        std::array<uint8_t, major_function_count> routines;
        fast_io_place fast_io{};
        fast_io_table fast_routines{};
    };

    constexpr std::array system_drivers{
        system_driver{
            .name = u"\\FileSystem\\Ntfs",
            .module = "Ntfs.sys",
            .routines = {1, 0, 2, 3, 4, 5, 6, 5, 5, 7, 8, 8, 9, 10, 11, 0, 12, 13, 14, 0, 8, 8, 0, 0, 0, 5, 5, 15},
            .fast_io = fast_io_place::image,
            .fast_routines = fast_io_routines(
                {0x08,
                 0x10,
                 0x18,
                 0x20,
                 0x28,
                 0x30,
                 0x38,
                 0x40,
                 0x48,
                 0x60,
                 0x70,
                 0x78,
                 0x80,
                 0x90,
                 0xC0,
                 0xC8,
                 0xD0,
                 0xD8},
                {0x88, 0x98}
            ),
        },
        system_driver{
            .name = u"\\Driver\\volmgr",
            .module = "volmgr.sys",
            .routines = {1, 0, 0, 2, 2, 0, 0, 0, 0, 3, 0, 0, 0, 0, 4, 5, 6, 0, 7, 0, 0, 0, 8, 9, 0, 0, 0, 10},
        },
        system_driver{
            .name = u"\\Driver\\AFD",
            .module = "afd.sys",
            .routines = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 1, 1, 1, 1, 1, 1, 1, 4, 1, 1, 1, 1},
            .fast_io = fast_io_place::image,
            .fast_routines = fast_io_routines({0x10, 0x18, 0x40, 0x50}),
        },
        system_driver{
            .name = u"\\Driver\\KSecDD",
            .module = "ksecdd.sys",
            .routines = {1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
            .fast_io = fast_io_place::image,
            .fast_routines = fast_io_routines({0x50}),
        },
        system_driver{
            .name = u"\\Driver\\CNG",
            .module = "cng.sys",
            .routines = {1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
        },
        system_driver{
            .name = u"\\FileSystem\\Npfs",
            .module = "Npfs.SYS",
            .routines = {1, 2, 3, 4, 5, 6, 7, 0, 0, 8, 9, 0, 10, 11, 0, 0, 0, 0, 12, 0, 13, 14, 0, 0, 0, 0, 0, 0},
            .fast_io = fast_io_place::pool,
            .fast_routines = fast_io_routines({0x10, 0x18}),
        },
        system_driver{
            .name = u"\\Driver\\nsiproxy",
            .module = "nsiproxy.sys",
            .routines = {1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1},
        },
        system_driver{
            .name = u"\\Driver\\mountmgr",
            .module = "mountmgr.sys",
            .routines = {1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 3, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0},
        },
        system_driver{
            .name = u"\\Driver\\condrv",
            .module = "condrv.sys",
            .routines = {1, 0, 2, 3, 4, 0, 0, 0, 0, 5, 0, 0, 0, 0, 6, 0, 0, 0, 7, 0, 8, 9, 0, 0, 0, 0, 0, 0},
            .fast_io = fast_io_place::image,
            .fast_routines = fast_io_routines({0x50}),
        },
        system_driver{
            .name = u"\\Driver\\tdx",
            .module = "tdx.sys",
            .routines = {1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 4, 0, 0, 5, 0, 0, 0, 0, 6, 0, 0, 0, 0},
        },
    };

    constexpr std::string_view module_file_name(const std::string_view path)
    {
        const auto separator = path.find_last_of('\\');
        return separator == std::string_view::npos ? path : path.substr(separator + 1);
    }

    // Whether two module paths name the same file.
    inline bool is_same_module_file(const std::string_view left, const std::string_view right)
    {
        const auto a = module_file_name(left);
        const auto b = module_file_name(right);

        return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](const char x, const char y) {
                   const auto lower = [](const char c) {
                       return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c;
                   };

                   return lower(x) == lower(y);
               });
    }

    // The driver the emulated kernel plays in a module; none for most.
    inline const system_driver* system_driver_in(const std::string_view module_path)
    {
        const auto driver = std::ranges::find_if(system_drivers, [&](const system_driver& entry) {
            return is_same_module_file(entry.module, module_path);
        });

        return driver == system_drivers.end() ? nullptr : &*driver;
    }

    // The modules a list of the kernel's modules begins with: all of them on a populated system, and otherwise the
    // ones the emulated kernel has something in, which are its own images and the modules of the drivers it plays.
    // A module is at the same address on both. The drivers the emulated kernel has loaded follow them. The kernel's
    // own image is the one given, which is the emulation root's ntoskrnl.exe when it has one.
    inline std::vector<loaded_kernel_module> listed_kernel_modules(const bool populated, const image_identity& kernel)
    {
        std::vector<loaded_kernel_module> modules{};
        auto next_base = kernel_space::listed_driver_base;

        for (const auto& entry : kernel_modules)
        {
            // What the emulated kernel builds for itself is where it maps it; the rest follow one another.
            const auto mapped = std::ranges::find_if(mapped_kernel_modules, [&](const loaded_kernel_module& module) {
                return is_same_module_file(module.path, entry.path);
            });

            if (mapped == mapped_kernel_modules.begin())
            {
                modules.push_back({
                    .path = entry.path,
                    .base = mapped->base,
                    .size = kernel.size,
                    .time_date_stamp = kernel.time_date_stamp,
                    .checksum = kernel.checksum,
                });

                continue;
            }

            if (mapped != mapped_kernel_modules.end())
            {
                modules.push_back(*mapped);
                continue;
            }

            if (populated || system_driver_in(entry.path))
            {
                modules.push_back({
                    .path = entry.path,
                    .base = next_base,
                    .size = entry.size,
                    .time_date_stamp = entry.time_date_stamp,
                    .checksum = entry.checksum,
                });
            }

            next_base += (uint64_t{entry.size} + 0xFFFF) & ~uint64_t{0xFFFF};
        }

        return modules;
    }
}
