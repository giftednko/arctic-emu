#pragma once

#include "uefi_layout.hpp"

#include <arch_emulator.hpp>
#include <logger.hpp>

#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace sogen
{
    struct uefi_settings
    {
        // The EFI image of the host that the firmware starts.
        std::filesystem::path image{};
        // The directory of the host that the firmware serves as the EFI system partition the image was started
        // from. Empty: the directory above the EFI directory in the image's path, or else the image's directory.
        std::filesystem::path system_partition{};
        std::u16string load_options{};
        bool secure_boot{};
        // The disk's partition is one of basic data, as on a removable drive, and no EFI system partition. A
        // system has rules of its own for an EFI system partition - Windows keeps it to the system and to the
        // administrators - that a system which lives on the partition trips over.
        bool data_partition{};
        // The machine's memory, from address 0 on: at least 64 MiB, and at most the 3 GiB below which its devices
        // have their registers.
        uint64_t memory_size{0x20000000};
        // 0: no limit.
        uint64_t instruction_limit{};
        // Every so many instructions the log says where the processor is and who called that. 0: never.
        uint64_t sample_interval{};
        // Addresses of code: the registers are logged every time the processor comes to one.
        std::vector<uint64_t> watched_addresses{};
        // The same for places named as the log names them, by an image and an offset in it ("ntkrnlmp", 0x4fe4e1): an
        // image whose address is not known before the run is watched from when the firmware knows of it.
        std::vector<std::pair<std::string, uint64_t>> watched_places{};
        // The watched places are silent until the program has run for so many instructions: a place a system comes
        // to a million times is worth watching for the moment that matters.
        uint64_t watch_after{};
        // How many bytes are shown of what an argument of a watched place points at: 8 to 4096.
        uint64_t watch_bytes{32};
        // The run ends at a watched place, the first time the processor comes to one that is not silent. The machine
        // is then as it is in front of the place's instruction.
        bool stop_at_watch{};
        // The watched places are silent wherever this register has another value than this one: the return of
        // every system call is a place to watch for the one that fails with a given status.
        std::optional<std::pair<x86_register, uint64_t>> watch_if{};
    };

    struct uefi_callbacks
    {
        // What the program writes to the console, as UTF-8.
        std::function<void(std::string_view)> on_console{};
    };

    // Something a boot program did to the firmware or to another image: what a bootkit lives by.
    struct uefi_observation
    {
        enum class kind : uint8_t
        {
            // A pointer of a service table or of a protocol was written: a hook.
            service_replaced,
            // An image wrote into another image.
            image_patched,
            // A field of the system table that is not a service was written.
            table_changed,
            // Memory was allocated that outlives the boot services.
            runtime_memory_allocated,
            // A variable was written or deleted.
            variable_written,
            // An image was loaded through LoadImage.
            image_loaded,
            // ExitBootServices was called: from here on the operating system's loader has the machine.
            boot_services_exited,
            // An entry of the interrupt descriptor table was written: the program handles that interrupt itself.
            interrupt_vector_set,
            // Sectors of the disk were written.
            disk_written,
        };

        kind what{};
        // Where the code that did it is: an image and an offset into it.
        std::string actor{};
        // What it was done to: "BootServices.LoadImage", "next.efi+0x1200 (.text)", a variable's name.
        std::string target{};
        uint64_t address{};
        uint64_t size{};
        // For a replaced service, where the pointer leads now.
        uint64_t value{};
        std::string value_location{};

        std::string describe() const;
    };

    struct uefi_image_info
    {
        std::string name{};
        uint64_t handle{};
        uint64_t base{};
        uint64_t size{};
        uint64_t entry_point{};
        uint16_t subsystem{};
        bool started{};
        std::optional<uefi::status> exit_status{};
        // Put into memory by a program, as a boot manager does with a loader and a loader with a kernel: the firmware
        // found it there. Its base is an address of the program's page tables.
        bool mapped{};
    };

    // What the machine's display shows: the rows of the picture from the top, a pixel as 0x00RRGGBB.
    struct uefi_screen
    {
        uint32_t width{};
        uint32_t height{};
        std::vector<uint32_t> pixels{};
    };

    // An emulated UEFI firmware: it loads an EFI image, hands it the system table with the boot and runtime services
    // and the protocols of the device it was started from, and runs it until it returns, exits or cannot go on.
    class uefi_emulator
    {
      public:
        uefi_emulator(std::unique_ptr<x86_64_emulator> emu, uefi_settings settings, uefi_callbacks callbacks = {});
        ~uefi_emulator();

        uefi_emulator(const uefi_emulator&) = delete;
        uefi_emulator& operator=(const uefi_emulator&) = delete;

        void start();
        void stop();

        // The status the started image returned or exited with. Empty when it did neither.
        std::optional<uefi::status> exit_status() const;
        // Why the run ended when the image neither returned nor exited.
        const std::string& stop_reason() const;
        bool boot_services_exited() const;

        const std::vector<uefi_observation>& observations() const;
        std::vector<uefi_image_info> images() const;
        // The names of the services that were called, in the order of the calls.
        const std::vector<std::string>& calls() const;

        // The disk the firmware serves: its size in sectors of 512 bytes, and whole sectors of it.
        uint64_t disk_sectors() const;
        bool read_disk(uint64_t sector, std::span<std::byte> data) const;
        // The files and directories of the system partition that sectors of the disk belong to, by their paths; a
        // directory's ends with a backslash.
        std::vector<std::string> disk_owners(uint64_t sector, uint64_t count) const;
        // The watched addresses the processor came to, in the order it did.
        const std::vector<uint64_t>& watch_hits() const;
        // The numbers of instructions after which the processor was sampled, in that order.
        const std::vector<uint64_t>& samples() const;
        // The picture on the machine's display, in the mode the program left it in.
        uefi_screen screen() const;
        // The machine's memory as its addresses have it: how much of it there is, and bytes of it. Where a PC has no
        // memory, between 640 KiB and 1 MiB, every bit is set; behind the memory's end nothing is read.
        uint64_t memory_size() const;
        bool read_memory(uint64_t address, std::span<std::byte> data) const;

        x86_64_emulator& emu();

        logger log{};

        struct impl;

      private:
        std::unique_ptr<x86_64_emulator> emu_{};
        std::unique_ptr<impl> impl_{};
    };

    // Whether a file is a PE image for the UEFI environment (subsystem EFI application, boot service driver, runtime
    // driver or ROM).
    bool is_efi_image(const std::filesystem::path& file);

    // Whether a file is a Windows boot application (winload.efi, memtest.efi): an image the Windows Boot Manager
    // starts, with its own parameters, and the firmware cannot.
    bool is_windows_boot_application(const std::filesystem::path& file);
}
