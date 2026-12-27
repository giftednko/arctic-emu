#pragma once

#include "uefi_layout.hpp"
#include "devices/uefi_serial_line.hpp"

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
    // Something a person does at the machine's keyboard or mouse, for a run that nobody sits at.
    struct uefi_input
    {
        enum class kind : uint8_t
        {
            // Keys pressed together and let go again, as in "ctrl+alt+delete".
            chord,
            key_down,
            key_up,
            // A text typed key by key on a keyboard of the US layout.
            text,
            // The mouse moved, so many counts to the right and down.
            move,
            click,
            button_down,
            button_up,
            // The wheel turned by so many notches, away from the hand for a number above zero.
            wheel,
            // The machine's power button pressed: a system that has ACPI shuts itself down at that, writes what it
            // holds to its disk, and switches the machine off, which ends the run.
            power,
        };

        // The number of instructions the program has run for when this is done, or the machine's time since it began,
        // in nanoseconds: a program that waits runs no instructions.
        uint64_t at{};
        std::optional<uint64_t> time{};
        kind what{};

        // The names of the keys, the text, or the button: "left", "right" or "middle".
        std::string keys{};
        int32_t x{};
        int32_t y{};

        bool operator==(const uefi_input&) const = default;
    };

    // An input as a command line has it: the number of instructions, or the time as "3s" or "1500ms", what is done, and
    // with what - "80000000000 key win+r", "81000000000 type notepad", "82000000000 move 40 -12", "83000000000 click
    // left", "84000000000 wheel -2", and press, release, button-down and button-up for one half of a stroke, and power
    // for the machine's button. Throws for what it cannot read.
    uefi_input parse_uefi_input(std::string_view text);

    // A size of the machine's display in pixels, and one as a command line has it: "1920x1080". Throws for what is
    // none, or none the display has.
    struct uefi_display_size
    {
        uint32_t width{};
        uint32_t height{};

        bool operator==(const uefi_display_size&) const = default;
    };

    uefi_display_size parse_uefi_display_size(std::string_view text);

    // A further drive of the machine: a disk or a CD out of a file, or an empty disk.
    struct uefi_drive
    {
        std::filesystem::path image{};

        // The size of an empty disk, for which there is no file.
        uint64_t megabytes{};
        bool is_cd{};
    };

    struct uefi_settings
    {
        // The EFI image of the host that the firmware starts. Empty: it starts what a drive is started by, the file
        // \EFI\BOOT\BOOTX64.EFI on the system partition of the disk image, without which there is none then.
        std::filesystem::path image{};

        // The directory of the host that the firmware serves as the EFI system partition the image was started
        // from. Empty: the directory above the EFI directory in the image's path, or else the image's directory.
        std::filesystem::path system_partition{};
        std::u16string load_options{};

        // Secure boot is reported as on. Without keys nothing is behind that: no image is verified.
        bool secure_boot{};

        // A directory of the host with the keys and databases of secure boot, which are enrolled where the machine has
        // none yet. With a platform key among them images are verified.
        std::filesystem::path secure_boot_keys{};

        // A file the variables that are not volatile are read from, if it is there, and written to when they change.
        // Without it they last as long as the run.
        std::filesystem::path variable_file{};

        // The machine has a TPM 2.0, which the firmware measures its start with. With a file, what a TPM keeps without
        // power is read from there, if it is there, and written to when it changes, and the machine has one in any
        // case.
        bool tpm{};
        std::filesystem::path tpm_state{};

        // The disk's partition is one of basic data, as on a removable drive, and no EFI system partition. A
        // system has rules of its own for an EFI system partition - Windows keeps it to the system and to the
        // administrators - that a system which lives on the partition trips over.
        bool data_partition{};

        // The partition is formatted NTFS in place of FAT32, which makes it one of basic data: the file system a
        // Windows lives on, with what FAT has not - security, links, reparse points, transactions.
        bool ntfs{};

        // Free space on the partition beyond the eighth of its files' size it has anyway, in MiB: room for a system
        // that lives there and writes - a paging file, profiles, logs. What is written is kept in memory.
        uint64_t disk_free_megabytes{};

        // The machine has a network card, with a network at its other end that is played by the emulator: nothing of
        // what a program sends or asks for gets to one of the host.
        bool network{};

        // A directory whose files the servers of that network hand out: by TFTP by their path in it, and by HTTP the
        // same way, where it has no directory with the server's name for them. Nothing in it is written to.
        std::filesystem::path network_files{};

        // The machine starts its image from that network and not from its disk: it is told the image's name with its
        // address. Without a directory of files, the image's own is handed out.
        bool network_boot{};

        // It does so by HTTP, and is told the address of a page in place of a name.
        bool http_boot{};

        // A file that holds a whole disk, sector for sector, to serve in place of a disk made from the directory: a
        // run's disk as it was written out at the end, so that a system goes on from what it wrote the last time - the
        // directory still says where on the partition the boot program is then -, or that of another machine, a drive
        // or a CD.
        std::filesystem::path disk_image{};

        // That file holds a CD, and the machine has it in a CD drive.
        bool disk_is_cd{};

        // What is on the ports of the SATA controller behind that disk, five drives at most. What a system writes to
        // them is kept in memory.
        std::vector<uefi_drive> drives{};

        // The size the display was made for: the firmware starts it so, and says so in what the display tells of
        // itself.
        uefi_display_size display{.width = 1024, .height = 768};

        // A bitmap the firmware shows while the machine starts, and tells the system of. Empty: a black display.
        std::filesystem::path boot_logo{};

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

        // The watched places are silent wherever one of these does not hold: the return of every system call is a
        // place to watch for the one that fails with a given status. A condition is on a register or, with an
        // offset, on the eight bytes at the register plus the offset, and it holds where that is the value - or,
        // with `differs`, anything else. CR3 as the register is one program of a system.
        struct watch_condition
        {
            x86_register base{};
            std::optional<int64_t> offset{};
            uint64_t value{};
            bool differs{};
        };

        std::vector<watch_condition> watch_if{};

        // What a watched place shows besides the registers: the eight bytes at a register plus an offset, for what a
        // system keeps there - the instruction a system call returns to, behind the kernel's frame pointer.
        std::vector<std::pair<x86_register, int64_t>> watch_also{};

        // And the text a chain of pointers ends at, as a system passes a name: the register points at a structure
        // that has, at the first offset, a pointer to the next, and so on; the last pointer is to the characters,
        // wide or narrow. Where the chain breaks or does not end at text, nothing is shown.
        struct watch_chain
        {
            x86_register base{};
            std::vector<int64_t> offsets{};
        };

        std::vector<watch_chain> watch_text{};

        // When the machine's clock starts, in seconds since 1970; without it, at the host's time. A system takes
        // the addresses it loads its images at from the time among other things: two runs that start at the same
        // time are the same run, address for address, so a place found in one can be watched in the next.
        std::optional<uint64_t> clock_start{};

        // Every so many instructions uefi_callbacks::on_progress is called. 0: never.
        uint64_t progress_interval{};

        // What is done at the machine's keyboard, its mouse and its power button, and when.
        std::vector<uefi_input> input{};

        // The other end of the cable in the machine's serial port (open_serial_line). None: nothing is plugged in, and
        // what the machine sends goes nowhere.
        std::shared_ptr<uefi_serial_line> serial{};

        // The firmware's console is on the serial port as well: what is written to it is sent as to a terminal, and
        // what comes from there are its keys.
        bool serial_console{};

        // uefi_callbacks::on_state is called when the program has run for each of these numbers of instructions.
        std::vector<uint64_t> state_at{};

        // uefi_callbacks::on_poll is called at least every so many instructions. 0: the 10,000,000 a stretch of the
        // run has at most.
        uint64_t poll_interval{};

        // What waits - a halted processor for its next event, a program in the firmware's services - waits as long by
        // the host's clock: what a person does at a window takes the time it takes for the machine too.
        bool real_time{};
    };

    struct uefi_callbacks
    {
        // What the program writes to the console, as UTF-8.
        std::function<void(std::string_view)> on_console{};

        // Called between two stretches of the run every uefi_settings::progress_interval instructions, with the
        // number of instructions so far: the machine stands still meanwhile and can be looked at.
        std::function<void(uint64_t)> on_progress{};

        // Called at each number of uefi_settings::state_at, which is handed over: a time to save the machine. It is
        // called later where the processor stands halted at that number, or the machine cannot be saved.
        std::function<void(uint64_t)> on_state{};

        // Called between two stretches of the run, and again and again while the machine waits for a key or a
        // movement that only a person can give it: the host shows the display and hands on what was done at it,
        // through set_key, move_mouse, set_mouse_button and turn_wheel.
        std::function<void()> on_poll{};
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
            // Secure boot does not let an image start.
            image_refused,
            // A file or directory of the partition was created, written, renamed, resized or deleted.
            file_changed,
            // A description table was given to the system that is started next, or taken away again.
            acpi_table_installed,
            // A service of the boot services was called after ExitBootServices, when a PC has none anymore.
            boot_service_called_late,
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

    // What a file says of the state of a machine that is in it (uefi_emulator::save_state).
    struct uefi_state_info
    {
        // The build that wrote it.
        std::string build{};

        // How many instructions the program had run for.
        uint64_t instructions{};

        // When the machine's clock started, in nanoseconds since 1970.
        int64_t clock_start{};
        std::optional<x86_processor> processor{};
        uint64_t memory_size{};
        bool secure_boot{};
        bool data_partition{};
        bool ntfs{};
        uint64_t disk_free_megabytes{};
        uefi_display_size display{};
        bool network{};

        // The path of the boot program among the files of the network, where the machine started from there, and
        // whether it did so by HTTP.
        std::string network_image{};
        bool http_boot{};
        bool serial_console{};
        bool tpm{};
        std::string image{};
        std::u16string load_options{};

        // What tells the files the network hands out, the boot program, the keys of secure boot, the boot logo, the
        // disk and the firmware from others.
        uint64_t network_fingerprint{};
        uint64_t image_fingerprint{};
        uint64_t keys_fingerprint{};
        uint64_t logo_fingerprint{};
        uint64_t disk_fingerprint{};
        uint64_t firmware_fingerprint{};
    };

    uefi_state_info read_uefi_state_info(const std::filesystem::path& file);

    // Whether a file is, or would be, in the directory of the host that the machine's disk is made from, or in the one
    // whose files its network hands out: a program finds it there then, and a state fits no other disk and no other
    // files than those its machine was saved with.
    bool is_on_uefi_disk(const uefi_settings& settings, const std::filesystem::path& file);
    bool is_on_uefi_network(const uefi_settings& settings, const std::filesystem::path& file);

    // What the machine's display shows: the rows of the picture from the top, a pixel as 0x00RRGGBB.
    struct uefi_screen
    {
        uint32_t width{};
        uint32_t height{};
        std::vector<uint32_t> pixels{};
    };

    // An emulated UEFI firmware: it loads an EFI image, hands it the system table with the boot and runtime services
    // and the protocols of the device it was started from, and runs it until it returns, exits or cannot go on.
    // What outlives a reset of the machine: the disk with what was written to it, the variables that are not volatile,
    // the clock, and how far the run is.
    struct uefi_remains;

    class uefi_emulator
    {
      public:
        uefi_emulator(std::unique_ptr<x86_64_emulator> emu, uefi_settings settings, uefi_callbacks callbacks = {});

        // A machine that was reset starts again: its boot manager starts what BootNext and BootOrder lead to, as the
        // last run left them, from the disk as it left that.
        uefi_emulator(std::unique_ptr<x86_64_emulator> emu, const std::shared_ptr<uefi_remains>& remains);
        ~uefi_emulator();

        uefi_emulator(const uefi_emulator&) = delete;
        uefi_emulator& operator=(const uefi_emulator&) = delete;

        // Runs the program until it is over or the run is stopped. One that was stopped goes on with the next call.
        void start();
        void stop();

        // The run ends, and this is why.
        void stop(std::string reason);

        // Whether there is something left to run: the program has not come to its end, by itself or by a fault.
        bool can_go_on() const;

        // How many instructions the program has run for.
        uint64_t executed_instructions() const;

        // The whole machine as it is between two instructions - before the start, in one of the callbacks that are
        // called there, or after a run that can go on - to a file, for a run that goes on from there in another process
        // as this one would. The disk image, or the directory the disk is made from, is not in the file, and neither
        // are the files the network hands out. Throws where the machine cannot be saved, and where the file or that of
        // the variables is among any of these (is_on_uefi_disk, is_on_uefi_network).
        void save_state(const std::filesystem::path& file) const;

        // Why uefi_callbacks::on_state was not called yet although it is time for it: what the machine is in the middle
        // of and cannot be saved in. Empty when no call is late.
        std::string_view why_state_waits() const;

        // The machine becomes the one in the file. It has to have been made with the same settings: the memory, the
        // processor, the boot program, the disk, the network. What is watched, sampled and done at it may be others;
        // inputs that lie before the state are not done. Throws where the file does not fit or is damaged; if it is
        // damaged where only the loading shows it, the machine cannot run any more.
        void load_state(const std::filesystem::path& file);

        // What a person does at the machine's keyboard and mouse, from uefi_callbacks::on_poll. A key is named as
        // uefi_input names it, and false comes back for a name no key has; a movement is in counts to the right
        // and down; a button is "left", "right" or "middle".
        bool set_key(std::string_view key, bool down);
        void move_mouse(int32_t right, int32_t down);
        bool set_mouse_button(std::string_view button, bool down);
        void turn_wheel(int32_t notches);

        // Whether the callback was called because the machine waits for what only a key or a movement can end.
        bool waits_for_input() const;

        // The status the started image returned or exited with. Empty when it did neither.
        std::optional<uefi::status> exit_status() const;

        // Why the run ended when the image neither returned nor exited.
        const std::string& stop_reason() const;

        // The run ended because the machine was reset: by the program, by the watchdog or by Ctrl+Alt+Delete.
        bool was_reset() const;

        // What the next machine starts from. This one has no disk from here on.
        std::shared_ptr<uefi_remains> take_remains();
        bool boot_services_exited() const;

        const std::vector<uefi_observation>& observations() const;
        std::vector<uefi_image_info> images() const;

        // The names of the services that were called, in the order of the calls.
        const std::vector<std::string>& calls() const;

        // The disk the firmware serves: its size in sectors of 512 bytes, and whole sectors of it.
        // The further drives are those from number 1 on.
        uint64_t disk_sectors(size_t drive = 0) const;
        bool read_disk(uint64_t sector, std::span<std::byte> data, size_t drive = 0) const;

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

    // Whether a file holds a disk with partitions, or that of a CD a machine with this firmware can start from.
    bool is_disk_image(const std::filesystem::path& file);

    // Whether a file is a Windows boot application (winload.efi, memtest.efi): an image the Windows Boot Manager
    // starts, with its own parameters, and the firmware cannot.
    bool is_windows_boot_application(const std::filesystem::path& file);
}
