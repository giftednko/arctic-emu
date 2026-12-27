#pragma once

#include "boot/uefi_boot_options.hpp"
#include "uefi_emulator.hpp"
#include "services/uefi_task.hpp"
#include "devices/uefi_clock.hpp"
#include "devices/uefi_device.hpp"
#include "storage/uefi_disk.hpp"
#include "devices/uefi_interrupt_controllers.hpp"
#include "security/uefi_measured_boot.hpp"
#include "devices/uefi_serial_port.hpp"
#include "network/uefi_dns_layout.hpp"
#include "network/uefi_http_layout.hpp"
#include "network/uefi_ip4_layout.hpp"
#include "network/uefi_ip_stack.hpp"
#include "services/uefi_variables.hpp"
#include "storage/uefi_volume.hpp"

#include <digest.hpp>
#include <posix_file_system.hpp>
#include <posix_memory_manager.hpp>
#include <scoped_hook.hpp>
#include <utils/finally.hpp>
#include <utils/shared_host_buffer.hpp>

#include <array>
#include <bitset>
#include <chrono>
#include <cstring>
#include <deque>
#include <list>
#include <map>
#include <set>
#include <span>
#include <tuple>
#include <variant>

namespace sogen
{
    class uefi_interval_timer;
    class uefi_tpm_device;
    class display_adapter;
    class storage_controller;

    namespace uefi
    {
        // A node of a device path, put behind those the path has.
        void put_node(std::vector<uint8_t>& path, uint8_t type, uint8_t subtype, std::span<const uint8_t> body);
        std::vector<std::byte> file_path_node(std::u16string_view file);
        std::vector<std::byte> read_file(const std::filesystem::path& file);

        // Throws for an input that names a key or a button the machine does not have.
        void check_inputs(std::span<const uefi_input> inputs);

        // What a service of the firmware ends with where the machine has no memory for it: EFI_OUT_OF_RESOURCES.
        struct no_memory_left : std::runtime_error
        {
            no_memory_left()
                : std::runtime_error("The firmware has no memory left")
            {
            }
        };

        // An image of which LoadImage says EFI_LOAD_ERROR.
        struct damaged_image : std::runtime_error
        {
            using std::runtime_error::runtime_error;
        };
    }

    struct uefi_remains
    {
        uefi_settings settings{};
        uefi_callbacks callbacks{};

        // None before the first start.
        std::unique_ptr<uefi::virtual_disk> disk{};
        std::vector<std::unique_ptr<uefi::virtual_disk>> more_disks{};

        // As the file of the variables has them.
        std::vector<uint8_t> variables{};
        std::chrono::system_clock::time_point started{};

        // The clock and its memory, which have a battery of their own.
        std::vector<std::byte> real_time_clock{};

        // What the TPM keeps without power.
        std::vector<uint8_t> tpm{};
        int16_t time_zone{};
        uint8_t daylight{};

        // The machine's time and the instructions go on from the last run, and with them what the settings time by
        // either.
        uint64_t machine_time{};
        uint64_t executed{};
        uint64_t looked_after{};
        size_t next_state{};
        size_t next_input{};
        size_t next_input_by_time{};
        std::vector<uefi_input> begun_early{};

        // What the last start's system left in its memory over a warm reset, each with its header.
        std::vector<std::vector<uint8_t>> capsules{};
        uint64_t program_fingerprint{};
    };

    struct uefi_emulator::impl
    {
        struct call;

        // The function behind a service. It has no memory of its own: what is to be known at the next call is a member
        // of the firmware, where a saved machine has it.
        struct handler : std::function<uefi::status(call&)>
        {
            handler() = default;

            template <typename F>
                requires(!std::same_as<F, handler> && std::invocable<const F&, call&>)
            handler(F function)
                : std::function<uefi::status(call&)>(std::move(function))
            {
            }
        };

        struct service
        {
            std::string name{};
            handler function{};

            // There after ExitBootServices as well.
            bool runtime{};
        };

        struct region
        {
            uint64_t pages{};
            uefi::memory_type type{};

            // Part of the machine, not an allocation: it is never freed.
            bool fixed{};
        };

        struct pool_block
        {
            uint64_t size{};
            uefi::memory_type type{};

            // A large block has pages of its own; a small one is cut from the pages its type shares.
            bool own_pages{};
        };

        struct pool_chunk
        {
            uint64_t next{};
            uint64_t end{};
        };

        // What the firmware does when a function of the program has returned to it, or when nothing is left that the
        // program has to be told before. It is data, so that a state of the machine has it, and is told in
        // uefi_steps.cpp. The service that called the program is over.
        struct answer
        {
            uefi::status result{};
        };

        // A notification function is over: the level goes back, and the next one is called.
        struct notified
        {
            uint64_t interrupted{};
        };

        struct time_to_pass
        {
            uint64_t until{};
        };

        // An event of a list, and the place where the list names it first.
        struct awaited
        {
            uint64_t event{};
            uint64_t place{};
        };

        // WaitForEvent, one look at the events after the other. `polled` says that the functions of events that are
        // asked for their state were called since time passed last.
        struct wait
        {
            std::vector<awaited> waited{};
            uint64_t index{};
            std::string caller{};
            bool polled{};
        };

        // CheckEvent, once the event's function was asked.
        struct event_asked
        {
            uint64_t event{};
        };

        // ExitBootServices, once it was announced, and once everybody heard of it.
        struct exit_announced
        {
            uint64_t map_key{};
            std::string caller{};
        };

        struct exit_told
        {
            std::string caller{};
        };

        // ResetSystem, once everybody heard of it.
        struct reset_asked
        {
            std::string reason{};
            bool turns_off{};

            // A warm reset.
            bool keeps_memory{};

            // What the functions are handed that asked to hear of a reset, and those that have not heard of it yet.
            std::array<uint64_t, 4> arguments{uefi::reset_warm};
            std::vector<uint64_t> still_to_hear{};
        };

        // SetVirtualAddressMap, once everybody has converted his pointers.
        struct addresses_converted
        {
        };

        struct image_over
        {
            uint64_t handle{};
        };

        // StartImage, once the image it started is over: where the exit data goes, and how many changes of the handles
        // there were before.
        struct started_image_over
        {
            uint64_t handle{};
            uint64_t exit_data_size{};
            uint64_t exit_data{};
            uint64_t changes{};
        };

        // The boot manager, once everybody heard that it is about to start an option, and once an image it started is
        // over.
        struct boot_announced
        {
            uint16_t option{};

            // The last of the two groups of events was told.
            bool to_all{};
        };

        struct option_over
        {
            uint64_t handle{};

            // It is a driver that wants to be offered the devices that have one as well.
            bool reconnects{};
        };

        struct unload_answered
        {
            uint64_t handle{};
        };

        // Work of the firmware itself between its calls into the program: no data, and over after a few of them.
        struct own_work
        {
            std::function<void(uint64_t)> go_on{};

            // The task that goes on then, by its id, if it is the work of one.
            const void* task{};
        };

        using step = std::variant<
            answer,
            notified,
            time_to_pass,
            wait,
            event_asked,
            exit_announced,
            exit_told,
            reset_asked,
            addresses_converted,
            image_over,
            started_image_over,
            boot_announced,
            option_over,
            unload_answered,
            own_work>;

        // The last one is the next.
        using steps = std::vector<step>;

        // A call of the firmware into the program: the registers to go back to, and what comes then.
        struct frame
        {
            // What a function gives back to its caller by the calling convention. Whatever else the program does to the
            // processor meanwhile - its tables, its control registers, a hypervisor of its own - is there to stay.
            std::array<uint64_t, 10> registers{};
            std::array<std::array<uint64_t, 2>, 10> vectors{};
            uint32_t vector_control{};
            uint16_t float_control{};
            steps then{};

            // The image whose entry point the call is, for Exit, and the task priority level it was started at.
            uint64_t image{};
            uint64_t task_priority{};
            uint64_t writer{};
        };

        struct image_section
        {
            std::string name{};
            uint64_t rva{};
            uint64_t size{};
            bool executable{};
        };

        // A place of an image that has an address in it, or a part of one, and what is there once the image is loaded.
        struct relocation
        {
            uint64_t address{};
            uint16_t kind{};
            uint64_t value{};
        };

        struct image
        {
            std::string name{};
            uint64_t handle{};
            uint64_t base{};
            uint64_t size{};
            uint64_t entry_point{};
            uint64_t loaded_image{};
            uint16_t subsystem{};
            bool started{};

            // Secure boot let the image be loaded, and does not let it start.
            bool deferred{};
            std::optional<uefi::status> exit_status{};

            // What Exit hands to whoever started the image: memory of the pool, and how much of it.
            uint64_t exit_data{};
            uint64_t exit_data_size{};

            // The firmware's copies of the path the image was loaded with, and of the part of it behind the device.
            std::array<uint64_t, 2> paths{};

            // The how manieth image it is.
            uint64_t order{};
            std::vector<image_section> sections{};

            // Of a runtime driver, which goes to other addresses with the runtime services.
            std::vector<relocation> relocations{};
        };

        std::vector<relocation> read_relocations(
            uint64_t base,
            uint64_t image_size,
            uint64_t table,
            uint64_t table_size
        ) const;

        uint64_t read_relocated(const relocation& place) const;
        void relocate(std::vector<relocation>& places, uint64_t delta);

        // To the addresses the system has given the runtime services.
        void move_runtime_drivers();

        struct event
        {
            uint32_t type{};
            uint64_t notify_level{};
            uint64_t notify_function{};
            uint64_t notify_context{};
            std::optional<uefi::guid> group{};
            bool signaled{};

            // The time of the machine the timer is due at, or 0, and what it takes from there on each time.
            uint64_t due{};
            uint64_t period{};

            // For an event that is a program's wish to hear of a key: the key, and those its function has yet to be
            // told of, each in a call of its own. The function gets the event itself, which is the place of a key's
            // data.
            std::optional<uefi::text_input_ex::key_data> wanted_key{};
            std::deque<uefi::text_input_ex::key_data> keys{};
        };

        struct open_file
        {
            // The address of the protocol of its file system.
            uint64_t file_system{};
            uefi::volume_file file{};
            bool for_writing{};

            // It was deleted through another handle.
            bool gone{};
            bool written{};
            uint64_t position{};

            // What a directory has, from the first read on.
            std::optional<std::vector<uefi::file_details>> entries{};
            size_t next_entry{};
        };

        struct protocol_notify
        {
            uefi::guid protocol{};
            uint64_t event{};

            // What the program names the registration by, and the handles the protocol came to that it has not asked
            // for.
            uint64_t key{};
            std::deque<uint64_t> handles{};
        };

        using variable = uefi::variable;
        using variable_key = uefi::variable_key;

        impl(uefi_emulator& owner, uefi_remains&& remains);

        uefi_emulator& owner;
        x86_64_emulator& emu;
        posix_memory_manager memory;
        logger& log;
        uefi_settings settings;
        uefi_callbacks callbacks;

        // Memory
        // The memory of a PC: 640 KiB, the hole of the display adapter and the ROMs up to 1 MiB, and the rest.
        static constexpr uint64_t low_memory_top = 0xA0000;
        static constexpr uint64_t high_memory_base = 0x100000;
        static constexpr uint64_t four_gigabytes = 0x100000000;

        uint64_t ram_base{};
        uint64_t ram_top{};

        // The memory is the host's, and mapped into the machine: by address, what a state of the machine has of it.
        std::map<uint64_t, utils::shared_host_buffer> host_memory{};

        void map_machine_memory(uint64_t address, uint64_t size, memory_permission permissions);

        uint64_t map_key{1};
        std::map<uint64_t, region> regions{};
        std::map<uint64_t, pool_block> pool{};
        std::map<uefi::memory_type, pool_chunk> pool_chunks{};

        // The small blocks that were given back, by their type and size, for the next one that asks for such.
        std::map<std::pair<uefi::memory_type, uint64_t>, std::vector<uint64_t>> free_blocks{};

        uint64_t allocate_pages(
            uefi::memory_type type,
            uint64_t pages,
            uint32_t how = uefi::allocate_any_pages,
            uint64_t address = 0
        );

        bool free_pages(uint64_t address, uint64_t pages);
        uint64_t allocate_pool(uefi::memory_type type, uint64_t size);
        bool free_pool(uint64_t address);

        // Memory of the firmware's own, zeroed. Where the machine has none left, a service that can say so gets 0, and
        // without that the run is over.
        uint64_t try_allocate_firmware(uint64_t size, uefi::memory_type type = uefi::boot_services_data);
        uint64_t allocate_firmware(uint64_t size, uefi::memory_type type = uefi::boot_services_data);

        // What a device reads and writes by itself: the machine's memory and the frame buffer, and no registers.
        bool is_device_reachable(uint64_t address, uint64_t size) const;
        bool read_for_device(uint64_t address, std::span<uint8_t> data) const;
        bool write_for_device(uint64_t address, std::span<const uint8_t> data);

        template <typename T>
        T read(const uint64_t address) const
        {
            T value{};
            this->read_memory(address, &value, sizeof(value));

            return value;
        }

        template <typename T>
        void write(const uint64_t address, const T& value)
        {
            this->write_memory(address, &value, sizeof(value));
        }

        // The memory a service is called with, which its caller names as the page tables have it that are loaded.
        void read_memory(uint64_t address, void* data, size_t size) const;
        void write_memory(uint64_t address, const void* data, size_t size);

        // False where a page of it is not there. What lies in front of that page is read or written.
        bool try_read_memory(uint64_t address, void* data, size_t size) const;
        bool try_write_memory(uint64_t address, const void* data, size_t size);
        std::optional<std::pair<uint64_t, size_t>> find_memory(uint64_t address, size_t size, bool is_write) const;

        // SetVirtualAddressMap: the memory of the runtime services, where it is and where the system has it now.
        struct moved_range
        {
            uint64_t start{};
            uint64_t size{};
            uint64_t moved_to{};
        };

        std::vector<moved_range> moved_ranges{};

        // Only while the events of the change are told of it a program may have its pointers converted.
        bool converts_pointers{};

        // Whether a variable is there for whoever asks now: a system that has left the boot services sees those alone
        // that were made for it.
        bool is_visible(const variable& entry) const;

        // The firmware's code is what runs, and reaches memory through the page tables that are loaded. Otherwise the
        // emulator looks at the machine from outside, where an address is that of the memory.
        bool uses_page_tables{};

        [[nodiscard]] auto reach_through_page_tables(const bool on)
        {
            return utils::finally([this, before = std::exchange(this->uses_page_tables, on)] {
                this->uses_page_tables = before;
            });
        }

        std::optional<uint64_t> moved_address(uint64_t address) const;

        // Where the memory is that the system has at an address of its own, or the address itself.
        uint64_t address_before_move(uint64_t address) const;
        void move_tables();

        // The stub the processor runs at an address, if what it runs there is one: a system can have code of its own at
        // the same address, and so can its processes.
        std::optional<uint64_t> stub_at(uint64_t address);

        template <typename T>
        bool try_read_physical(const uint64_t address, T& value) const
        {
            return this->emu.try_read_memory(address, &value, sizeof(value));
        }

        // The emulator's own reads take addresses as the memory has them. These go through the page tables the
        // processor has loaded, as the program's own reads do.
        std::optional<uint64_t> translate(uint64_t address) const;

        // The entries of the page tables that an address goes through, from the top level down.
        std::string describe_translation(uint64_t address) const;
        bool read_virtual(uint64_t address, std::span<uint8_t> data) const;

        template <typename T>
        bool try_read_virtual(const uint64_t address, T& value) const
        {
            return this->read_virtual(address, std::span{reinterpret_cast<uint8_t*>(&value), sizeof(value)});
        }

        std::u16string read_string(uint64_t address, size_t max_length = 0x1000) const;
        uint64_t write_string(std::u16string_view text, uefi::memory_type type = uefi::boot_services_data);

        // Services
        std::vector<service> services{};
        std::map<uint64_t, size_t> service_at{};

        // The code the services are called at. That of the runtime services is there as long as they are.
        struct stub_area
        {
            uint64_t begin{};
            uint64_t next{};
            uint64_t end{};
        };

        stub_area boot_stubs{};
        stub_area runtime_stubs{};
        uint64_t return_stub{};
        std::vector<std::string> calls{};

        // How often each service was called from each place, so that a loop of calls does not fill the log.
        std::map<std::pair<uint64_t, uint64_t>, uint64_t> call_counts{};

        stub_area make_stubs(uefi::memory_type type, uint64_t pages);
        uint64_t add_service(std::string name, handler function, bool runtime = false);
        instruction_hook_continuation dispatch();

        void fill_table(
            uint64_t table,
            uint64_t first_slot,
            std::string_view table_name,
            std::span<const std::string_view> names,
            const std::map<std::string_view, handler>& handlers
        );

        // Calls into the program
        std::vector<frame> frames{};

        frame keep_registers() const;
        void give_back_registers(const frame& kept);
        void call_guest(uint64_t function, std::span<const uint64_t> arguments, steps then, uint64_t image = 0);

        // The calls from one on never come back, nor does the work of the firmware that waits for one of them.
        void abandon_calls(size_t first);
        void go_on(steps then, uint64_t returned = 0);
        void take(const answer& step, const steps& then, uint64_t returned);
        void take(const notified& step, steps then, uint64_t returned);
        void take(const time_to_pass& step, steps then, uint64_t returned);
        void take(const wait& step, steps then, uint64_t returned);
        void take(const event_asked& step, const steps& then, uint64_t returned);
        void take(const exit_announced& step, steps then, uint64_t returned);
        void take(const exit_told& step, const steps& then, uint64_t returned);
        void take(reset_asked step, steps then, uint64_t returned);
        void take(const addresses_converted& step, const steps& then, uint64_t returned);
        void take(const image_over& step, steps then, uint64_t returned);
        void take(const started_image_over& step, const steps& then, uint64_t returned);
        void take(const boot_announced& step, const steps& then, uint64_t returned);
        void take(const option_over& step, const steps& then, uint64_t returned);
        bool is_over(const image& ended, uint64_t returned) const;
        void take(const unload_answered& step, const steps& then, uint64_t returned);
        static void take(const own_work& step, const steps& then, uint64_t returned);

        // What the firmware was at where the run was stopped while the program waited for an event.
        steps interrupted{};

        // After a call into the program: the service that made it goes on behind its trap with this result.
        void finish_service(uefi::status result);

        // Tables
        uint64_t system_table{};
        uint64_t boot_services{};
        uint64_t runtime_services{};
        uint64_t configuration_tables{};
        uint64_t configuration_table_count{};

        // Where the root pointer of the ACPI tables is.
        uint64_t platform_tables{};

        // The CRC-32 of a stretch of memory.
        uint32_t checksum(uint64_t address, uint64_t size) const;
        void update_crc(uint64_t table);
        void build_tables();

        // Address 0 takes the table out. False where the machine has no memory left for one table more.
        bool set_configuration_table(const uefi::guid& id, uint64_t address);

        // The address of a table, or 0.
        uint64_t configuration_table(const uefi::guid& id) const;
        bool has_configuration_table(const uefi::guid& id) const;
        void build_platform_tables();

        // What CPUID answers on the machine's processor. The instruction is run at `scratch`.
        struct processor_answer
        {
            uint32_t eax{};
            uint32_t ebx{};
            uint32_t ecx{};
            uint32_t edx{};
        };

        // The table of the picture that is on the display, or 0 when there is none, or when it is no longer whole.
        uint64_t logo_table{};
        uint64_t logo_fingerprint{};
        uint64_t boot_times{};

        // The machine's time at this start.
        uint64_t first_moment{};

        void add_firmware_table(std::vector<uint8_t> bytes, uint64_t place);
        void build_performance_table();
        void note_boot_time(uint64_t field);
        void show_logo();
        void forget_logo();

        processor_answer ask_processor(uint64_t scratch, uint32_t leaf, uint32_t subleaf);
        void build_machine_description();

        // The tables a program adds. The root tables have room for them where they stand.
        void build_table_protocol();

        // The addresses the two root tables name, those the program added last.
        std::vector<uint64_t> read_root_tables() const;
        void write_root_tables(const std::vector<uint64_t>& described);

        // The interrupt hardware
        struct local_apic
        {
            uint32_t id{};

            // The lower half of the task priority, and the upper one it was written with.
            uint32_t task_priority_low{};
            uint32_t task_priority_class{};
            uint32_t logical_destination{};
            uint32_t destination_format{0xFFFFFFFF};
            uint32_t spurious{0xFF};
            uint32_t command_low{};
            uint32_t command_high{};

            uint32_t lvt_timer{0x10000};
            uint32_t lvt_thermal{0x10000};
            uint32_t lvt_performance{0x10000};
            uint32_t lvt_lint0{0x10000};
            uint32_t lvt_lint1{0x10000};
            uint32_t lvt_error{0x10000};
            uint32_t lvt_machine_check{0x10000};

            uint32_t initial_count{};
            uint32_t divide{};
            uint64_t timer_started{};
            bool timer_armed{};

            // The time stamp at which the timer fires in its deadline mode, or 0.
            uint64_t deadline{};
            std::bitset<256> requested{};
            std::bitset<256> in_service{};

            // The vectors that came from a level the last time.
            std::bitset<256> level_triggered{};

            // The errors since the error status register was written, and what that made visible.
            uint32_t noted_errors{};
            uint32_t error_status{};

            // The I/O APIC has sent an interrupt whose vector is the old interrupt controllers' to say.
            bool external_requested{};

            uint64_t timer_period() const;
            uint32_t current_count(uint64_t now) const;
            bool is_enabled() const;

            // The entry of the local vector table at an offset, with the bits of it that can be written.
            std::pair<uint32_t*, uint32_t> local_vector_at(uint64_t offset);
        };

        struct io_apic_state
        {
            uint32_t selected{};
            uint32_t id{uefi::io_apic::the_id};
            std::array<uint64_t, uefi::io_apic::lines> redirection{};
        };

        struct event_timer
        {
            struct comparator_state
            {
                uint64_t configuration{};
                uint64_t comparator{~uint64_t{0}};
                uint64_t period{};

                // The counter has come to the comparator since it was written.
                bool passed{true};
            };

            uint64_t configuration{};
            uint64_t interrupt_status{};
            uint64_t counter_base{};
            uint64_t counted_from{};
            std::array<comparator_state, uefi::hpet::timers> timers{};

            uint64_t counter(uint64_t now) const;

            // The next match of a comparator from where the counter stands: the counter has to come to the value.
            static void rearm(comparator_state& comparator, uint64_t counter);
        };

        struct power_management
        {
            uint16_t status{};
            uint16_t enable{};
            uint16_t control{};

            // How often the highest bit of the timer's counter had changed when it was last looked at.
            std::optional<uint64_t> timer_turns{};
        };

        // A function of a device on the PCI bus: its configuration space, and the bits of it a write changes.
        struct pci_function
        {
            uint8_t device{};
            uint8_t function{};
            std::string_view name{};
            std::array<uint8_t, uefi::pci::configuration_size> space{};
            std::array<uint8_t, uefi::pci::configuration_size> writable{};

            // Where the two capabilities are that change what the function does, or 0.
            uint8_t power_management{};
            uint8_t messages{};

            // What a message has gone out for and is there still.
            uint32_t reported{};

            uint16_t command() const;
            bool is_on() const;
            bool masters_bus() const;
            bool sends_messages() const;
        };

        // A keyboard on the controller's first port: what it has to say, and how it is set up.
        struct keyboard_device
        {
            std::deque<uint8_t> bytes{};
            bool scanning{true};
            uint8_t code_set{2};
            uint8_t lights{};

            // The delay and the rate of a held key, as the command for them has them: half a second and 10.9 a second.
            uint8_t rate{0x2B};

            // The command that waits for its argument, or 0.
            uint8_t expects{};

            // The key that is held and repeats, and when it does so next, in the machine's time.
            std::optional<size_t> held{};
            uint64_t repeats_at{};
        };

        // A mouse on the second port.
        struct mouse_device
        {
            std::deque<uint8_t> bytes{};
            bool reporting{};
            bool remote{};
            bool wraps{};
            bool scales{};
            uint8_t identity{uefi::input::plain_mouse};
            uint8_t rate{100};
            uint8_t resolution{2};
            uint8_t buttons{};
            uint8_t expects{};
            std::array<uint8_t, 3> last_rates{};

            // What it was moved and turned by and has not reported yet.
            int32_t right{};
            int32_t up{};
            int32_t turned{};
        };

        struct keyboard_controller
        {
            uint8_t configuration{
                uefi::input::keyboard_interrupts | uefi::input::mouse_interrupts | uefi::input::passed_self_test
                    | uefi::input::translation,
            };

            // The byte that waits to be read, and whose it is.
            std::optional<uint8_t> output{};
            bool output_is_mouse{};
            uint8_t last_output{};
            bool command_written{};

            // The command that waits for its argument, or 0.
            uint8_t expects{};

            // The keyboard said that a key was let go, and the code of the key is to come.
            bool release_seen{};
            keyboard_device keyboard{};
            mouse_device mouse{};
            std::set<uint8_t> unknown_commands{};
        };

        // Half of a stroke of the keyboard or the mouse that is due at a time of the machine.
        struct timed_input
        {
            enum class kind : uint8_t
            {
                key,
                button,
                move,
                wheel,
                power,
            };

            uint64_t time{};
            kind what{};

            // The key's place in the table of keys, or the button's bit.
            size_t which{};
            bool down{};
            int32_t x{};
            int32_t y{};
        };

        // What the firmware's own keyboard driver has made of the keyboard's codes while the boot services are there.
        struct console_keyboard
        {
            std::deque<uefi::text_input_ex::key_data> keys{};
            bool extended{};
            bool released{};

            // The keys of the shift state that are down, the locks, and whether they count as keys themselves.
            uint32_t shifts{};
            uint8_t locks{};
            bool exposes_shifts{};

            uefi::text_input_ex::key_data state() const;
        };

        // The mouse as the firmware's driver knows it, which leaves it alone until a program asks for a pointer.
        struct console_mouse
        {
            bool in_use{};

            // The bytes of a report that is not complete yet.
            std::vector<uint8_t> report{};
            uefi::simple_pointer::pointer_state state{};
            bool changed{};
        };

        local_apic apic{};
        io_apic_state io_apic{};
        keyboard_controller input{};
        std::deque<timed_input> timed_inputs{};
        size_t next_input{};
        size_t next_input_by_time{};

        // The inputs that have begun before their time because the machine had nothing else to wait for: a run that
        // goes on from a state does them not again. And in a state those whose time has come and that wait for the end
        // of a stretch.
        std::vector<uefi_input> begun_early{};
        std::vector<uefi_input> late_inputs{};
        bool waits_for_input{};
        console_keyboard console_keys{};
        console_mouse console_pointer{};
        power_management power{};

        // The lines of the I/O APIC that a device holds, for as long as it wants the processor.
        std::bitset<uefi::io_apic::lines> held_lines{};
        std::vector<pci_function> pci_functions{};
        uint32_t pci_address{};
        uint8_t reset_control{};
        std::set<std::filesystem::path> unreadable_files{};

        // The functions the bus was asked for and does not have, by device and function, and 0x100 for any other bus.
        std::set<uint32_t> missed_pci_functions{};

        // With the disk the firmware serves on its first port; and what the log knows of the use of that disk through
        // it.
        storage_controller* storage{};
        uint64_t disk_writes{};

        // By the port of the drive and the command.
        std::set<std::pair<size_t, uint8_t>> unknown_disk_commands{};

        // Where the memory of devices begins: behind the machine's own, a power of two below 4 GiB. The display's
        // frame buffer is first there, and what the bus hands its devices begins behind that.
        uint64_t device_memory_base{};
        uint64_t pci_memory_base{};
        event_timer event_timer_block{};

        // The lower half of a register of the event timer that was written last, where that was and by which
        // instruction, and the timer before it: the upper half by the same instruction makes one write of both.
        struct half_write
        {
            uint64_t offset{};
            uint64_t from{};
            uint32_t value{};
            event_timer before{};
        };

        std::optional<half_write> event_timer_half{};

        void write_event_timer_part(uint64_t offset, uint32_t value);

        // The processor ran a HLT and has not been woken since; a non-maskable interrupt came meanwhile; and so many
        // events of devices did that were none for the processor.
        bool halted{};
        bool non_maskable_came{};
        uint64_t vain_events{};

        bool halt_is_over();

        // By vector: the exceptions, and the INT n instructions, that went to a handler; and by the gate they name
        // the faults at a gate of the interrupt table.
        std::array<uint64_t, 256> handled_exceptions{};
        std::array<uint64_t, 256> handled_software_interrupts{};
        std::array<uint64_t, 256> gate_faults{};
        std::array<uint64_t, 256> interrupts_taken{};

        // The exception that came last, and how often in a row it came at the same place for the same address.
        struct repeated_fault
        {
            int vector{};
            uint64_t from{};
            uint64_t address{};
            uint64_t count{};
        };

        repeated_fault last_fault{};

        void note_fault(int vector, uint64_t from, std::optional<uint32_t> error_code);

        std::set<uint64_t> seen_registers{};

        void build_devices();

        // How often each register of a device was read and written, so that a loop does not fill the log. A loop looks
        // for its register each time: the names are compared last.
        std::map<std::tuple<uint64_t, bool, std::string_view>, uint64_t> device_accesses{};

        void note_device_access(std::string_view device, uint64_t offset, bool write, uint64_t value);
        uint32_t read_local_apic(uint64_t offset);
        void write_local_apic(uint64_t offset, uint32_t value);
        void send_interrupt_command(uint32_t value);
        void end_interrupt();

        // The local APIC is asked for a vector. False when it is switched off and takes none.
        bool request_interrupt(uint32_t vector, bool level = false);
        void note_apic_error(uint32_t error);

        // The I/O APIC hears that the interrupts of a vector are over.
        void end_level_interrupts(uint32_t vector);
        void raise_non_maskable_interrupt();

        // A device or an entry of the interrupt hardware is set up to raise one.
        bool awaits_non_maskable_interrupt() const;
        uint32_t read_io_apic(uint64_t offset) const;
        void write_io_apic(uint64_t offset, uint32_t value);
        uint64_t read_event_timer(uint64_t offset);
        void write_event_timer(uint64_t offset, uint64_t value);

        // What the counter of the event timer has come to meanwhile becomes interrupts and status bits.
        void service_event_timer(uint64_t now);
        void raise_interrupt_line(uint32_t line);

        // An interrupt that is for this processor, by its way of delivery.
        void take_interrupt(uint32_t mode, uint32_t vector, bool level);

        // Whether a message of the interrupt hardware is for this processor.
        bool reaches_processor(uint32_t destination, bool logical) const;

        // The registers of a device in memory: where they answer, and by whom. A place that nobody took before may be
        // one a program looked for a device at in vain.
        using register_read = std::function<void(uint64_t offset, void* data, size_t length)>;
        using register_write = std::function<void(uint64_t offset, const void* data, size_t length)>;

        std::map<uint64_t, uint64_t> register_ranges{};
        std::map<uint64_t, uint64_t> unanswered{};

        void map_registers(uint64_t address, uint64_t size, register_read read, register_write write);
        void unmap_registers(uint64_t address);

        // What answered with every bit set, for nobody was there, is somebody's from now on.
        void take_back_unanswered(uint64_t address, uint64_t size);

        // The address and the size, unless the adapter is turned off.
        std::optional<std::pair<uint64_t, uint64_t>> display_memory_on_bus() const;

        // Has an address behind the memory answer as one no device claims.
        bool leave_unanswered(uint64_t address);
        void map_unanswered(uint64_t address, uint64_t size);

        // The ports of the machine. One no device answers reads as every bit set, and a write to it is lost.
        std::set<uint32_t> seen_ports{};

        // The devices that keep to a file of their own, and by their first port the ranges of ports they answer at.
        std::vector<std::unique_ptr<uefi_device>> devices{};
        std::map<uint16_t, std::pair<uint16_t, uefi_device*>> device_ports{};

        void add_devices();

        // What the settings leave out of the network they ask for.
        void settle_network();

        // The path of the image among the files of the network that the machine starts from, or nothing where it does
        // not.
        std::string image_on_network() const;
        void add_device(std::unique_ptr<uefi_device> device);

        // The devices of the PC's old bus, and those of them the firmware itself has to do with.
        uefi_interrupt_controllers* legacy_controllers{};
        uefi_interval_timer* interval_timer{};
        uefi_clock* real_time_clock{};
        uefi_serial_port* serial_port{};

        uefi_legacy_bus connect_to_legacy_bus();
        void add_legacy_devices();

        // The TPM, where the machine has one: from what it has kept over a reset, from its file, or as a new one.
        uefi_tpm_device* tpm{};

        void add_tpm(std::span<const uint8_t> kept);
        void map_tpm();

        // The measured boot: a digest for each bank of PCRs that is active, and what gets there.
        using digest_maker = std::function<std::vector<uint8_t>(uint16_t algorithm)>;
        using measured_digests = std::vector<std::pair<uint16_t, std::vector<uint8_t>>>;

        uefi::measured_boot measurements{};

        void reserve_measurement_logs();
        void begin_measured_boot();
        void start_tpm();
        void shut_tpm_down();
        uint32_t allocate_banks(uint32_t banks);

        // As EFI_TCG2_PROTOCOL has them, a bit each.
        uint32_t active_banks() const;
        void begin_measurement_logs();
        bool add_to_log(uefi::measurement_log& target, uefi::bytes event);
        measured_digests digests_of(const digest_maker& make) const;

        // The digests that signatures of an image have, or nothing where the file is none.
        std::optional<measured_digests> digests_of_image(uefi::bytes file) const;
        bool extend_pcr(uint32_t pcr, const measured_digests& digests);

        // False where the log has no room for the event.
        bool log_measurement(uint32_t pcr, uint32_t type, const measured_digests& digests, uefi::bytes event);
        void measure(uint32_t pcr, uint32_t type, const measured_digests& digests, uefi::bytes event);

        // What is measured is the event itself.
        void measure_event(uint32_t pcr, uint32_t type, uefi::bytes event);
        void measure_variable(uint32_t pcr, uint32_t type, const variable_key& key);
        void measure_action(uint32_t pcr, std::string_view action);
        void measure_separator(uint32_t pcr);
        void measure_firmware();
        void measure_secure_boot();
        void measure_change_of(const variable_key& key);
        void measure_authority(uefi::bytes signature);
        void measure_boot_attempt();
        void measure_machine_description();
        void measure_boot_options();
        void measure_partition_table(uint64_t device);
        void measure_image(std::span<const std::byte> data, uint64_t handle, uint64_t device);
        void build_tcg2_protocol();

        // The firmware's driver of the serial port.
        struct serial_driver
        {
            // The mode of the protocol, and the node of the device path that has the attributes too.
            uint64_t mode{};
            uint64_t node{};
            bool software_loopback{};
            bool flow_control{};
            std::deque<uint8_t> looped{};
        };

        serial_driver port_driver{};

        void build_serial_port();
        void register_serial_port_services(std::map<std::string_view, handler>& handlers);
        void set_up_serial_port(const uefi::serial_io::mode_data& mode);
        uint8_t read_serial_port(uint16_t offset);
        void write_serial_port(uint16_t offset, uint8_t value);

        // The register once it has one of the bits, or as it is when the time is over.
        uint8_t await_serial_port(uint16_t offset, uint8_t bits, uint64_t longest);
        uefi::status send_to_serial_port(std::span<const uint8_t> bytes, size_t& sent);
        uefi::status receive_from_serial_port(std::span<uint8_t> bytes, size_t& received);

        // The console's terminal at the other end of the serial port, for a machine that has one.
        struct serial_terminal
        {
            // What has come of a key that is not whole yet, and when the last byte came.
            std::string bytes{};
            uint64_t last_at{};
        };

        serial_terminal terminal{};
        uint64_t terminal_handle{};

        void build_terminal(uint64_t extended_in);
        void show_on_terminal(std::string_view bytes);
        void clear_terminal();
        void color_terminal(uint32_t attribute);
        void move_on_terminal(uint64_t column, uint64_t row);

        // A key can still come from there.
        bool terminal_can_type() const;
        void read_terminal_keys();
        std::optional<uint64_t> next_terminal_event() const;

        // A line of the old bus, numbered as its devices number it. The others have the numbers of the I/O APIC's
        // lines.
        void hold_legacy_line(uint32_t line, bool held);
        bool legacy_line_is_heard(uint32_t line) const;

        // The interval timer puts its ticks off while no interrupt controller lets them through. Here it makes up for
        // them.
        void settle_unheard_lines();
        void hold_line_of_legacy_controllers(uint32_t line, bool held);
        void pulse_line_of_legacy_controllers(uint32_t line);

        // The old interrupt controllers ask for the processor, or do so no longer.
        void on_legacy_request(bool asks);

        // The interrupt pins of the PCI functions: the line of the I/O APIC a function's pin is, whether one of them
        // holds a line of the old controllers, and their ways there as the registers of the bridge to the old devices
        // have them now.
        void build_pin_routes();
        uint32_t line_of_pin(const pci_function& function) const;
        bool is_held_by_pin(uint32_t legacy_line);
        void lead_pins_to_legacy_controllers();

        // What the namespace says of them: the method that is told which controllers the system uses, and the bus's own
        // objects.
        struct pin_description
        {
            uefi::aml::code at_the_root{};
            uefi::aml::code on_the_bus{};
        };

        pin_description describe_pins() const;

        // The interrupt that waits is one the processor asks the old interrupt controllers for the vector of.
        bool external_interrupt_waits() const;

        // How urgent the interrupt is that waits for the processor, as the backend takes it.
        int waiting_priority() const;

        // The event timer has the lines of the interval timer and of the clock.
        bool event_timer_replaces_legacy() const;
        void route_timer_lines();
        std::optional<uint32_t> event_timer_line(size_t index) const;

        // The lines the event timer holds because a timer that interrupts by a level has its status bit set.
        std::bitset<uefi::io_apic::lines> event_timer_levels() const;
        void settle_event_timer_lines(const std::bitset<uefi::io_apic::lines>& before);

        // The devices of these that are functions of the PCI bus, and where the windows of each answer now.
        struct pci_device
        {
            uefi_device* device{};
            uefi_device::pci_identity identity{};
            std::vector<std::optional<uint64_t>> windows{};

            // What it has to report, a bit for each.
            uint32_t reasons{};
        };

        std::vector<pci_device> pci_devices{};
        std::set<std::string> names_of_functions{};
        bool pci_placement_is_stale{};

        void add_pci_device(uefi_device& device, uefi_device::pci_identity identity);

        // The connection to the machine for a device that is to be the function there.
        pci_connection connect_pci_device(uint8_t device, uint8_t function);
        pci_function* find_pci_function(uint8_t device, uint8_t function);

        // The memory the bus has for the windows of its devices, from the first to the last byte: in front of the
        // configuration space and behind it.
        std::array<std::pair<uint64_t, uint64_t>, 2> memory_of_bus() const;
        bool is_window_of_bus(uint64_t base, uint64_t size) const;
        void place_pci_windows();
        void map_pci_window(pci_device& device, size_t window, std::optional<uint64_t> address);
        void update_pci_interrupts();

        // The device whose ports a program put there, with the number of its window and the place in it.
        std::tuple<uefi_device*, size_t, uint32_t> pci_window_at(uint16_t port) const;
        void place_registers();

        // Whatever a program can move is at no address, and so is what it found nothing at.
        void forget_places();

        pci_function& add_pci_function(
            std::string_view name,
            const uefi_device::pci_identity& identity,
            uint8_t header
        );

        // The device at a port, if there is one, and the port's place in the device's range.
        std::pair<uefi_device*, uint16_t> device_at(uint16_t port) const;
        uint32_t read_port(uint16_t port, size_t size);
        void write_port(uint16_t port, size_t size, uint32_t value);
        std::optional<uint8_t> read_power_register(uint16_t offset, uint64_t now) const;
        void write_power_register(uint16_t offset, uint8_t value);
        uint8_t read_input_port(uint16_t port);
        void write_input_port(uint16_t port, uint8_t value);
        void command_keyboard(uint8_t value);
        void command_mouse(uint8_t value);

        // The next byte of a device goes to where the program reads it, if nothing waits there, and the device's
        // line says so.
        void pass_input_on();
        void press_key(size_t key, bool down, bool repeated = false);
        void move_mouse(int32_t right, int32_t down);
        void press_mouse_button(uint8_t button, bool down);
        void turn_wheel(int32_t notches);

        // The mouse says what it was moved by, if it reports and little of what it said still waits; with a button
        // changed it says so in any case.
        void report_mouse(bool button_changed);

        // An input becomes the strokes it is made of, each at its time.
        void schedule_input(const uefi_input& action);
        void start_due_inputs();

        // Those that are still to come although their time is over.
        std::vector<uefi_input> inputs_that_are_late() const;

        // The inputs by the number of instructions come first, each kind in its order.
        void sort_inputs();

        // The inputs of a machine that goes on from a state: the late ones, and of those it is given what lies behind
        // the state.
        void leave_out_past_inputs();
        std::span<const uefi_input> inputs_by_count() const;
        std::span<const uefi_input> inputs_by_time() const;

        // The next input that is not yet due begins now. False when none is left.
        bool start_next_input();
        void service_input(uint64_t now);

        // The next stroke of an input that has begun or of a key that repeats, the time of the next input that has one,
        // and the sooner of the two.
        std::optional<uint64_t> next_stroke() const;
        std::optional<uint64_t> next_timed_input() const;
        std::optional<uint64_t> next_input_event() const;

        // The firmware's driver takes what the keyboard has sent and makes keys for the console of it.
        void read_console_keys();

        // A key is the console's next one, and is told to the functions that wait for it.
        void take_key(const uefi::text_input_ex::key_data& key);
        void take_mouse_byte(uint8_t byte);
        void start_pointer();

        // Whether a key waits for a reader that does not know of keys that are only shift, Ctrl and the like.
        void signal_keys();
        void lock_keys(uint8_t locks);

        // The machine waits for what only a key or a movement can end: the next input begins at once, or a person
        // at the host is given a moment. False when neither can come.
        bool await_input();

        // What the timer has counted becomes its event, and the events that are enabled ACPI's interrupt.
        void settle_power_events(uint64_t now);
        void press_power_button();

        // A line a device holds is a level: its vector is sent once, and again after the handler's end of
        // interrupt if the device still holds the line.
        void set_interrupt_level(uint32_t line, bool held);
        void change_interrupt_level(uint32_t line, bool held);
        void deliver_levels();
        void build_pci_bus();
        static void add_capability(pci_function& function, uint8_t place, uint8_t kind);
        static void add_power_management(pci_function& function, uint8_t place);
        static void add_messages(pci_function& function, uint8_t place);
        void report_of_function(pci_function& function, uint32_t reasons, uint32_t line);
        void take_message(uint32_t address, uint32_t data);

        // What the two ways to the configuration space have in common: a place in it as the memory has it, and what is
        // written there, if anything is.
        pci_function* pci_function_at(uint64_t address);
        uint64_t access_configuration(uint64_t address, size_t size, std::optional<uint64_t> written);
        void write_configuration(pci_function& function, size_t offset, size_t size, uint64_t value);
        void note_configuration_access(uint64_t address, bool write, uint64_t value);

        // The place the address port names, if it names one.
        std::optional<uint64_t> addressed_configuration() const;

        // The database of the human interface: lists of packages, of which those of strings are taken apart.
        struct hii_block
        {
            enum class kind : uint8_t
            {
                text,
                // The string of another number once more.
                duplicate,
                // So many numbers without a string.
                skip,
                other,
            };

            kind what{};
            uint8_t font{};
            uint16_t number{};
            std::u16string text{};
            std::vector<uint8_t> bytes{};
        };

        struct hii_package
        {
            uint8_t type{};

            // The whole package, or what is in front of its strings.
            std::vector<uint8_t> bytes{};
            std::string language{};
            std::vector<hii_block> blocks{};
        };

        struct hii_list
        {
            uefi::guid id{};
            uint64_t driver{};
            std::vector<hii_package> packages{};
        };

        struct hii_registration
        {
            uint8_t type{};
            std::optional<uefi::guid> id{};
            uint64_t function{};
            uint64_t what{};
        };

        std::map<uint64_t, hii_list> hii_lists{};
        std::map<uint64_t, hii_registration> hii_registrations{};
        std::optional<uefi::guid> hii_layout{};

        std::optional<hii_list> read_package_list(uint64_t address);
        static std::vector<uint8_t> write_package_list(const hii_list& list);
        guest_task<uefi::status> announce_package(uint64_t list, hii_package entry, uint64_t what);
        guest_task<uefi::status> announce_packages(uint64_t list, std::vector<hii_package> packages, uint64_t what);
        guest_task<uefi::status> remove_package_list(uint64_t handle);
        guest_task<uefi::status> update_package_list(uint64_t handle, std::vector<hii_package> added);

        guest_task<uefi::status> export_package_lists(
            std::vector<uint64_t> wanted,
            uint64_t size_place,
            uint64_t buffer
        );

        void build_package_database();
        void build_strings(uint64_t& handle);

        // The address of the list of packages an image brings along among its resources, or 0.
        uint64_t find_image_packages(uint64_t base, uint64_t size, uint32_t resources);

        // The bus as drivers reach it: the device and the function behind each protocol, and the pages they took for a
        // device to read and write.
        enum class bus_space : uint8_t
        {
            memory,
            ports,
            configuration,
        };

        std::map<uint64_t, std::pair<uint8_t, uint8_t>> pci_protocols{};
        std::map<uint64_t, uint64_t> bus_buffers{};

        uint64_t access_bus(bus_space space, uint64_t address, uint64_t size, std::optional<uint64_t> written = {});

        uefi::status move_on_bus(
            bus_space space,
            uint32_t width,
            uint64_t address,
            uint64_t count,
            uint64_t buffer,
            bool writes
        );

        uefi::status poll_bus(call& c, bus_space space, uint64_t address, size_t first_argument);
        uefi::status copy_on_bus(uint32_t width, uint64_t to, uint64_t from, uint64_t count);
        void add_bus_memory_services(std::map<std::string_view, handler>& handlers, uint32_t operations);

        // The path of a function, and of what is behind it: nodes that are put together already.
        uint64_t add_bus_path(
            std::optional<std::pair<uint8_t, uint8_t>> function,
            std::span<const uint8_t> behind = {}
        );

        pci_function* function_of(uint64_t protocol);
        void build_root_bridge();
        void build_pci_protocols();

        // The firmware's driver of the network card (uefi_simple_network.cpp): where its protocol, the protocol's mode
        // and event and the card's rings are, the place of the driver in each ring, and what the card told that nobody
        // asked for yet.
        struct network_driver
        {
            uint64_t protocol{};
            uint64_t mode{};
            uint64_t packet_event{};

            // None while the interface is not initialized.
            uint64_t memory{};
            uint32_t next_received{};
            uint32_t next_sent{};
            uint32_t next_recycled{};
            uint32_t interrupts{};
            uefi::simple_network::statistics statistics{};
        };

        network_driver packet_driver{};

        // The card, if there is one and its registers answer in memory.
        uefi_device* driven_card() const;
        uint32_t read_card(uint32_t offset) const;
        void write_card(uint32_t offset, uint32_t value) const;
        void collect_card_counters();
        void start_card();
        void filter_received();
        void stop_network();

        // The descriptor of the next packet that is for the program; what the card let in for nothing goes back to it.
        std::optional<uint64_t> find_packet();
        void return_packet();
        void look_for_packets();

        // When the card does something next, for a program that waits for a packet.
        std::optional<uint64_t> next_packet_event(std::span<const awaited> waited) const;
        uefi::status send_packet(const call& c);
        uefi::status receive_packet(const call& c);

        // GetStatus: whether there was anything to tell.
        bool look_at_card(uint64_t interrupts_place, uint64_t buffer_place);
        uefi::status set_receive_filters(const call& c);
        uefi::status tell_statistics(const call& c);
        void change_network_mode(const std::function<void(uefi::simple_network::mode_data&)>& change);
        uefi::status start_interface();
        uefi::status stop_interface();
        uefi::status initialize_interface();
        void shut_interface();

        // Frames of the firmware's own protocols go through the same rings, out of buffers that no program gets to see.
        // False where the ring is full.
        void hand_to_card(uint64_t buffer, uint64_t size);
        void take_back_own_buffers();
        bool send_own_frame(std::span<const uint8_t> frame);
        std::optional<std::vector<uint8_t>> take_own_frame();

        // The card's address for the packets to a group (RFC 1112, 6.4, and RFC 2464, 7), or nothing where that is
        // none.
        std::optional<uefi::simple_network::hardware_address> card_of_group(bool ipv6, uint64_t place) const;
        void build_network();

        // The machine's own side of the network, which the firmware's protocols above the card share, and the frames of
        // it that wait for room in the ring (uefi_own_network.cpp). `opened` says what of the interface the firmware
        // brought up itself.
        struct own_interface
        {
            // PXE and the children of the service bindings that have it open.
            uint32_t users{};
            bool started{};
            bool initialized{};
        };

        uefi::ip_stack network_stack{
            [this](const std::vector<uint8_t>& frame) { this->frames_to_send.push_back(frame); },
        };

        std::deque<std::vector<uint8_t>> frames_to_send{};
        own_interface opened_interface{};

        uefi::status open_own_network();
        void close_own_network();
        void service_own_network();

        // Lets time pass without a function of the program in between; false where one is due first, or the run is to
        // stop.
        bool pass_time_alone(uint64_t until);

        struct time_passed;

        // Goes on once something holds or the time is over, and says whether it does.
        guest_task<bool> wait_on_network(std::function<bool()> holds, uint64_t until);

        // The protocol programs start from the network by, and by which the firmware does (uefi_pxe.cpp): where it,
        // what it tells of itself and a packet for the program's callback are.
        struct base_code_driver
        {
            uint64_t handle{};
            uint64_t protocol{};
            uint64_t mode{};
            uint64_t loader{};
            uint64_t shown_packet{};
        };

        struct file_request
        {
            uint32_t server{};
            std::string name{};
            uint32_t block_size{};

            // Only how long it is.
            bool asks_size{};

            // Where it goes, if anywhere, and what there is room for.
            uint64_t buffer{};
            uint64_t room{};
        };

        struct file_answer
        {
            uefi::status status{};
            uint64_t size{};
        };

        struct file_transfer;

        base_code_driver base_code{};

        template <typename T>
        void set_base_code_mode(uint64_t field, const T& value);

        uefi::status start_base_code(bool ipv6);
        void stop_base_code();
        void note_neighbours();
        void note_icmp_error(std::span<const uint8_t> message);
        void filter_station_only();
        guest_task<bool> show_packet(uint64_t function, bool received, std::vector<uint8_t> packet);
        guest_task<uefi::status> get_station_address();
        guest_task<file_answer> get_file(file_request wanted);
        void take_file_message(file_transfer& under_way, std::span<const uint8_t> message);
        guest_task<uefi::status> transfer_file(file_request wanted, uint64_t size_place);
        guest_task<uefi::status> write_datagram(uefi::ip_stack::datagram message);

        struct datagram_wish;

        guest_task<uefi::status> read_datagram(datagram_wish wanted);
        guest_task<uefi::status> resolve_address(uint32_t address, uint64_t result);
        guest_task<uefi::status> load_from_network(uint64_t size_place, uint64_t buffer);
        uefi::status set_ip_filter(const call& c);
        uefi::status set_base_code_parameters(const call& c);
        uefi::status set_station(const call& c);
        uefi::status set_packets(const call& c);

        // `behind` are the nodes of the card's path behind its place on the bus.
        void build_base_code(std::vector<uint8_t> behind);

        // The protocols between SimpleNetwork and the programs (uefi_network_children.cpp). A service binding on the
        // card's handle makes a child, a handle with a protocol of its own; what a child is asked for is under way
        // until its token says how it ended.
        enum class child_kind : uint8_t
        {
            udp,
            tcp,
            dns,
            http,
            managed,
        };

        struct network_token
        {
            enum class work : uint8_t
            {
                send,
                receive,
                connect,
                accept,
                close,
                ask,
            };

            uint64_t place{};
            work what{};

            // When it is given up, or 0 for never.
            uint64_t until{};

            // How much of a connection's bytes the other side has to have, or the question for a name.
            uint64_t goal{};
        };

        struct kept_datagram
        {
            uefi::ip_stack::datagram message{};

            // When it is thrown away, or 0 for never.
            uint64_t until{};
        };

        // What a program and a server say to each other.
        struct web_exchange
        {
            enum class step : uint8_t
            {
                nothing,
                looks_for_server,
                connects,
                talks,
            };

            step at{};
            std::string server{};
            uint16_t port{};
            uint32_t question{};
            std::vector<uint8_t> unsent{};
            bool asks_head_only{};

            // What came of the answer that is under way, and what is known of its body.
            std::vector<uint8_t> came{};
            bool in_body{};
            uint64_t left{};
        };

        struct network_child
        {
            child_kind kind{};
            uint64_t handle{};
            bool configured{};
            uefi::ip4::udp_config udp{};
            uefi::ip4::tcp_config tcp{};
            uefi::ip4::tcp_options options{};
            uefi::dns::config dns{};
            std::vector<uint32_t> name_servers{};
            uefi::http::config http{};
            uefi::http::access_point access{};
            uefi::ip4::managed_config managed{};
            std::vector<uefi::hardware_address> groups{};
            uint16_t port{};
            uint32_t connection{};
            uint64_t sent{};
            std::deque<kept_datagram> came{};
            web_exchange web{};
            std::vector<network_token> tokens{};
        };

        // Who wants to hear of a change of the card's settings, by the kind of data.
        struct address_notify
        {
            uint32_t kind{};
            uint64_t event{};

            bool operator==(const address_notify&) const = default;
        };

        // The way the machine comes to its address (Ip4Config2).
        struct address_policy
        {
            uint32_t policy{uefi::ip4_config::policy_dhcp};
            bool asked{};

            // Whether the network is open for the settings themselves.
            bool opened{};
            std::vector<address_notify> notifies{};
        };

        // Each by the address of its protocol.
        std::map<uint64_t, network_child> network_children{};

        // The functions of each kind, which its children share.
        std::array<uint64_t, 5> child_tables{};
        std::array<uint64_t, 5> child_bindings{};
        address_policy addressing{};
        uint64_t address_settings{};
        uint64_t network_handle{};

        // When the network has to be looked after for the children, or 0.
        uint64_t network_due{};

        // The data a child has handed out, by the event that gives it back.
        std::map<uint64_t, uint64_t> data_to_recycle{};

        // The start by HTTP (UEFI 2.10, 24.7): the handle that loads, and the page it was told to load.
        struct web_page_loader
        {
            uint64_t handle{};
            uint64_t protocol{};

            // The nodes of its path behind the card's place on the bus and before those of the network.
            std::vector<uint8_t> behind{};
            std::string page{};
        };

        struct web_answer
        {
            uefi::status status{};
            uint64_t length{};
            std::vector<uint8_t> page{};
        };

        web_page_loader web_loader{};

        uint64_t network_loader() const;
        void build_web_loader();
        void name_web_loader();
        guest_task<uefi::status> find_page_to_load();
        guest_task<web_answer> fetch_page(std::string address, bool head_only);
        guest_task<uefi::status> load_by_http(uint64_t size_place, uint64_t buffer);

        void build_network_children(uint64_t handle);
        void build_udp();
        void build_tcp();
        void build_dns();
        void build_http();
        void build_managed_network();
        void build_address_settings();

        void build_children_of(
            child_kind kind,
            std::string_view name,
            std::span<const std::string_view> names,
            const std::map<std::string_view, handler>& handlers
        );

        uefi::status make_child(child_kind kind, uint64_t handle_place);
        uefi::status remove_child(child_kind kind, uint64_t handle);

        // The child whose protocol a service was called with.
        network_child* child_of(uint64_t protocol, child_kind kind);
        handler for_child(child_kind kind, std::function<uefi::status(network_child&, call&)> function);

        // The same, for a child that has been configured.
        handler for_ready_child(child_kind kind, std::function<uefi::status(network_child&, call&)> function);
        void service_children();
        void hand_out_datagrams();
        void look_after(network_child& child);
        std::optional<uefi::status> look_at(network_child& child, network_token& token);
        void end_token(const network_token& token, uefi::status status);
        static bool has_token(const network_child& child, network_token::work what);

        // Looks after all of them at once, unless what the token stands for is yet to begin.
        uefi::status begin_token(network_child& child, network_token token, bool looks = true);
        uefi::status cancel_tokens(network_child& child, uint64_t place, uefi::status status);
        void settle_child(network_child& child);
        bool recycle(uint64_t event);
        uint64_t event_that_recycles(uint64_t data);
        uefi::status poll_network(call& c);

        // Gives the machine an address for a child: its own, or the one the policy leads to.
        uefi::status take_address(bool by_default, const uefi::ip4::address& station, const uefi::ip4::address& mask);
        void ask_for_address();
        void note_address_change(uefi::ip4_config::data_type type);
        void write_ip_mode(uint64_t place);
        void write_card_mode(uint64_t place);

        // What a child tells of the layers below it, each where there is a place for it.
        void write_lower_modes(uint64_t ip_place, uint64_t managed_place, uint64_t card_place);
        std::vector<uefi::ip4::route> routes() const;
        uefi::status set_router(uint32_t router);

        // Memory of the program's with these bytes, or 0 where there is none left.
        uint64_t hand_out_bytes(std::span<const uint8_t> data);

        // The frames as they come from the card, for the children that share it.
        void hand_out_frame(const std::vector<uint8_t>& frame);
        bool takes_frame(const network_child& child, std::span<const uint8_t> frame) const;
        void open_card_for_children();
        uefi::status configure_managed(network_child& child, uint64_t place);
        uefi::status change_groups(network_child& child, bool joins, uint64_t place);
        uefi::status send_frame_of(network_child& child, uint64_t token);
        std::optional<uefi::status> look_at_managed(network_child& child, const network_token& token);
        uefi::status configure_udp(network_child& child, uint64_t place);
        uefi::status send_from(network_child& child, uint64_t token);
        uefi::status configure_tcp(network_child& child, uint64_t place);
        uefi::status send_by(network_child& child, uint64_t token);
        uefi::status close_connection(network_child& child, uint64_t token);
        std::optional<uefi::status> look_at_sending(const network_child& child, uint64_t goal);
        std::optional<uefi::status> take_bytes(const network_child& child, uint64_t token);
        uefi::ip4::address own_address() const;
        std::optional<std::string> plain_text(uint64_t place, size_t longest) const;
        uefi::status configure_dns(network_child& child, uint64_t place);
        uefi::status configure_http(network_child& child, uint64_t place);
        uefi::status ask_server(network_child& child, uint64_t token);
        uint64_t hand_out_fields(const std::vector<std::pair<std::string, std::string>>& fields);

        // A text of the program's in letters of one byte.
        std::string letters_at(uint64_t place, size_t longest) const;
        uefi::status open_address_settings();
        std::vector<uint8_t> interface_information();
        std::optional<std::vector<uint8_t>> address_setting(uefi::ip4_config::data_type type);
        uefi::status set_address_setting(uefi::ip4_config::data_type type, std::span<const uint8_t> data);
        uefi::status change_route(bool deletes, uint64_t subnet, uint64_t mask, uint64_t gateway);
        std::optional<std::vector<uint8_t>> gather(uint64_t table, uint32_t count, uint32_t length) const;
        std::optional<uefi::status> look_at_udp(network_child& child, network_token& token);
        std::optional<uefi::status> look_at_tcp(network_child& child, network_token& token);
        std::optional<uefi::status> look_at_dns(network_child& child, network_token& token);
        std::optional<uefi::status> look_at_http(network_child& child, network_token& token);
        std::optional<uefi::status> go_on_asking(network_child& child, network_token& token);
        std::optional<uefi::status> read_answer(network_child& child, const network_token& token);

        uint32_t read_pci_port(uint16_t port, size_t size);
        void write_reset_control(uint8_t value);

        // Says once of a file of the host that the disk could not read it, and whether the last read failed by one.
        bool note_unreadable_file(const uefi::virtual_disk& disk);
        void write_pci_port(uint16_t port, size_t size, uint32_t value);
        instruction_hook_continuation read_model_specific_register();
        instruction_hook_continuation write_model_specific_register();

        // When the next timer of a device fires, in the machine's time.
        std::optional<uint64_t> next_device_event() const;
        std::optional<uint64_t> next_event_besides_inputs() const;

        // The next time a device other than the keyboard and the firmware's clock may interrupt the processor.
        std::optional<uint64_t> next_interrupt_event() const;
        bool has_interrupt_for_processor() const;

        // A device counts time, so the time the processor runs is the machine's.
        bool devices_are_awake() const;

        // How many instructions the processor runs before the devices are looked after again.
        void measure_stretch();
        void service_devices();

        // The processor's INTR line says whether an interrupt waits above the one in service; the processor takes
        // it when it can and asks for the vector.
        void update_interrupt_line();
        int acknowledge_interrupt();
        void note_interrupt(int vector);

        // The handler the program's interrupt descriptor table has for a vector, if it has one.
        std::optional<uint64_t> handler_of(uint8_t vector) const;

        // The processor delivers an exception the program has a handler for. False when it has none.
        bool deliver_exception(int raw_interrupt);

        // The processor stands behind a HLT: time passes to the next event of a device, or the run is over.
        void wait_if_halted();

        // Handles and protocols
        // Somebody who has a protocol of a handle open: the image or driver, the controller it does so for, and how
        // often.
        struct protocol_open
        {
            uint64_t handle{};
            uefi::guid protocol{};
            uint64_t agent{};
            uint64_t controller{};
            uint32_t attributes{};
            uint32_t count{1};

            bool is_of(const uint64_t other, const uefi::guid& id) const
            {
                return this->handle == other && this->protocol == id;
            }
        };

        std::vector<protocol_open> opens{};

        void note_open(const protocol_open& wanted);

        // The handle of the firmware's own image: the parent of what it starts itself, and who has a protocol open that
        // HandleProtocol gave out.
        uint64_t own_image{};

        void build_own_image();

        // When a handle was made or got or lost a protocol, by the number of such changes.
        std::map<uint64_t, uint64_t> handle_changes{};
        uint64_t change_count{};

        using protocol_list = std::vector<std::pair<uefi::guid, uint64_t>>;

        // Work that calls the program's functions, and the services that are over once it is.
        struct guest_call;

        std::list<guest_task<uefi::status>> tasks{};

        guest_task<uefi::status> conclude(guest_task<uefi::status> task);
        void run_task(guest_task<uefi::status> task);
        uefi::status run_task(call& c, guest_task<uefi::status> task);
        void end_tasks();

        uefi::status judge_open(const protocol_open& wanted) const;
        guest_task<uefi::status> open_protocol(protocol_open wanted, uint64_t result, std::string caller);
        uefi::status close_protocol(const protocol_open& closed);
        guest_task<bool> stop_drivers(uint64_t handle, uefi::guid protocol);

        // Has the drivers that manage a protocol stopped, and all who only looked at it forgotten. A driver may have
        // taken the protocol away itself meanwhile, which is not found then.
        guest_task<uefi::status> free_protocol(uint64_t handle, uefi::guid protocol, uint64_t interface);
        guest_task<uefi::status> take_protocol_away(uint64_t handle, uefi::guid protocol, uint64_t interface);
        guest_task<uefi::status> take_protocols_away(uint64_t handle, protocol_list wanted);

        guest_task<uefi::status> replace_protocol(
            uint64_t handle,
            uefi::guid protocol,
            uint64_t interface,
            uint64_t replacement
        );

        guest_task<std::vector<uint64_t>> drivers_for(uint64_t controller, std::vector<uint64_t> preferred);

        guest_task<uefi::status> connect_drivers(
            uint64_t controller,
            std::vector<uint64_t> preferred,
            uint64_t remaining_path
        );

        // The controllers that were made of one: by a driver, or by whichever.
        std::vector<uint64_t> children_of(uint64_t controller, std::optional<uint64_t> driver = {}) const;

        guest_task<uefi::status> connect_controller(
            uint64_t controller,
            std::vector<uint64_t> preferred,
            uint64_t remaining_path,
            bool recursive
        );

        guest_task<uefi::status> disconnect_controller(uint64_t controller, uint64_t driver, uint64_t child);

        // The drivers for the handles that were made or changed since, behind a service that ends with a status.
        guest_task<uefi::status> connect_changed(uint64_t since, uefi::status status);

        std::vector<uint64_t> handle_order{};
        std::map<uint64_t, std::vector<std::pair<uefi::guid, uint64_t>>> handles{};
        std::vector<protocol_notify> protocol_notifies{};

        void announce_protocol(uint64_t handle, const uefi::guid& protocol);
        protocol_notify* find_registration(uint64_t key);

        // 0 where the machine has no memory left for one.
        uint64_t create_handle();
        uefi::status install_protocol(uint64_t& handle, const uefi::guid& protocol, uint64_t interface);

        // The nodes of a path become the device path of a handle. Says where they are.
        uint64_t install_device_path(uint64_t& handle, std::span<const std::byte> nodes);
        uefi::status uninstall_protocol(uint64_t handle, const uefi::guid& protocol, uint64_t interface);
        std::optional<uint64_t> find_protocol(uint64_t handle, const uefi::guid& protocol) const;
        std::vector<uint64_t> handles_with(const uefi::guid& protocol) const;

        // Images
        std::vector<std::unique_ptr<image>> images{};
        uint64_t boot_device{};
        std::filesystem::path partition{};

        image* find_image(uint64_t handle);
        image* find_image_by_address(uint64_t address);
        std::string describe_address(uint64_t address);

        // An image a program put into memory itself, without LoadImage, by its base: its size and its name.
        std::map<uint64_t, std::pair<uint64_t, std::string>> mapped_images{};

        std::optional<std::string> describe_mapped_image(uint64_t address, uint64_t lowest);

        // The return addresses that lie on the stack, nearest first: values that point behind a call in an image.
        std::string describe_stack();
        std::string describe_registers();

        std::vector<uint64_t> watch_hits{};
        std::vector<uint64_t> samples{};

        // The pages no image was found in front of, and the number of instructions since when they are remembered.
        std::set<uint64_t> imageless_pages{};
        uint64_t imageless_since{};

        // The number of instructions when what is done every so many of them, or after so many, was seen to last.
        uint64_t looked_after{};

        // An image that another image writes into is being patched, which is how a boot program takes hold of the
        // next one.
        void watch_writes_into(const image& target);

        // Where an image comes from: who loaded it, the device, and the nodes of its path without the end of the path,
        // of which so many bytes are the device's.
        struct image_origin
        {
            uint64_t parent{};
            uint64_t device{};
            std::optional<std::vector<std::byte>> path{};
            size_t device_part{};
        };

        // The text of the nodes behind the device, or nothing where they are no file's.
        static std::u16string file_of(const image_origin& origin);

        // Where the image of the settings is on the partition.
        image_origin first_image_origin();

        // Whether the machine was given a disk and no image: it starts what the disk is started by.
        bool starts_from_disk() const;

        // The file of the host the machine was given to start, for what is said of it.
        const std::filesystem::path& given_file() const;
        std::vector<std::byte> read_given_image();

        // Where it is on the partition the firmware serves.
        std::u16string path_of_given_image() const;

        uefi::status load_image(
            std::span<const std::byte> data,
            std::string name,
            const image_origin& origin,
            uint64_t& handle
        );

        // The file a path names, through the protocols of the device it leads to, as the program finds them there.
        using image_reader = std::function<void(std::optional<std::vector<std::byte>>, image_origin)>;

        void fetch_image(image_origin origin, uint64_t path, bool boot_policy, image_reader then);

        void fetch_from_file_system(
            uint64_t file_system,
            std::vector<std::u16string> names,
            std::function<void(std::optional<std::vector<std::byte>>)> then
        );

        void fetch_from_loader(
            uint64_t loader,
            uint64_t path,
            bool boot_policy,
            std::function<void(std::optional<std::vector<std::byte>>)> then
        );

        // The nodes of a device path, without its end.
        std::vector<std::byte> read_device_path(uint64_t path) const;

        // The handle with a protocol whose device path is the longest beginning of a path, and how long that is.
        std::optional<std::pair<uint64_t, size_t>> locate_device(
            const uefi::guid& protocol,
            std::span<const std::byte> path
        ) const;

        // An image that is over: its memory and what the firmware installed for it go.
        void unload_image(uint64_t handle);
        uefi_image_info describe_image(const image& entry) const;

        // The images that were unloaded, by their order, for whoever asks afterwards what ran.
        std::map<uint64_t, uefi_image_info> unloaded_images{};
        uint64_t image_count{};

        // The images as a debugger finds them, in a table that is written anew when one comes or goes.
        uint64_t image_table{};
        uint64_t image_table_room{};
        bool images_changed{};

        void build_debug_tables();
        void describe_images();

        // What a system may do with the memory of the runtime services, which changes with that memory.
        struct table_room
        {
            uint64_t address{};
            uint64_t size{};
        };

        table_room attributes_table{};
        bool runtime_memory_changed{};

        bool make_room(table_room& room, const uefi::guid& id, uint64_t size);
        void describe_runtime_memory();

        // Before the program goes on, these tables say what there is.
        void keep_system_tables();

        // The lists of capsules a system has handed over, by their physical addresses, and what they led to at the
        // reset.
        std::vector<uint64_t> capsule_lists{};
        std::vector<std::vector<uint8_t>> kept_capsules{};

        void add_capsule_services(std::map<std::string_view, handler>& handlers);
        uefi::status check_capsules(uint64_t headers, uint64_t count, bool& initiates_reset) const;
        std::vector<uint8_t> gather_capsules(uint64_t list) const;
        void keep_capsules();
        void hand_over_capsules(std::span<const std::vector<uint8_t>> capsules);
        void ask_for_reset(call& c, reset_asked asked);

        // The functions of the reset notification protocol.
        std::vector<uint64_t> reset_functions{};

        void build_reset_notification();

        uefi::status put_image(
            std::span<const std::byte> data,
            std::string name,
            const image_origin& origin,
            uint64_t& handle,
            uint64_t& base,
            region& place
        );

        void start_image(image& target, step then);

        // What the program does to the firmware and to other images
        std::vector<uefi_observation> observations{};
        std::map<uint64_t, std::string> watched_slots{};

        void watch_pointers(
            uint64_t address,
            uint64_t size,
            std::string_view table_name,
            uint64_t first_slot,
            std::span<const std::string_view> names
        );

        // A write as whoever watches the memory is told of it, before it is there. It is the processor's own, a
        // service's that writes where its caller says, or a device's that was given the address.
        struct memory_write
        {
            uint64_t address{};
            std::span<const std::byte> data{};

            // The instruction that wrote, called the service or gave the device its command.
            uint64_t writer{};
        };

        struct write_watch
        {
            uint64_t size{};

            std::function<void(const memory_write&)> notice{};

            // Whether the memory is watched when the boot services are left, too.
            bool stays{};
            std::optional<scoped_hook> hook{};
        };

        std::map<uint64_t, write_watch> write_watches{};

        // Whom the service that is being called writes for, or 0 for the firmware's own writes.
        uint64_t writer{};

        void watch_writes(uint64_t address, uint64_t size, std::function<void(const memory_write&)> notice, bool stays);
        void update_watch(uint64_t address, write_watch& watch);
        void update_watches();
        void notice_write(const memory_write& write);
        void notice_pointer(uint64_t slot, const memory_write& write);
        void notice_patch(const image& target, uint64_t address, uint64_t size, uint64_t whose);
        void notice_gates(uint64_t table, const memory_write& write);

        // What eight bytes hold when a write that reaches into them is done.
        uint64_t value_after(uint64_t slot, const memory_write& write) const;

        // What the firmware changes in its own tables is nothing a program did to them.
        [[nodiscard]] auto write_as_firmware()
        {
            return utils::finally([this, whose = std::exchange(this->writer, 0)] { this->writer = whose; });
        }

        void watch_field(uint64_t address, std::string name);
        void observe(uefi_observation observation);

        // Events
        std::map<uint64_t, event> events{};

        // The level the program runs at, and by their level, the highest first, the events whose functions are to be
        // called once it runs below that.
        uint64_t task_priority{uefi::tpl_application};
        std::map<uint64_t, std::deque<uint64_t>, std::greater<>> pending_notifications{};

        void queue_notification(uint64_t handle);
        bool has_due_notification() const;

        uint64_t clock{};
        uint64_t monotonic_count{};
        uint64_t random_state{};

        // The time of the machine in nanoseconds: the firmware's clock; what the processor ran while a device was
        // counting, an instruction taking a nanosecond; what it waited halted; and a little for every reading of a
        // counter, so that a program that reads one again and again sees time pass between two readings, as it
        // does on a machine, whatever the host does meanwhile.
        uint64_t machine_time() const;

        uint64_t run_time{};
        uint64_t idled{};
        uint64_t read_time{};

        uint64_t time_at_a_reading()
        {
            constexpr uint64_t nanoseconds_per_reading = 30;

            this->read_time += nanoseconds_per_reading;
            this->look_for_due_event();

            return this->machine_time();
        }

        // The time stamp counter goes with the machine's time, at 3 GHz.
        uint64_t timestamp_counter()
        {
            return this->time_at_a_reading() * uefi::timestamp_ticks_per_nanosecond;
        }

        // The firmware's clock began when the firmware did, and goes on by what the program waits, not by the host's.
        std::chrono::system_clock::time_point started{std::chrono::system_clock::now()};

        // What SetTime was told of the clock, which GetTime hands out again.
        int16_t time_zone{};
        uint8_t daylight{};

        // The time of the machine's real-time clock, or nothing where its registers hold none.
        std::optional<uefi::time> clock_time() const;
        uefi::time time_of_day() const;

        // The timer that resets the machine when the program does not stop it: the machine's time it is over at, or 0.
        struct watchdog_timer
        {
            uint64_t due{};
            uint64_t code{};
            std::string text{};
        };

        watchdog_timer watchdog{};

        void start_watchdog(uint64_t seconds, uint64_t code = 0, std::string text = {});

        // The system table without what is gone with the boot services.
        void leave_boot_services();

        // A program that asks again and again - for a key, for an event, for the time - is waiting: each asking
        // takes a millisecond.
        void pass_a_moment()
        {
            this->advance_clock(this->clock + 10'000);
        }

        // The clock goes on to a time, or by the first step towards it where waits take their time. What the devices do
        // meanwhile they do at its time.
        void advance_clock(uint64_t until);

        // The same up to the next thing a device does, if that comes first.
        void advance_clock_to_next_work(uint64_t until);

        // The machine waits for so many nanoseconds. With uefi_settings::real_time the host does as well, and only for
        // the first few milliseconds; the time that has passed is returned.
        uint64_t wait_on_host(uint64_t time);

        std::chrono::nanoseconds owed_to_host{};

        void signal_event(uint64_t handle);
        void signal_group(const uefi::guid& group);
        void fire_due_timers();
        void set_timer(event& target, uint32_t type, uint64_t trigger);
        std::optional<uint64_t> next_timer() const;

        // The interrupt of the firmware's clock: the code its gate leads to, which keeps the registers and calls the
        // stub; whether it was taken and the timers are yet to be looked at; and how often in a row nothing but the
        // clock has woken the processor.
        uint64_t timer_handler{};
        uint64_t timer_stub{};
        bool timer_in_service{};
        uint64_t idle_ticks{};

        void build_timer_interrupt(uint64_t interrupt_table);

        // A program that has a table or a gate of its own in place of the firmware's has the clock's interrupt no more.
        bool owns_timer_vector() const;
        std::optional<uint64_t> next_timer_interrupt() const;
        bool timer_interrupt_waits() const;
        std::optional<uint64_t> next_tick_for_halted() const;
        void take_timer_interrupt();
        void turn_interrupts(bool on);

        // The highest level is without interrupts, and only the way to it and away from it changes them.
        void set_task_priority(uint64_t level);

        // The interrupts of the devices a program has set up come while a service waits, too.
        bool can_be_interrupted() const;
        std::optional<uint64_t> next_interrupt_in_service() const;
        bool take_interrupts(steps& then);

        void advance_time(uint64_t until);

        // The clock goes on to a time, and the functions of the timers that come due on the way run each at its own.
        void pass_time(uint64_t until, steps then);

        // The next time a timer changes something for a program that waits for these events: one of theirs is due, or
        // one with a function that can signal them.
        std::optional<uint64_t> next_timer_for(std::span<const awaited> waited) const;
        void wait_for_event(wait asked, steps then);

        // Calls the notification functions that are due, one after the other, and then goes on.
        void run_notifications(steps then);

        // Variables
        uefi::variable_map variables{};
        uefi::variable_store variable_rules{variables};

        // `saved` has the variables a reset left, where no file has them.
        void seed_variables(uefi::bytes saved);
        void seed_console_variables();
        [[noreturn]] void fail_to_keep_variables() const;

        // The high half of the monotonic count is one more than at the last start, and the variables are in their file.
        void raise_monotonic_count();

        // The boot manager
        // An image the firmware starts itself, and what it gets as its load options.
        struct boot_entry
        {
            std::string name{};
            image_origin origin{};
            std::vector<std::byte> load_options{};
            bool reconnects{};
        };

        // The images the path of an option can mean on the partitions the firmware reads (UEFI 2.10, 3.1.2), the
        // likeliest first: it may begin with the whole path of the partition, with the partition's node alone or with
        // the file, and end with the disk.
        std::vector<image_origin> origins_of(std::span<const std::byte> path) const;

        // The further drives that a system can be started from are options as well, behind the others.
        void offer_drives();

        // The numbers there is an option for.
        std::vector<uint16_t> boot_options() const;

        // Puts an option on the first number that is free, and at the end of their order.
        uint16_t add_boot_option(const uefi::load_option& option);

        // What the boot manager starts, one kind after the other: the drivers, what prepares the system, what boots it,
        // and what is left where nothing did.
        enum class option_kind : uint8_t
        {
            driver,
            preparation,
            boot,
            recovery,
        };

        struct boot_manager
        {
            option_kind kind{};

            // The options of this kind that are left, the next one first.
            std::deque<uint16_t> options{};

            // The option of the image that the settings name, at a machine's first start, and the one BootNext named at
            // the machine's start.
            std::optional<uint16_t> given{};
            std::optional<uint16_t> next{};

            // Drivers have come that the devices have not been offered to, or are to be offered to once more.
            bool has_drivers{};
            bool reconnects{};

            // The system asked for the recovery in place of the boot options.
            bool recovers{};

            // What the last boot option ended with that failed.
            std::optional<uefi::status> last_status{};
        };

        boot_manager manager{};

        std::vector<uint16_t> numbers_in(std::u16string_view name) const;
        std::optional<uefi::load_option> option_at(uint16_t number, option_kind kind) const;

        // The boot option that leads to the image of the settings, which is made where there is none.
        uint16_t option_of_given_image();
        uefi::status start_boot_entry(const boot_entry& entry, std::span<const std::byte> data);

        // Starts what a device loads by its protocol, as a network card does, and says how that went; false where the
        // path of the entry leads to no such device.
        bool start_from_loader(boot_entry entry, std::function<void(uefi::status)> then);
        void start_given_image();
        void set_current_option(uint16_t number);
        bool start_option(uint16_t number);
        void begin_boot(std::optional<uint16_t> given);
        void seed_recovery();
        bool take_recovery_indication();
        void line_up_options();
        void start_next_option();
        void end_boot(uefi::status status);
        guest_task<uefi::status> connect_devices();

        // Secure boot
        // The keys of the settings are enrolled where the machine has none, and the mode is known from then on.
        void set_up_secure_boot();

        // What tells the keys of the settings from others, or zero where there are none.
        uint64_t keys_fingerprint{};

        bool verifies_images() const;

        // Whether an image may be started. EFI_SECURITY_VIOLATION: it can be loaded and not started. EFI_ACCESS_DENIED:
        // it is not loaded.
        uefi::status authorize_image(std::span<const std::byte> data, const image_origin& origin);

        // The image execution information table: a record of each image that was not started, or in audit mode of all
        // that was found of every image.
        std::vector<std::vector<std::byte>> image_records{};
        uint64_t image_record_table{};

        // False where the machine has no memory left for the table: it stays as it was.
        bool add_image_records(std::vector<std::vector<std::byte>> records);
        bool publish_image_records();

        // The protocols that verify signatures and compute digests, and the one LoadImage asks whether an image is let
        // in
        void build_security_protocols();
        void build_hash_protocol();

        // The digest a program has begun with one of its hash protocols. Both are here by the address of the protocol.
        struct begun_digest
        {
            code_signing::running_digest digest;
            bool updated{};

            explicit begun_digest(const mbedtls_md_type_t algorithm)
                : digest(algorithm)
            {
            }
        };

        std::set<uint64_t> hash_children{};
        std::map<uint64_t, begun_digest> begun_digests{};

        // EFI_SECURITY2_ARCH_PROTOCOL, and the firmware's own function in it: a program can put another in its place,
        // which has the say then.
        uint64_t image_security{};
        uint64_t own_file_authentication{};

        using image_judgement = std::function<void(uefi::status, const std::vector<std::byte>&)>;

        void judge_image(
            std::vector<std::byte> data,
            const image_origin& origin,
            uint64_t path,
            bool boot_policy,
            image_judgement then
        );

        // Files
        std::map<uint64_t, open_file> files{};

        // The objects of files that were closed, for the next ones.
        std::vector<uint64_t> free_file_objects{};
        uint64_t file_services{};

        uint64_t open_guest_file(open_file state);
        void close_guest_file(uint64_t object);
        void watch_file_object(uint64_t object);

        // Those of the open files and those that wait for the next one.
        std::vector<uint64_t> file_objects() const;
        void build_file_services();

        // The disk: the whole of it and its partition are a block device each, known by the address of the
        // protocol a program calls them through.
        struct block_device
        {
            // The disk is the one on this port of the SATA controller.
            size_t port{};
            uint64_t first_sector{};
            uint64_t sectors{};

            // Which of the protocols that lead to blocks it is known by.
            uint8_t service{};
        };

        // A partition whose files the firmware reads, and its protocol.
        struct file_system
        {
            uint64_t handle{};
            uint64_t protocol{};
            block_device place{};

            // Its first sector as it was when the machine started, by which its files are found. Without one the files
            // are those of the directory of the host the disk is made from.
            std::vector<std::byte> boot_sector{};
            std::unique_ptr<uefi::file_volume> volume{};
        };

        // In the order the partitions were found, with the one the machine starts from first.
        std::vector<file_system> file_systems{};

        // The function OpenVolume, which they have in common.
        uint64_t volume_service{};

        // By its protocol or by its handle, or null.
        const file_system* file_system_at(uint64_t address) const;
        uefi::file_volume& volume_of(const open_file& file) const;
        void add_file_system(uint64_t& handle, const block_device& place, bool is_started_from);
        void make_volume(file_system& target);
        void watch_file_system(uint64_t protocol);

        // The bytes of a file, or nothing where there is none.
        std::optional<std::vector<std::byte>> read_file_of(const file_system& from, std::u16string_view path);

        // What the machine starts from, on the controller's first port, and what is on the ones behind it.
        std::unique_ptr<uefi::virtual_disk> disk{};
        std::vector<std::unique_ptr<uefi::virtual_disk>> more_disks{};

        // Nothing for a port without a drive.
        uefi::virtual_disk* disk_on(size_t port) const;
        std::string name_of_disk(size_t port) const;

        // What tells the disks of this machine from those of another.
        uint64_t fingerprint_of_disks() const;

        std::map<uint64_t, block_device> block_devices{};

        void watch_block_device(uint64_t protocol, const block_device& device);

        uint64_t block_services{};
        uint64_t disk_services{};
        uint64_t block_services2{};
        uint64_t disk_services2{};

        struct disk_request
        {
            uint32_t media{};
            uint64_t start{};
            uint64_t size{};
            uint64_t buffer{};

            // The start counts blocks and not bytes, and so many of them are moved.
            bool in_blocks{};
            bool writes{};
        };

        uefi::status move_disk_data(const call& c, const disk_request& request);

        // Sectors of a disk, or of its partition, that are about to be written, counted from where the device begins.
        void note_disk_write(uint64_t whose, const block_device& device, uint64_t sector, uint64_t count);

        // Ends a service whose caller may have given a token: its event is told how the request went.
        uefi::status complete_token(call& c, uint64_t token, uefi::status result);
        void add_block_device(uint64_t& handle, const block_device& device, bool is_partition);
        void describe_disk(uint64_t& handle, size_t port);
        void describe_partition(uint64_t& handle, const uefi::partition& described);
        void build_disk_services();

        std::string last_owner_read{};

        // The console's text, which is on the display too: its size in each mode, and the cursor while it is to be
        // seen.
        struct text_size
        {
            uint32_t columns{};
            uint32_t rows{};

            bool operator==(const text_size&) const = default;
        };

        struct text_place
        {
            int32_t x{};
            int32_t y{};
            uint32_t color{};
        };

        uint64_t console_out{};
        uint64_t text_state{};
        std::vector<text_size> text_modes{};
        uint32_t text_mode{};
        uint32_t text_display_mode{};
        std::optional<text_place> text_cursor{};

        void build_text_output();
        void fit_text_modes();

        // Console
        uint64_t console_in{};
        uint64_t keyboard_handle{};
        uint64_t key_event{};
        uint64_t extended_key_event{};
        uint64_t pointer_event{};

        void build_console();

        // The display
        display_adapter* adapter{};
        uint64_t display_handle{};
        uint64_t graphics_protocol{};
        uint64_t graphics_mode{};
        uint64_t graphics_information{};
        uint32_t display_mode{};

        // The places the graphics output was asked for from, and got.
        std::set<std::string> display_users{};

        void note_protocol_user(const uefi::guid& protocol, const std::string& user);
        void add_display_adapter();
        void add_storage_controller();

        // The sectors a system is about to use through the controller.
        void note_disk_use(const block_device& sectors, bool writes);
        void build_graphics();
        void write_mode_information(uint64_t information, uint32_t mode);
        void set_display_mode(uint32_t mode);
        uefi_display_size display_size() const;
        uefi_screen screen() const;
        void build_drives();
        void make_disks();

        // The drive on a port, and a partition of its disk, on handles of their own. What a disk has of them can be
        // other at each start, and so they come behind everything that is at the same place each time.
        void add_drive(size_t port);
        uint64_t add_partition(size_t port, const uefi::partition& described, bool is_started_from);
        void add_partitions();
        void build_utilities();
        void build_decompression();

        // The entry of the page tables that maps an address, and what the tables above it take away.
        struct page_entry
        {
            uint64_t place{};
            uint64_t value{};
            int level{};
            uint64_t above{};
        };

        std::optional<page_entry> find_page_entry(uint64_t address) const;
        uefi::status change_page_attributes(uint64_t start, uint64_t size, uint64_t set, uint64_t clear);
        void build_memory_attributes();
        void register_boot_services(std::map<std::string_view, handler>& handlers);
        void register_runtime_services(std::map<std::string_view, handler>& handlers);
        void register_time_services(std::map<std::string_view, handler>& handlers);

        // The run
        // A stretch of the run: how many instructions it has, how many of them are still to come where the run was
        // stopped in the middle of it, and whether the machine's time passes with them.
        struct stretch
        {
            uint64_t length{};
            uint64_t left{};
            bool counts_time{};

            // When the next thing is to happen that the stretch was measured by.
            std::optional<uint64_t> next_event{};

            // The machine's time when it began, and the next event then that is no input: for a machine that goes on
            // from the middle of it with other inputs.
            uint64_t began{};
            std::optional<uint64_t> event_besides_inputs{};
        };

        std::optional<stretch> unfinished{};

        // The stretch ends with the instruction that is run, because what is to come next has changed.
        bool stretch_is_over{};

        void end_stretch();
        uint64_t run_of_stretch() const;

        // A timer is due before what the stretch was measured by.
        void end_stretch_for_timers();

        // A program has used a register of a device: its interrupts may be others now, and what is to come next.
        void settle_after_access();

        // Readings of a counter, accesses to the old bus and what a service waits take time as well, and what is due
        // comes no later for them.
        void look_for_due_event();

        // The run stands at a watched place that has been told of.
        std::optional<uint64_t> told_place{};

        // The processor is running: nothing of the machine stands still.
        bool in_stretch{};

        // The run was stopped where it can go on.
        bool paused{};

        // A state of the machine (uefi_state.cpp)
        struct state_part
        {
            std::string name{};

            std::function<void(utils::buffer_serializer&)> write{};
            std::function<void(utils::buffer_deserializer&)> read{};
        };

        // A state was not loaded to its end: the machine is none.
        bool incomplete{};

        // The names of devices that came with a state, for the keys of device_accesses.
        std::set<std::string, std::less<>> names_from_state{};
        uint64_t program_fingerprint{};

        static void expect_every_member(const impl& firmware, const std::set<const void*>& known);
        std::vector<state_part> state_parts();
        void write_pci_state(utils::buffer_serializer& buffer) const;
        void read_pci_state(utils::buffer_deserializer& buffer);
        void write_device_accesses(utils::buffer_serializer& buffer) const;
        void read_device_accesses(utils::buffer_deserializer& buffer);
        void read_unanswered(utils::buffer_deserializer& buffer);

        // Work of the firmware's own that waits for a function of the program is no data, and neither is a digest that
        // is not finished: the machine is saved behind them. Empty when it is in the middle of neither.
        std::string_view what_prevents_saving() const;

        // The next of the numbers of instructions the machine is to be saved after. The run stands still there in the
        // middle of a stretch, which goes on as if it had not: how a run is cut into stretches is not what a state may
        // change.
        size_t next_state{};

        bool state_is_due() const;
        uint64_t up_to_next_state(uint64_t instructions) const;
        void hand_over_due_states();
        uefi_state_info describe_state() const;
        void check_state(const uefi_state_info& state) const;
        void save_state(const std::filesystem::path& file);
        void load_state(const std::filesystem::path& file);
        void write_file_systems(utils::buffer_serializer& buffer) const;
        void read_file_systems(utils::buffer_deserializer& buffer);
        void finish_loading();

        bool should_stop{};
        bool exited_boot_services{};

        // The events in front of the exit are told of it once, however often the exit is asked for.
        bool announced_exit{};
        std::optional<uefi::status> exit_status{};
        std::string stop_reason{};
        uint64_t executed{};

        uint64_t executed_instructions() const;
        void fail(std::string reason);

        // The run ends, and the machine is as it has to be to go on.
        void pause(std::string reason);
        void run_stretch();
        void look_after_the_run();

        bool was_reset{};

        void reset_machine(std::string reason);
        std::shared_ptr<uefi_remains> take_remains();
        void setup_hooks();
        void log_state();
        void watch(uint64_t address);
        void watch_addresses();

        // The watched addresses, each once however many images have been there.
        std::map<uint64_t, scoped_hook> watch_hooks{};

        // The places of an image that are watched by their name, where the image is.
        std::vector<uint64_t> named_places(std::string_view image, uint64_t base) const;

        // The firmware has come to know of an image: the places that are watched in it have their addresses now.
        void watch_places_in(std::string_view image, uint64_t base);
        void fail_with_state(std::string reason);
        void build_page_tables();
        void run();
    };

    struct uefi_emulator::impl::call
    {
        impl& firmware;
        uint64_t stub{};
        uint64_t return_address{};

        // The handler called into the program: the service's result comes later, through finish_service.
        bool deferred{};

        uint64_t arg(size_t index) const;

        // A parameter that is narrower than a register: what is above it in there is no part of it.
        template <typename T>
        T arg(const size_t index) const
        {
            return static_cast<T>(this->arg(index));
        }

        std::string caller() const;
    };

    // A function of the program that a task of the firmware calls: co_await it for what it returns.
    // The awaited passing of the machine's time up to one, with the functions of the timers that come due on the way.
    struct uefi_emulator::impl::time_passed
    {
        impl& firmware;
        uint64_t until{};

        bool await_ready() const
        {
            return this->firmware.pass_time_alone(this->until);
        }

        template <typename Promise>
        void await_suspend(const std::coroutine_handle<Promise> waiting) const
        {
            auto& machine = this->firmware;

            const auto resume = [&machine, waiting](uint64_t) {
                waiting.resume();
                machine.end_tasks();
            };

            machine.pass_time(this->until, {own_work{.go_on = resume, .task = waiting.promise().outermost}});
        }

        void await_resume() const noexcept
        {
        }
    };

    struct uefi_emulator::impl::guest_call
    {
        impl& firmware;
        uint64_t function{};
        std::vector<uint64_t> arguments{};
        uefi::status result{};

        bool await_ready() const noexcept
        {
            return false;
        }

        template <typename Promise>
        void await_suspend(const std::coroutine_handle<Promise> waiting)
        {
            const auto resume = [this, waiting](const uint64_t returned) {
                auto& owner = this->firmware;

                this->result = returned;
                waiting.resume();
                owner.end_tasks();
            };

            this->firmware.call_guest(
                this->function, this->arguments, {own_work{.go_on = resume, .task = waiting.promise().outermost}}
            );
        }

        uefi::status await_resume() const noexcept
        {
            return this->result;
        }
    };

    // What a program names in its memory, or nothing where that is not all there.
    std::optional<std::vector<uint8_t>> read_octets(
        const uefi_emulator::impl& firmware,
        uint64_t address,
        uint64_t size
    );

    namespace uefi
    {
        uint32_t crc32(std::span<const std::byte> data, uint32_t seed = 0);
        std::string to_utf8(std::u16string_view text);

        // The directory of the host the system partition is made from, by its whole path: the one the settings name, or
        // the one above the EFI directory the image lies in, or the image's own.
        std::filesystem::path served_directory(const uefi_settings& settings);

        // The directory whose files the network hands out, by its whole path: the one the settings name, or that of the
        // image for a machine that starts from the network. Empty where it hands out none.
        std::filesystem::path shared_directory(const uefi_settings& settings);
        std::string hex(uint64_t value);
        std::u16string to_utf16(std::string_view text);
        std::string format_guid(const guid& id);
        std::string name_of(const guid& id);
        time to_time(std::chrono::sys_seconds point);
        time to_time(std::chrono::system_clock::time_point point);

        // The letters of the first 256 characters that have a capital, 0x20 below them.
        constexpr bool is_small(const char16_t unit)
        {
            return (unit >= u'a' && unit <= u'z') || (unit >= 0xE0 && unit <= 0xFE && unit != 0xF7);
        }

        constexpr char16_t to_capital(const char16_t unit)
        {
            return is_small(unit) ? static_cast<char16_t>(unit - 0x20) : unit;
        }
    }
}
