#pragma once

#include "uefi_emulator.hpp"
#include "uefi_disk.hpp"

#include <posix_memory_manager.hpp>

#include <bitset>
#include <chrono>
#include <cstring>
#include <deque>
#include <map>
#include <set>
#include <span>
#include <tuple>

namespace sogen
{
    namespace uefi
    {
        // A node of a device path, put behind those the path has.
        void put_node(std::vector<uint8_t>& path, uint8_t type, uint8_t subtype, std::span<const uint8_t> body);
        // Throws for an input that names a key or a button the machine does not have.
        void check_inputs(std::span<const uefi_input> inputs);
    }

    struct uefi_emulator::impl
    {
        struct call;
        using handler = std::function<uefi::status(call&)>;

        struct service
        {
            std::string name{};
            handler function{};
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

        // A call of the firmware into the program: the registers to go back to, and what the firmware does with the
        // result.
        struct frame
        {
            std::vector<std::byte> registers{};
            std::function<void(uint64_t)> on_return{};
            // The image whose entry point the call is, for Exit.
            uint64_t image{};
        };

        struct image_section
        {
            std::string name{};
            uint64_t rva{};
            uint64_t size{};
            bool executable{};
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
            std::optional<uefi::status> exit_status{};
            std::vector<image_section> sections{};
        };

        struct event
        {
            uint32_t type{};
            uint64_t notify_function{};
            uint64_t notify_context{};
            std::optional<uefi::guid> group{};
            bool signaled{};
            // In 100 ns of the firmware's clock; 0 when no timer is set.
            uint64_t due{};
            uint64_t period{};
        };

        struct variable
        {
            uint32_t attributes{};
            std::vector<std::byte> data{};
        };

        struct open_file
        {
            std::filesystem::path host{};
            bool directory{};
            uint64_t position{};
            std::vector<std::filesystem::path> entries{};
            size_t next_entry{};
        };

        struct protocol_notify
        {
            uefi::guid protocol{};
            uint64_t event{};
        };

        using variable_key = std::pair<uefi::guid, std::u16string>;

        impl(uefi_emulator& owner, uefi_settings settings, uefi_callbacks callbacks);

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
        uint64_t map_key{1};
        std::map<uint64_t, region> regions{};
        std::map<uint64_t, pool_block> pool{};
        std::map<uefi::memory_type, pool_chunk> pool_chunks{};

        uint64_t allocate_pages(uefi::memory_type type, uint64_t pages, uint32_t how = uefi::allocate_any_pages, uint64_t address = 0);
        bool free_pages(uint64_t address, uint64_t pages);
        uint64_t allocate_pool(uefi::memory_type type, uint64_t size);
        bool free_pool(uint64_t address);
        // Memory of the firmware's own, zeroed.
        uint64_t allocate_firmware(uint64_t size, uefi::memory_type type = uefi::boot_services_data);

        template <typename T>
        T read(const uint64_t address) const
        {
            T value{};
            this->emu.read_memory(address, &value, sizeof(value));
            return value;
        }

        template <typename T>
        void write(const uint64_t address, const T& value)
        {
            this->emu.write_memory(address, &value, sizeof(value));
        }

        template <typename T>
        bool try_read(const uint64_t address, T& value) const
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
        uint64_t stub_base{};
        uint64_t stub_capacity{};
        uint64_t return_stub{};
        std::vector<std::string> calls{};
        // How often each service was called from each place, so that a loop of calls does not fill the log.
        std::map<std::pair<uint64_t, uint64_t>, uint64_t> call_counts{};

        uint64_t add_service(std::string name, handler function);
        instruction_hook_continuation dispatch();
        void fill_table(uint64_t table, uint64_t first_slot, std::string_view table_name, std::span<const std::string_view> names,
                        const std::map<std::string_view, handler>& handlers);

        // Calls into the program
        std::vector<frame> frames{};
        void call_guest(uint64_t function, std::span<const uint64_t> arguments, std::function<void(uint64_t)> on_return,
                        uint64_t image = 0);
        // After a call into the program: the service that made it goes on behind its trap with this result.
        void finish_service(uefi::status result);

        // Tables
        uint64_t system_table{};
        uint64_t boot_services{};
        uint64_t runtime_services{};
        uint64_t configuration_tables{};
        uint64_t configuration_table_count{};
        void update_crc(uint64_t table);
        void build_tables();
        // Address 0 takes the table out.
        void set_configuration_table(const uefi::guid& id, uint64_t address);
        bool has_configuration_table(const uefi::guid& id) const;
        void build_platform_tables();

        // The interrupt hardware
        struct local_apic
        {
            uint32_t id{};
            uint32_t task_priority_low{};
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

            uint64_t timer_period() const;
            uint32_t current_count(uint64_t now) const;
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
                uint64_t comparator{};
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
        };

        struct storage_port
        {
            // A disk is on the port.
            bool present{};
            // A command failed, and the port takes no other until its engine is started again.
            bool halted{};
            bool resetting{};
            uint32_t command_list{};
            uint32_t command_list_high{};
            uint32_t received{};
            uint32_t received_high{};
            uint32_t status{};
            uint32_t enable{};
            uint32_t command{};
            uint32_t task_file{uefi::ahci::no_task_file};
            uint32_t signature{uefi::ahci::no_signature};
            uint32_t link_status{};
            uint32_t link_control{};
            uint32_t link_error{};
            uint32_t active{};
            uint32_t issued{};
        };

        struct storage_controller
        {
            uint32_t control{uefi::ahci::controller_enabled};
            uint32_t interrupt_status{};
            std::array<storage_port, uefi::ahci::ports> ports{};
            // Where the registers answer, when they do, and whether the configuration space says otherwise by now.
            std::optional<uint64_t> registers_at{};
            bool placement_is_stale{};
            uint64_t writes{};
            std::set<uint8_t> unknown_commands{};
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
            uint8_t configuration{uefi::input::keyboard_interrupts | uefi::input::mouse_interrupts | uefi::input::passed_self_test |
                                  uefi::input::translation};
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
            // The scan code and the character of a key, as ReadKeyStroke hands them out.
            std::deque<std::pair<uint16_t, char16_t>> keys{};
            bool extended{};
            bool released{};
            bool left_shift{};
            bool right_shift{};
            bool capitals{};
        };

        local_apic apic{};
        io_apic_state io_apic{};
        keyboard_controller input{};
        std::deque<timed_input> timed_inputs{};
        size_t next_input{};
        bool waits_for_input{};
        console_keyboard console_keys{};
        power_management power{};
        // The lines of the I/O APIC that a device holds, for as long as it wants the processor.
        std::bitset<uefi::io_apic::lines> held_lines{};
        std::vector<pci_function> pci_functions{};
        uint32_t pci_address{};
        uint8_t reset_control{};
        std::set<std::filesystem::path> unreadable_files{};
        // The functions the bus was asked for and does not have, by device and function, and 0x100 for any other bus.
        std::set<uint32_t> missed_pci_functions{};
        storage_controller storage{};
        // Where the memory of devices begins: behind the machine's own, a power of two below 4 GiB. The display's
        // frame buffer is first there, and what the bus hands its devices begins behind that.
        uint64_t device_memory_base{};
        uint64_t pci_memory_base{};
        event_timer event_timer_block{};
        uint64_t delivered{};
        // The processor ran a HLT and has not been woken since.
        bool halted{};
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
        // How often each register of a device was read and written, so that a loop does not fill the log.
        std::map<std::tuple<std::string_view, uint64_t, bool>, uint64_t> device_accesses{};
        void note_device_access(std::string_view device, uint64_t offset, bool write, uint64_t value);
        uint32_t read_local_apic(uint64_t offset);
        void write_local_apic(uint64_t offset, uint32_t value);
        uint32_t read_io_apic(uint64_t offset) const;
        void write_io_apic(uint64_t offset, uint32_t value);
        uint64_t read_event_timer(uint64_t offset);
        void write_event_timer(uint64_t offset, uint64_t value);
        void raise_interrupt_line(uint32_t line);
        // The ports of the machine. One no device answers reads as every bit set, and a write to it is lost.
        std::set<uint32_t> seen_ports{};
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
        // The next input that is not yet due begins now. False when none is left.
        bool start_next_input();
        void service_input(uint64_t now);
        std::optional<uint64_t> next_input_event() const;
        // The firmware's driver takes what the keyboard has sent and makes keys for the console of it.
        void read_console_keys();
        // The machine waits for what only a key or a movement can end: the next input begins at once, or a person
        // at the host is given a moment. False when neither can come.
        bool await_input();
        // What the timer has counted becomes its event, and the events that are enabled ACPI's interrupt.
        void settle_power_events(uint64_t now);
        // A line a device holds is a level: its vector is sent once, and again after the handler's end of
        // interrupt if the device still holds the line.
        void set_interrupt_level(uint32_t line, bool held);
        void deliver_levels();
        void build_pci_bus();
        pci_function* addressed_pci_function();
        uint32_t read_pci_port(uint16_t port, size_t size);
        void write_reset_control(uint8_t value);
        // Says once of a file of the host that the disk could not read it, and whether the last read failed by one.
        bool note_unreadable_file();
        void note_pci_access(uint16_t port, size_t size, bool write, uint32_t value);
        void write_pci_port(uint16_t port, size_t size, uint32_t value);
        void place_storage_registers();
        void reset_storage_port(size_t index);
        uint32_t storage_port_status(size_t index) const;
        void update_storage_interrupt();
        uint32_t read_storage_register(uint64_t offset) const;
        void write_storage_register(uint64_t offset, uint32_t value);
        // An answer of the disk, in the area the port receives them in: how many bytes moved, and the address and
        // the count the disk's registers hold.
        void post_storage_fis(size_t index, uint64_t place, bool interrupts, uint32_t done = 0, uint32_t address = 0, uint16_t count = 0);
        void run_storage_commands(size_t index);
        void run_storage_command(size_t index, uint32_t slot);
        instruction_hook_continuation read_model_specific_register();
        instruction_hook_continuation write_model_specific_register();
        // When the next timer of a device fires, in the machine's time.
        std::optional<uint64_t> next_device_event() const;
        // A device counts time, so the time the processor runs is the machine's.
        bool devices_are_awake() const;
        // How many instructions the processor runs before the devices are looked after again.
        size_t next_slice() const;
        void service_devices();
        // The processor's INTR line says whether an interrupt waits above the one in service; the processor takes
        // it when it can and asks for the vector.
        void update_interrupt_line();
        int acknowledge_interrupt();
        // The handler the program's interrupt descriptor table has for a vector, if it has one.
        std::optional<uint64_t> handler_of(uint8_t vector) const;
        // The processor delivers an exception the program has a handler for. False when it has none.
        bool deliver_exception(int raw_interrupt);
        // The processor stands behind a HLT: time passes to the next event of a device, or the run is over.
        void wait_if_halted();

        // Handles and protocols
        std::vector<uint64_t> handle_order{};
        std::map<uint64_t, std::vector<std::pair<uefi::guid, uint64_t>>> handles{};
        std::vector<protocol_notify> protocol_notifies{};

        uint64_t create_handle();
        uefi::status install_protocol(uint64_t& handle, const uefi::guid& protocol, uint64_t interface);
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
        uint64_t next_sample{};
        uint64_t next_progress{};
        bool power_button_pressed{};
        uefi::status load_image(std::span<const std::byte> data, std::string name, uint64_t parent, uint64_t device, uint64_t file_path,
                                uint64_t& handle);
        void start_image(image& target, uint64_t parent, std::function<void(uefi::status)> done);

        // What the program does to the firmware and to other images
        std::vector<uefi_observation> observations{};
        std::map<uint64_t, std::string> watched_slots{};
        void watch_pointers(uint64_t address, uint64_t size, std::string_view table_name, uint64_t first_slot,
                            std::span<const std::string_view> names);
        void watch_field(uint64_t address, std::string name);
        void observe(uefi_observation observation);

        // Events
        std::map<uint64_t, event> events{};
        std::deque<uint64_t> pending_notifications{};
        uint64_t clock{};
        uint64_t monotonic_count{};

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
            return this->machine_time();
        }

        // The time stamp counter goes with the machine's time, at 3 GHz.
        uint64_t timestamp_counter()
        {
            return this->time_at_a_reading() * uefi::timestamp_ticks_per_nanosecond;
        }

        // The firmware's clock began when the firmware did, and goes on by what the program waits, not by the host's.
        std::chrono::system_clock::time_point started{std::chrono::system_clock::now()};

        // A program that asks again and again - for a key, for an event, for the time - is waiting: each asking
        // takes a millisecond.
        void pass_a_moment()
        {
            this->clock += 10'000;
        }

        void signal_event(uint64_t handle);
        void signal_group(const uefi::guid& group);
        void fire_due_timers();
        // Calls the notification functions that are due, one after the other, and then goes on.
        void run_notifications(std::function<void()> then);

        // Variables
        std::map<variable_key, variable> variables{};
        void seed_variables();

        // Files
        std::map<uint64_t, open_file> files{};
        uint64_t file_services{};
        uint64_t open_guest_file(open_file state);

        // The disk: the whole of it and its partition are a block device each, known by the address of the
        // protocol a program calls them through.
        struct block_device
        {
            uint64_t first_sector{};
            uint64_t sectors{};
        };

        std::unique_ptr<uefi::virtual_disk> disk{};
        std::map<uint64_t, block_device> block_devices{};
        uint64_t block_services{};
        uint64_t disk_services{};
        void add_block_device(uint64_t& handle, uint64_t first_sector, uint64_t sectors, bool is_partition);
        void build_disk_services();
        std::string last_owner_read{};

        // Console
        uint64_t console_out{};
        uint64_t console_in{};
        uint64_t key_event{};
        void build_console();

        // The display
        uint64_t frame_buffer{};
        uint64_t graphics_protocol{};
        uint64_t graphics_mode{};
        uint64_t graphics_information{};
        uint32_t display_mode{};
        // The places the graphics output was asked for from, and got.
        std::set<std::string> display_users{};
        void note_display_user(const uefi::guid& protocol, const std::string& user);
        void build_graphics();
        void write_mode_information(uint64_t information, uint32_t mode);
        void set_display_mode(uint32_t mode);
        uefi_screen screen() const;
        void build_boot_device();
        void register_boot_services(std::map<std::string_view, handler>& handlers);
        void register_runtime_services(std::map<std::string_view, handler>& handlers);

        // The run
        bool should_stop{};
        bool exited_boot_services{};
        std::optional<uefi::status> exit_status{};
        std::string stop_reason{};
        uint64_t executed{};
        void fail(std::string reason);
        void setup_hooks();
        void watch(uint64_t address);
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
        std::string caller() const;
    };

    namespace uefi
    {
        uint32_t crc32(std::span<const std::byte> data, uint32_t seed = 0);
        std::string to_utf8(std::u16string_view text);
        std::string hex(uint64_t value);
        std::u16string to_utf16(std::string_view text);
        std::string format_guid(const guid& id);
        std::string name_of(const guid& id);
        time to_time(std::chrono::system_clock::time_point point);
    }
}
