#include "../uefi_internal.hpp"
#include "uefi_archive.hpp"
#include "uefi_fingerprint.hpp"
#include "../network/uefi_network_files.hpp"
#include "uefi_state_file.hpp"
#include "../devices/uefi_tpm_device.hpp"

#include <sogen_version.hpp>

#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <iterator>

// The whole machine in a file, between two stretches of its run, for a run that goes on from there in another process.
// The firmware of that run is made by the same code with the same settings - the functions behind the services, the
// hooks, the disk - and what changes while a machine runs goes on top.

#define TEXT_OF_ALL(...) #__VA_ARGS__
#define TEXT_OF(names)   TEXT_OF_ALL(names)

// The members of the firmware in their order. The compiler asks for one that is new.
#define MEMBERS_OF_FIRMWARE                                                                                            \
    owner_, emu_, memory_, log_, settings_, callbacks_, ram_base_, ram_top_, host_memory_, map_key_, regions_, pool_,  \
        pool_chunks_, free_blocks_, moved_ranges_, converts_pointers_, uses_page_tables_, services_, service_at_,      \
        boot_stubs_, runtime_stubs_, return_stub_, calls_, call_counts_, frames_, interrupted_, system_table_,         \
        boot_services_, runtime_services_, configuration_tables_, configuration_table_count_, platform_tables_,        \
        logo_table_, boot_times_, first_moment_, apic_, io_apic_, input_, timed_inputs_, next_input_,                  \
        next_input_by_time_, begun_early_, late_inputs_, waits_for_input_, console_keys_, console_pointer_, power_,    \
        held_lines_, pci_functions_, pci_address_, reset_control_, unreadable_files_, missed_pci_functions_, storage_, \
        disk_writes_, unknown_disk_commands_, device_memory_base_, pci_memory_base_, event_timer_block_,               \
        event_timer_half_, halted_, non_maskable_came_, vain_events_, handled_exceptions_,                             \
        handled_software_interrupts_, gate_faults_, interrupts_taken_, last_fault_, seen_registers_, device_accesses_, \
        register_ranges_, unanswered_, seen_ports_, devices_, device_ports_, legacy_controllers_, interval_timer_,     \
        real_time_clock_, serial_port_, tpm_, measurements_, port_driver_, terminal_, terminal_handle_, pci_devices_,  \
        names_of_functions_, pci_placement_is_stale_, hii_lists_, hii_registrations_, hii_layout_, pci_protocols_,     \
        bus_buffers_, packet_driver_, network_stack_, frames_to_send_, opened_interface_, network_children_,           \
        child_tables_, child_bindings_, addressing_, address_settings_, network_handle_, network_due_,                 \
        data_to_recycle_, web_loader_, base_code_, opens_, handle_changes_, change_count_, tasks_, handle_order_,      \
        handles_, protocol_notifies_, images_, boot_device_, partition_, mapped_images_, watch_hits_, samples_,        \
        imageless_pages_, imageless_since_, looked_after_, volume_service_, unloaded_images_, image_count_,            \
        observations_, watched_slots_, write_watches_, writer_, events_, timer_handler_, timer_stub_,                  \
        timer_in_service_, idle_ticks_, task_priority_, pending_notifications_, clock_, monotonic_count_,              \
        random_state_, run_time_, idled_, read_time_, image_table_, image_table_room_, images_changed_,                \
        attributes_table_, runtime_memory_changed_, capsule_lists_, kept_capsules_, reset_functions_, started_,        \
        time_zone_, daylight_, watchdog_, owed_to_host_, variables_, variable_rules_, manager_, keys_fingerprint_,     \
        logo_fingerprint_, image_records_, image_record_table_, hash_children_, begun_digests_, image_security_,       \
        own_file_authentication_, file_systems_, files_, free_file_objects_, file_services_, disk_, more_disks_,       \
        block_devices_, block_services_, disk_services_, block_services2_, disk_services2_, last_owner_read_,          \
        console_out_, text_state_, text_modes_, text_mode_, text_display_mode_, text_cursor_, console_in_, own_image_, \
        keyboard_handle_, key_event_, extended_key_event_, pointer_event_, adapter_, display_handle_,                  \
        graphics_protocol_, graphics_mode_, graphics_information_, display_mode_, display_users_, unfinished_,         \
        stretch_is_over_, told_place_, in_stretch_, paused_, incomplete_, names_from_state_, program_fingerprint_,     \
        next_state_, should_stop_, exited_boot_services_, announced_exit_, exit_status_, stop_reason_, executed_,      \
        was_reset_, watch_hooks_

namespace sogen::uefi
{
    using archive::is;

    static auto fields_of(is<volume_file> auto& value)
    {
        auto& [path, directory, entry_directory, entry] = value;
        return std::tie(path, directory, entry_directory, entry);
    }

    static auto fields_of(is<file_details> auto& value)
    {
        auto& [name, size, space, attributes, created, accessed, modified] = value;
        return std::tie(name, size, space, attributes, created, accessed, modified);
    }

    static auto fields_of(is<variable> auto& value)
    {
        auto& [attributes, data, time_stamp, nonce, authority] = value;
        return std::tie(attributes, data, time_stamp, nonce, authority);
    }

    static auto fields_of(is<variable_store> auto& value)
    {
        return variable_store::fields_of(value);
    }
}

namespace sogen
{
    using impl = uefi_emulator::impl;
    using uefi::archive::is;

    // --[ What the structures are made of ]---------------------------------------------------------------------------

    static auto fields_of(is<impl::answer> auto& value)
    {
        auto& [result] = value;
        return std::tie(result);
    }

    static auto fields_of(is<impl::notified> auto& value)
    {
        auto& [interrupted] = value;
        return std::tie(interrupted);
    }

    static auto fields_of(is<impl::time_to_pass> auto& value)
    {
        auto& [until] = value;
        return std::tie(until);
    }

    static auto fields_of(is<impl::awaited> auto& value)
    {
        auto& [event, place] = value;
        return std::tie(event, place);
    }

    static auto fields_of(is<impl::wait> auto& value)
    {
        auto& [waited, index, caller, polled] = value;
        return std::tie(waited, index, caller, polled);
    }

    static auto fields_of(is<impl::event_asked> auto& value)
    {
        auto& [event] = value;
        return std::tie(event);
    }

    static auto fields_of(is<impl::exit_announced> auto& value)
    {
        auto& [map_key, caller] = value;
        return std::tie(map_key, caller);
    }

    static auto fields_of(is<impl::exit_told> auto& value)
    {
        auto& [caller] = value;
        return std::tie(caller);
    }

    static auto fields_of(is<impl::reset_asked> auto& value)
    {
        auto& [reason, turns_off, keeps_memory, arguments, still_to_hear] = value;
        return std::tie(reason, turns_off, keeps_memory, arguments, still_to_hear);
    }

    static auto fields_of(is<impl::image_over> auto& value)
    {
        auto& [handle] = value;
        return std::tie(handle);
    }

    static auto fields_of(is<impl::started_image_over> auto& value)
    {
        auto& [handle, exit_data_size, exit_data, changes] = value;
        return std::tie(handle, exit_data_size, exit_data, changes);
    }

    static auto fields_of(is<impl::boot_announced> auto& value)
    {
        auto& [option, to_all] = value;
        return std::tie(option, to_all);
    }

    static auto fields_of(is<impl::option_over> auto& value)
    {
        auto& [handle, reconnects] = value;
        return std::tie(handle, reconnects);
    }

    static auto fields_of(is<impl::boot_manager> auto& value)
    {
        auto& [kind, options, given, next, has_drivers, reconnects, recovers, last_status] = value;
        return std::tie(kind, options, given, next, has_drivers, reconnects, recovers, last_status);
    }

    static auto fields_of(is<impl::unload_answered> auto& value)
    {
        auto& [handle] = value;
        return std::tie(handle);
    }

    // The firmware's own work is not in a state: a machine that is at it is not saved (what_prevents_saving).
    template <typename T>
        requires(is<T, impl::addresses_converted> || is<T, impl::own_work>)
    static std::tuple<> fields_of(T& /*value*/)
    {
        return {};
    }

    static auto fields_of(is<impl::frame> auto& value)
    {
        auto& [registers, vectors, vector_control, float_control, then, image, task_priority, writer] = value;
        return std::tie(registers, vectors, vector_control, float_control, then, image, task_priority, writer);
    }

    static auto fields_of(is<impl::region> auto& value)
    {
        auto& [pages, type, fixed] = value;
        return std::tie(pages, type, fixed);
    }

    static auto fields_of(is<impl::pool_block> auto& value)
    {
        auto& [size, type, own_pages] = value;
        return std::tie(size, type, own_pages);
    }

    static auto fields_of(is<impl::pool_chunk> auto& value)
    {
        auto& [next, end] = value;
        return std::tie(next, end);
    }

    static auto fields_of(is<impl::image_section> auto& value)
    {
        auto& [name, rva, size, executable] = value;
        return std::tie(name, rva, size, executable);
    }

    // The hook on the image's memory is made again (finish_loading).
    static auto fields_of(is<impl::relocation> auto& value)
    {
        auto& [address, kind, content] = value;
        return std::tie(address, kind, content);
    }

    static auto fields_of(is<impl::image> auto& value)
    {
        auto& [name, handle, base, size, entry_point, loaded_image, subsystem, started, deferred, exit_status, exit_data, exit_data_size, paths, order, sections, relocations] =
            value;

        return std::tie(
            name,
            handle,
            base,
            size,
            entry_point,
            loaded_image,
            subsystem,
            started,
            deferred,
            exit_status,
            exit_data,
            exit_data_size,
            paths,
            order,
            sections,
            relocations
        );
    }

    static auto fields_of(is<impl::event> auto& value)
    {
        auto& [type, notify_level, notify_function, notify_context, group, signaled, due, period, wanted_key, keys] =
            value;

        return std::tie(
            type, notify_level, notify_function, notify_context, group, signaled, due, period, wanted_key, keys
        );
    }

    static auto fields_of(is<impl::open_file> auto& value)
    {
        auto& [file_system, file, for_writing, gone, written, position, entries, next_entry] = value;
        return std::tie(file_system, file, for_writing, gone, written, position, entries, next_entry);
    }

    static auto fields_of(is<impl::block_device> auto& value)
    {
        auto& [port, first_sector, sectors, service] = value;
        return std::tie(port, first_sector, sectors, service);
    }

    static auto fields_of(is<impl::protocol_notify> auto& value)
    {
        auto& [protocol, event, key, handles] = value;
        return std::tie(protocol, event, key, handles);
    }

    static auto fields_of(is<impl::protocol_open> auto& value)
    {
        auto& [handle, protocol, agent, controller, attributes, count] = value;
        return std::tie(handle, protocol, agent, controller, attributes, count);
    }

    static auto fields_of(is<impl::moved_range> auto& value)
    {
        auto& [start, size, moved_to] = value;
        return std::tie(start, size, moved_to);
    }

    static auto fields_of(is<uefi_image_info> auto& value)
    {
        auto& [name, handle, base, size, entry_point, subsystem, started, exit_status, mapped] = value;
        return std::tie(name, handle, base, size, entry_point, subsystem, started, exit_status, mapped);
    }

    static auto fields_of(is<impl::local_apic> auto& value)
    {
        auto& [id, task_priority_low, task_priority_class, logical_destination, destination_format, spurious, command_low, command_high, lvt_timer, lvt_thermal, lvt_performance, lvt_lint0, lvt_lint1, lvt_error, lvt_machine_check, initial_count, divide, timer_started, timer_armed, deadline, requested, in_service, level_triggered, noted_errors, error_status, external_requested] =
            value;

        return std::tie(
            id,
            task_priority_low,
            task_priority_class,
            logical_destination,
            destination_format,
            spurious,
            command_low,
            command_high,
            lvt_timer,
            lvt_thermal,
            lvt_performance,
            lvt_lint0,
            lvt_lint1,
            lvt_error,
            lvt_machine_check,
            initial_count,
            divide,
            timer_started,
            timer_armed,
            deadline,
            requested,
            in_service,
            level_triggered,
            noted_errors,
            error_status,
            external_requested
        );
    }

    static auto fields_of(is<impl::io_apic_state> auto& value)
    {
        auto& [selected, id, redirection] = value;
        return std::tie(selected, id, redirection);
    }

    static auto fields_of(is<impl::event_timer::comparator_state> auto& value)
    {
        auto& [configuration, comparator, period, passed] = value;
        return std::tie(configuration, comparator, period, passed);
    }

    static auto fields_of(is<impl::event_timer> auto& value)
    {
        auto& [configuration, interrupt_status, counter_base, counted_from, timers] = value;
        return std::tie(configuration, interrupt_status, counter_base, counted_from, timers);
    }

    static auto fields_of(is<impl::half_write> auto& value)
    {
        auto& [offset, from, half, before] = value;
        return std::tie(offset, from, half, before);
    }

    static auto fields_of(is<impl::power_management> auto& value)
    {
        auto& [status, enable, control, timer_turns] = value;
        return std::tie(status, enable, control, timer_turns);
    }

    static auto fields_of(is<impl::keyboard_device> auto& value)
    {
        auto& [bytes, scanning, code_set, lights, rate, expects, held, repeats_at] = value;
        return std::tie(bytes, scanning, code_set, lights, rate, expects, held, repeats_at);
    }

    static auto fields_of(is<impl::mouse_device> auto& value)
    {
        auto& [bytes, reporting, remote, wraps, scales, identity, rate, resolution, buttons, expects, last_rates, right, up, turned] =
            value;

        return std::tie(
            bytes,
            reporting,
            remote,
            wraps,
            scales,
            identity,
            rate,
            resolution,
            buttons,
            expects,
            last_rates,
            right,
            up,
            turned
        );
    }

    static auto fields_of(is<impl::keyboard_controller> auto& value)
    {
        auto& [configuration, output, output_is_mouse, last_output, command_written, expects, release_seen, keyboard, mouse, unknown_commands] =
            value;

        return std::tie(
            configuration,
            output,
            output_is_mouse,
            last_output,
            command_written,
            expects,
            release_seen,
            keyboard,
            mouse,
            unknown_commands
        );
    }

    static auto fields_of(is<impl::timed_input> auto& value)
    {
        auto& [time, what, which, down, x, y] = value;
        return std::tie(time, what, which, down, x, y);
    }

    static auto fields_of(is<impl::console_keyboard> auto& value)
    {
        auto& [keys, extended, released, shifts, locks, exposes_shifts] = value;
        return std::tie(keys, extended, released, shifts, locks, exposes_shifts);
    }

    static auto fields_of(is<impl::serial_driver> auto& value)
    {
        auto& [mode, node, software_loopback, flow_control, looped] = value;
        return std::tie(mode, node, software_loopback, flow_control, looped);
    }

    static auto fields_of(is<impl::serial_terminal> auto& value)
    {
        auto& [bytes, last_at] = value;
        return std::tie(bytes, last_at);
    }

    static auto fields_of(is<impl::console_mouse> auto& value)
    {
        auto& [in_use, report, state, changed] = value;
        return std::tie(in_use, report, state, changed);
    }

    static auto fields_of(is<impl::text_size> auto& value)
    {
        auto& [columns, rows] = value;
        return std::tie(columns, rows);
    }

    static auto fields_of(is<impl::text_place> auto& value)
    {
        auto& [x, y, color] = value;
        return std::tie(x, y, color);
    }

    static auto fields_of(is<impl::network_driver> auto& value)
    {
        auto& [protocol, mode, packet_event, memory, next_received, next_sent, next_recycled, interrupts, statistics] =
            value;

        return std::tie(
            protocol, mode, packet_event, memory, next_received, next_sent, next_recycled, interrupts, statistics
        );
    }

    static auto fields_of(is<impl::own_interface> auto& value)
    {
        auto& [users, started, initialized] = value;
        return std::tie(users, started, initialized);
    }

    static auto fields_of(is<impl::network_token> auto& value)
    {
        auto& [place, what, until, goal] = value;
        return std::tie(place, what, until, goal);
    }

    static auto fields_of(is<impl::kept_datagram> auto& value)
    {
        auto& [message, until] = value;
        return std::tie(message, until);
    }

    static auto fields_of(is<impl::web_exchange> auto& value)
    {
        auto& [at, server, port, question, unsent, asks_head_only, came, in_body, left] = value;
        return std::tie(at, server, port, question, unsent, asks_head_only, came, in_body, left);
    }

    static auto fields_of(is<impl::network_child> auto& value)
    {
        auto& [kind, handle, configured, udp, tcp, options, dns, name_servers, http, access, managed, groups, port, connection, sent, came, web, tokens] =
            value;

        return std::tie(
            kind,
            handle,
            configured,
            udp,
            tcp,
            options,
            dns,
            name_servers,
            http,
            access,
            managed,
            groups,
            port,
            connection,
            sent,
            came,
            web,
            tokens
        );
    }

    static auto fields_of(is<impl::web_page_loader> auto& value)
    {
        auto& [handle, protocol, behind, page] = value;
        return std::tie(handle, protocol, behind, page);
    }

    static auto fields_of(is<impl::address_notify> auto& value)
    {
        auto& [kind, event] = value;
        return std::tie(kind, event);
    }

    static auto fields_of(is<impl::address_policy> auto& value)
    {
        auto& [policy, asked, opened, notifies] = value;
        return std::tie(policy, asked, opened, notifies);
    }

    static auto fields_of(is<impl::watchdog_timer> auto& value)
    {
        auto& [due, code, text] = value;
        return std::tie(due, code, text);
    }

    static auto fields_of(is<impl::hii_block> auto& value)
    {
        auto& [what, font, number, text, bytes] = value;
        return std::tie(what, font, number, text, bytes);
    }

    static auto fields_of(is<impl::hii_package> auto& value)
    {
        auto& [type, bytes, language, blocks] = value;
        return std::tie(type, bytes, language, blocks);
    }

    static auto fields_of(is<impl::hii_list> auto& value)
    {
        auto& [id, driver, packages] = value;
        return std::tie(id, driver, packages);
    }

    static auto fields_of(is<impl::hii_registration> auto& value)
    {
        auto& [type, id, function, what] = value;
        return std::tie(type, id, function, what);
    }

    static auto fields_of(is<impl::repeated_fault> auto& value)
    {
        auto& [vector, from, address, count] = value;
        return std::tie(vector, from, address, count);
    }

    static auto fields_of(is<impl::stretch> auto& value)
    {
        auto& [length, left, counts_time, next_event, began, event_besides_inputs] = value;
        return std::tie(length, left, counts_time, next_event, began, event_besides_inputs);
    }

    static auto fields_of(is<uefi_observation> auto& value)
    {
        auto& [what, actor, target, address, size, seen, location] = value;
        return std::tie(what, actor, target, address, size, seen, location);
    }

    static auto fields_of(is<uefi_input> auto& value)
    {
        auto& [at, time, what, keys, x, y] = value;
        return std::tie(at, time, what, keys, x, y);
    }

    static auto fields_of(is<uefi_display_size> auto& value)
    {
        auto& [width, height] = value;
        return std::tie(width, height);
    }

    static auto fields_of(is<uefi_state_info> auto& value)
    {
        auto& [build, instructions, clock_start, processor, memory_size, secure_boot, data_partition, ntfs, disk_free_megabytes, display, network, network_image, http_boot, serial_console, tpm, image, load_options, network_fingerprint, image_fingerprint, keys_fingerprint, logo_fingerprint, disk_fingerprint, firmware_fingerprint] =
            value;

        return std::tie(
            build,
            instructions,
            clock_start,
            processor,
            memory_size,
            secure_boot,
            data_partition,
            ntfs,
            disk_free_megabytes,
            display,
            network,
            network_image,
            http_boot,
            serial_console,
            tpm,
            image,
            load_options,
            network_fingerprint,
            image_fingerprint,
            keys_fingerprint,
            logo_fingerprint,
            disk_fingerprint,
            firmware_fingerprint
        );
    }

    namespace
    {
        namespace archive = uefi::archive;

        // A register of a device by the device's name, and how often it was read or written.
        using named_access = std::tuple<std::string, uint64_t, bool, uint64_t>;

        constexpr std::string_view description_section{"the description"};
        constexpr std::string_view processor_section{"the processor"};

        std::string memory_section(const uint64_t address)
        {
            return "the memory at " + uefi::hex(address);
        }

        std::string name_of_this_build()
        {
            return std::string{version::build_id} + (version::modified ? " with changes" : "");
        }

        // Whose a part of a state is that this build does not take. Two builds with changes can have the same name.
        std::string of_build(const std::string& build)
        {
            return build == name_of_this_build()
                ? "none this build takes, although the one that wrote it has the same name, " + build
                : "that of another build, " + build;
        }

        // The build is a value of its own in front, so that every other one can say whose the state is.
        std::vector<std::byte> bytes_of_description(const uefi_state_info& state)
        {
            utils::buffer_serializer buffer{};
            archive::write(buffer, state.build);
            archive::write(buffer, state);

            return buffer.move_buffer();
        }

        // Has a section of the file read by its reader, which takes all of it.
        void read_section(
            uefi::state_file_reader& file,
            const std::string& name,
            const std::string& build,
            const std::function<void(utils::buffer_deserializer&)>& read
        )
        {
            const auto bytes = file.read(name);
            utils::buffer_deserializer buffer{bytes};
            std::string reason{};

            try
            {
                read(buffer);
                reason = buffer.get_remaining_size() == 0 ? "" : "It has more than this build keeps";
            }
            catch (const std::exception& e)
            {
                reason = e.what();
            }

            if (!reason.empty())
            {
                file.fail(name + " in it is " + of_build(build) + " (" + reason + ")");
            }
        }

        uefi_state_info read_description(uefi::state_file_reader& file)
        {
            uefi_state_info state{};
            std::string build{"one that does not say which"};

            read_section(file, std::string{description_section}, build, [&](utils::buffer_deserializer& buffer) {
                archive::read(buffer, build);
                archive::read(buffer, state);
            });

            return state;
        }
    }

    // --[ The parts of a state ]--------------------------------------------------------------------------------------

    // Every member is in a part of a state, or it is known why not: one that is forgotten would only be missed where a
    // machine goes on wrongly. A new member is missed here, by whatever saves a state.
    void uefi_emulator::impl::expect_every_member(const impl& firmware, const std::set<const void*>& known)
    {
        const auto& [MEMBERS_OF_FIRMWARE] = firmware;

        const auto places = [](const auto&... members) {
            return std::array<const void*, sizeof...(members)>{std::addressof(members)...};
        };

        const auto all = places(MEMBERS_OF_FIRMWARE);
        const auto forgotten = std::ranges::find_if(all, [&](const void* member) { return !known.contains(member); });

        if (forgotten != all.end())
        {
            auto names = std::string_view{TEXT_OF(MEMBERS_OF_FIRMWARE)} | std::views::split(std::string_view{", "});
            const auto name = *std::ranges::next(names.begin(), forgotten - all.begin());

            throw std::logic_error(
                "The member " + std::string{name.begin(), name.end()} + " of the firmware is in no part of a state"
            );
        }
    }

    std::vector<uefi_emulator::impl::state_part> uefi_emulator::impl::state_parts()
    {
        std::vector<state_part> parts{};
        std::set<const void*> known{};

        const auto know = [&known](const auto&... members) {
            (known.insert(std::addressof(members)), ...);
        };

        const auto part = [&](const std::string& name, auto&... members) {
            know(members...);

            parts.push_back(
                state_part{
                    .name = name,
                    .write = [members = std::tie(members...)](
                                 utils::buffer_serializer& buffer
                             ) { archive::write(buffer, members); },
                    .read = [members = std::tie(members...)](
                                utils::buffer_deserializer& buffer
                            ) mutable { archive::read(buffer, members); },
                }
            );
        };

        part(
            "the run",
            this->executed,
            this->unfinished,
            this->stretch_is_over,
            this->told_place,
            this->idle_ticks,
            this->halted,
            this->non_maskable_came,
            this->vain_events,
            this->exited_boot_services,
            this->announced_exit
        );

        part(
            "the clock",
            this->started,
            this->time_zone,
            this->daylight,
            this->watchdog,
            this->clock,
            this->monotonic_count,
            this->random_state,
            this->run_time,
            this->idled,
            this->read_time,
            this->first_moment
        );

        part("the calls into the program", this->frames, this->interrupted, this->writer);

        part(
            "the memory map",
            this->map_key,
            this->regions,
            this->pool,
            this->pool_chunks,
            this->free_blocks,
            this->moved_ranges,
            this->converts_pointers,
            this->uses_page_tables
        );

        part(
            "the handles",
            this->handle_order,
            this->handles,
            this->protocol_notifies,
            this->opens,
            this->handle_changes,
            this->change_count
        );

        part("the events", this->events, this->timer_in_service, this->task_priority, this->pending_notifications);
        part("the variables", this->variables, this->variable_rules);
        part("the record of the images", this->image_records, this->image_record_table);
        part("the hash protocols", this->hash_children);
        part("the measurements", this->measurements);

        part(
            "the images",
            this->images,
            this->unloaded_images,
            this->image_count,
            this->image_table_room,
            this->images_changed
        );

        part("the boot manager", this->manager);

        part(
            "the configuration table",
            this->configuration_tables,
            this->configuration_table_count,
            this->attributes_table,
            this->runtime_memory_changed,
            this->capsule_lists,
            this->reset_functions
        );

        part(
            "the display",
            this->display_mode,
            this->text_modes,
            this->text_mode,
            this->text_display_mode,
            this->text_cursor
        );

        part("the packages of strings", this->hii_lists, this->hii_registrations, this->hii_layout);
        part("the partitions", this->boot_device, this->block_devices);
        part("the open files", this->files, this->free_file_objects);
        part("the interrupt controllers", this->apic, this->io_apic, this->held_lines);
        part("the timers", this->event_timer_block, this->event_timer_half);
        part("the power management", this->power, this->reset_control);

        part(
            "the keyboard and the mouse",
            this->input,
            this->timed_inputs,
            this->begun_early,
            this->late_inputs,
            this->console_keys,
            this->console_pointer
        );

        part("the driver of the network card", this->packet_driver, this->frames_to_send, this->opened_interface);
        part("the driver of the serial port", this->port_driver, this->terminal);

        part(
            "the protocols above the network card",
            this->network_children,
            this->addressing,
            this->network_due,
            this->data_to_recycle,
            this->web_loader
        );

        part(
            "the log",
            this->calls,
            this->call_counts,
            this->unreadable_files,
            this->missed_pci_functions,
            this->handled_exceptions,
            this->handled_software_interrupts,
            this->gate_faults,
            this->interrupts_taken,
            this->last_fault,
            this->seen_registers,
            this->seen_ports,
            this->mapped_images,
            this->watch_hits,
            this->samples,
            this->imageless_pages,
            this->imageless_since,
            this->observations,
            this->last_owner_read,
            this->disk_writes,
            this->unknown_disk_commands,
            this->display_users
        );

        parts.push_back({
            .name = "the places no device answers at",
            .write = [this](utils::buffer_serializer& buffer) { archive::write(buffer, this->unanswered); },
            .read = [this](utils::buffer_deserializer& buffer) { this->read_unanswered(buffer); },
        });

        parts.push_back({
            .name = "the firmware's own side of the network",
            .write = [this](utils::buffer_serializer& buffer) { this->network_stack.serialize(buffer); },
            .read = [this](utils::buffer_deserializer& buffer) { this->network_stack.deserialize(buffer); },
        });

        parts.push_back({
            .name = "the PCI bus",
            .write = [this](utils::buffer_serializer& buffer) { this->write_pci_state(buffer); },
            .read = [this](utils::buffer_deserializer& buffer) { this->read_pci_state(buffer); },
        });

        parts.push_back({
            .name = "the accesses of the devices",
            .write = [this](utils::buffer_serializer& buffer) { this->write_device_accesses(buffer); },
            .read = [this](utils::buffer_deserializer& buffer) { this->read_device_accesses(buffer); },
        });

        parts.push_back({
            .name = "the sectors written to the disk",
            .write = [this](utils::buffer_serializer& buffer) { this->disk->serialize(buffer); },
            .read = [this](utils::buffer_deserializer& buffer) { this->disk->deserialize(buffer); },
        });

        for (size_t i = 0; i < this->more_disks.size(); ++i)
        {
            parts.push_back({
                .name = "the sectors written to " + this->name_of_disk(i + 1),
                .write = [&other = *this->more_disks[i]](utils::buffer_serializer& buffer) { other.serialize(buffer); },
                .read =
                    [&other = *this->more_disks[i]](utils::buffer_deserializer& buffer) { other.deserialize(buffer); },
            });
        }

        parts.push_back({
            .name = "the file systems",
            .write = [this](utils::buffer_serializer& buffer) { this->write_file_systems(buffer); },
            .read = [this](utils::buffer_deserializer& buffer) { this->read_file_systems(buffer); },
        });

        for (const auto& device : this->devices)
        {
            parts.push_back({
                .name = "the device " + std::string{device->name()},
                .write = [&device](utils::buffer_serializer& buffer) { device->serialize(buffer); },
                .read = [&device](utils::buffer_deserializer& buffer) { device->deserialize(buffer); },
            });
        }

        // These are written in a way of their own.
        know(
            this->host_memory,
            this->unanswered,
            this->pci_address,
            this->bus_buffers,
            this->pci_functions,
            this->logo_table,
            this->pci_devices,
            this->pci_placement_is_stale,
            this->device_accesses,
            this->disk,
            this->more_disks,
            this->file_systems,
            this->devices,
            this->network_stack
        );

        // These the constructor makes, the same each time, and loading what is watched in the memory.
        know(
            this->memory,
            this->ram_base,
            this->ram_top,
            this->services,
            this->service_at,
            this->boot_stubs,
            this->runtime_stubs,
            this->return_stub,
            this->timer_handler,
            this->timer_stub,
            this->system_table,
            this->boot_services,
            this->runtime_services,
            this->platform_tables,
            this->boot_times,
            this->pci_protocols,
            this->base_code,
            this->child_tables,
            this->child_bindings,
            this->address_settings,
            this->network_handle,
            this->device_memory_base,
            this->pci_memory_base,
            this->register_ranges,
            this->device_ports,
            this->names_of_functions,
            this->legacy_controllers,
            this->interval_timer,
            this->real_time_clock,
            this->serial_port,
            this->tpm,
            this->terminal_handle,
            this->partition,
            this->volume_service,
            this->own_image,
            this->file_services,
            this->keys_fingerprint,
            this->logo_fingerprint,
            this->image_security,
            this->own_file_authentication,
            this->block_services,
            this->disk_services,
            this->block_services2,
            this->disk_services2,
            this->console_out,
            this->text_state,
            this->console_in,
            this->keyboard_handle,
            this->display_handle,
            this->key_event,
            this->extended_key_event,
            this->pointer_event,
            this->adapter,
            this->storage,
            this->graphics_protocol,
            this->graphics_mode,
            this->graphics_information,
            this->program_fingerprint,
            this->watched_slots,
            this->write_watches,
            this->watch_hooks
        );

        // These are of the run and its host and not of the machine.
        know(
            this->owner,
            this->emu,
            this->log,
            this->settings,
            this->callbacks,
            this->next_input,
            this->next_input_by_time,
            this->waits_for_input,
            this->tasks,
            this->begun_digests,
            this->looked_after,
            this->owed_to_host,
            this->in_stretch,
            this->paused,
            this->incomplete,
            this->names_from_state,
            this->next_state,
            this->should_stop,
            this->exit_status,
            this->stop_reason,
            this->was_reset,
            this->kept_capsules,
            this->image_table
        );

        expect_every_member(*this, known);

        return parts;
    }

    void uefi_emulator::impl::write_pci_state(utils::buffer_serializer& buffer) const
    {
        archive::write(buffer, this->pci_address);
        archive::write(buffer, this->bus_buffers);

        for (const auto& function : this->pci_functions)
        {
            archive::write(buffer, std::tie(function.device, function.function, function.space, function.reported));
        }

        for (const auto& device : this->pci_devices)
        {
            archive::write(buffer, std::tie(device.windows, device.reasons));
        }

        archive::write(buffer, this->pci_placement_is_stale);
    }

    void uefi_emulator::impl::read_pci_state(utils::buffer_deserializer& buffer)
    {
        archive::read(buffer, this->pci_address);
        archive::read(buffer, this->bus_buffers);

        for (auto& function : this->pci_functions)
        {
            const auto [device, number, space, reported] =
                archive::read<std::tuple<uint8_t, uint8_t, decltype(function.space), uint32_t>>(buffer);

            if (device != function.device || number != function.function)
            {
                throw std::runtime_error("The PCI bus has other functions");
            }

            function.space = space;
            function.reported = reported;
        }

        for (auto& device : this->pci_devices)
        {
            const auto [windows, reasons] = archive::read<std::tuple<decltype(device.windows), uint32_t>>(buffer);

            for (size_t i = 0; i < device.windows.size(); ++i)
            {
                this->map_pci_window(device, i, windows.at(i));
            }

            device.reasons = reasons;
        }

        archive::read(buffer, this->pci_placement_is_stale);
    }

    void uefi_emulator::impl::write_file_systems(utils::buffer_serializer& buffer) const
    {
        archive::write(buffer, this->file_systems.size());

        for (const auto& own : this->file_systems)
        {
            archive::write(buffer, std::tie(own.handle, own.protocol, own.place, own.boot_sector));
        }
    }

    void uefi_emulator::impl::read_file_systems(utils::buffer_deserializer& buffer)
    {
        this->file_systems.resize(archive::read<size_t>(buffer));

        for (auto& own : this->file_systems)
        {
            auto members = std::tie(own.handle, own.protocol, own.place, own.boot_sector);
            archive::read(buffer, members);
            this->make_volume(own);
        }
    }

    std::string_view uefi_emulator::impl::what_prevents_saving() const
    {
        if (!this->begun_digests.empty())
        {
            return "a digest that the program has begun with EFI_HASH2_PROTOCOL is not finished";
        }

        const auto is_own_work = [](const step& next) {
            return std::holds_alternative<own_work>(next);
        };

        const auto has_own_work = [&](const frame& call) {
            return std::ranges::any_of(call.then, is_own_work);
        };

        if (!this->tasks.empty() || std::ranges::any_of(this->frames, has_own_work))
        {
            return "the firmware waits for a function of the program";
        }

        return {};
    }

    bool uefi_emulator::impl::state_is_due() const
    {
        const auto& states = this->settings.state_at;
        return this->next_state < states.size() && states[this->next_state] <= this->executed_instructions();
    }

    uint64_t uefi_emulator::impl::up_to_next_state(const uint64_t instructions) const
    {
        // One that is due already waits for the end of the stretch.
        const auto& states = this->settings.state_at;
        const auto place = this->executed_instructions();

        const auto next = std::upper_bound(
            states.begin() + static_cast<ptrdiff_t>(this->next_state), states.end(), place
        );

        return next == states.end() ? instructions : std::min(instructions, *next - place);
    }

    void uefi_emulator::impl::hand_over_due_states()
    {
        while (this->state_is_due() && this->what_prevents_saving().empty())
        {
            const auto at = this->settings.state_at[this->next_state++];

            if (this->callbacks.on_state)
            {
                this->callbacks.on_state(at);
            }
        }
    }

    void uefi_emulator::impl::read_unanswered(utils::buffer_deserializer& buffer)
    {
        for (const auto& [address, size] : archive::read<decltype(this->unanswered)>(buffer))
        {
            this->map_unanswered(address, size);
        }
    }

    void uefi_emulator::impl::write_device_accesses(utils::buffer_serializer& buffer) const
    {
        std::vector<named_access> accesses{};

        for (const auto& [access, count] : this->device_accesses)
        {
            const auto& [offset, write, device] = access;
            accesses.emplace_back(device, offset, write, count);
        }

        archive::write(buffer, accesses);
    }

    void uefi_emulator::impl::read_device_accesses(utils::buffer_deserializer& buffer)
    {
        this->device_accesses.clear();

        for (auto& [device, offset, write, count] : archive::read<std::vector<named_access>>(buffer))
        {
            const auto name = this->names_from_state.insert(std::move(device)).first;
            this->device_accesses[{offset, write, *name}] = count;
        }
    }

    // --[ The file ]--------------------------------------------------------------------------------------------------

    uefi_state_info uefi_emulator::impl::describe_state() const
    {
        // Where the firmware's tables lie and which functions are behind its services is what the program of a state
        // has seen, and what is made again and not in the state.
        uefi::fingerprint firmware{};

        for (const auto address : {
                 this->keyboard_handle,    this->display_handle,
                 this->return_stub,        this->timer_handler,
                 this->timer_stub,         this->system_table,
                 this->boot_services,      this->runtime_services,
                 this->volume_service,     this->file_services,
                 this->block_services,     this->disk_services,
                 this->block_services2,    this->disk_services2,
                 this->console_out,        this->text_state,
                 this->console_in,         this->key_event,
                 this->extended_key_event, this->pointer_event,
                 this->platform_tables,    this->boot_times,
                 this->pci_memory_base,    this->graphics_protocol,
                 this->graphics_mode,      this->graphics_information,
                 this->image_security,     this->image_table,
                 this->own_image,
             })
        {
            firmware.add(address);
        }

        for (const auto& [address, function] : this->pci_protocols)
        {
            firmware.add(address);
        }

        for (const auto& [address, service] : this->service_at)
        {
            firmware.add(address);
            firmware.add(std::as_bytes(std::span{this->services[service].name}));
        }

        return uefi_state_info{
            .build = name_of_this_build(),
            .instructions = this->executed_instructions(),
            .clock_start =
                std::chrono::duration_cast<std::chrono::nanoseconds>(this->started.time_since_epoch()).count(),
            .processor = this->emu.processor_make(),
            .memory_size = this->ram_top,
            .secure_boot = this->settings.secure_boot,
            .data_partition = this->settings.data_partition,
            .ntfs = this->settings.ntfs,
            .disk_free_megabytes = this->settings.disk_free_megabytes,
            .display = this->settings.display,
            .network = this->settings.network,
            .network_image = this->image_on_network(),
            .http_boot = this->settings.http_boot,
            .serial_console = this->settings.serial_console,
            .tpm = this->settings.tpm,
            .image = utf8_path_string(this->given_file().filename()),
            .load_options = this->settings.load_options,
            .network_fingerprint = uefi::fingerprint_of_files(this->settings.network_files),
            .image_fingerprint = this->program_fingerprint,
            .keys_fingerprint = this->keys_fingerprint,
            .logo_fingerprint = this->logo_fingerprint,
            .disk_fingerprint = this->fingerprint_of_disks(),
            .firmware_fingerprint = firmware.value(),
        };
    }

    void uefi_emulator::impl::check_state(const uefi_state_info& state) const
    {
        const auto own = this->describe_state();

        const auto fits = [](const bool fit, const std::string& what) {
            if (!fit)
            {
                throw std::runtime_error("The state is of another machine: " + what);
            }
        };

        const auto with = [](const bool has, const std::string& what) {
            return (has ? "with " : "without ") + what;
        };

        const auto start_of = [](const uefi_state_info& machine) {
            return machine.network_image.empty() ? std::string{"from its disk"}
                                                 : std::string{"from the network, by "}
                    + (machine.http_boot ? "HTTP" : "TFTP") + ", with " + machine.network_image;
        };

        constexpr uint64_t megabyte = 0x100000;

        fits(
            state.memory_size == own.memory_size,
            "it has " + std::to_string(state.memory_size / megabyte) + " MiB of memory, and this one "
                + std::to_string(own.memory_size / megabyte)
        );

        fits(state.processor == own.processor, "its processor is one of the other make");

        fits(
            state.display == own.display,
            "its display was made for " + std::to_string(state.display.width) + "x"
                + std::to_string(state.display.height) + " pixels"
        );

        fits(state.network == own.network, "it was started " + with(state.network, "a network card"));
        fits(start_of(state) == start_of(own), "it was started " + start_of(state) + ", and this one " + start_of(own));

        fits(
            state.network_fingerprint == own.network_fingerprint,
            state.network_fingerprint == 0 ? "its network handed out no files"
                : own.network_fingerprint == 0
                ? "its network handed out the files of a directory, and that of this one hands out none"
                : "the files its network handed out were those of another directory, or of this one before something "
                  "in it changed"
        );

        fits(
            state.serial_console == own.serial_console,
            "it was started " + with(state.serial_console, "the firmware's console on its serial port")
        );

        fits(state.tpm == own.tpm, "it was started " + with(state.tpm, "a TPM"));
        fits(state.secure_boot == own.secure_boot, "it was started " + with(state.secure_boot, "secure boot"));

        fits(
            state.keys_fingerprint == own.keys_fingerprint,
            state.keys_fingerprint == 0 ? "it was started without keys of secure boot"
                                        : "it was started with keys of secure boot, and these are others or none"
        );

        fits(
            state.logo_fingerprint == own.logo_fingerprint,
            state.logo_fingerprint == 0 ? "it was started without a boot logo"
                                        : "it was started with a boot logo, and this one has another or none"
        );

        fits(
            state.image_fingerprint == own.image_fingerprint,
            "its boot program is " + state.image + ", and " + own.image + " is another one or has changed since"
        );

        fits(
            state.load_options == own.load_options,
            "its boot program was started with other load options, \"" + uefi::to_utf8(state.load_options) + "\""
        );

        fits(
            state.disk_fingerprint == own.disk_fingerprint,
            this->settings.disk_image.empty()
                ? "its disk was made from another directory, or from this one before something in it changed, or "
                  "otherwise ("
                    + with(state.data_partition, "a partition of basic data") + ", " + with(state.ntfs, "NTFS") + ", "
                    + std::to_string(state.disk_free_megabytes) + " MiB more of free space)"
                : std::string{"its disk is another one than the disk image, or the disk image has changed since"}
        );

        fits(state.firmware_fingerprint == own.firmware_fingerprint, "its firmware is " + of_build(state.build));

        fits(
            !this->settings.clock_start || state.clock_start == own.clock_start,
            "its clock began at " + std::to_string(state.clock_start / 1'000'000'000) + " seconds since 1970"
        );
    }

    void uefi_emulator::impl::save_state(const std::filesystem::path& file)
    {
        if (this->in_stretch)
        {
            throw std::runtime_error("The machine cannot be saved in the middle of an instruction");
        }

        if (this->incomplete || (this->should_stop && !this->paused))
        {
            throw std::runtime_error("The program is over, and the machine has nothing to go on with");
        }

        if (const auto reason = this->what_prevents_saving(); !reason.empty())
        {
            throw std::runtime_error("The machine cannot be saved, since " + std::string{reason});
        }

        // What is written there changes what the state has to fit, and no machine goes on from it.
        for (const auto& written : {file, this->settings.variable_file, this->settings.tpm_state})
        {
            const auto on_disk = is_on_uefi_disk(this->settings, written);

            if (on_disk || is_on_uefi_network(this->settings, written))
            {
                throw std::runtime_error(
                    "The machine cannot be saved with " + utf8_path_string(written) + " in the directory "
                    + (on_disk ? "its disk is made from" : "whose files its network hands out")
                );
            }
        }

        this->late_inputs = this->inputs_that_are_late();

        uefi::state_file_writer output{file};
        output.add(description_section, bytes_of_description(this->describe_state()));
        output.add(processor_section, this->emu.save_processor());

        for (const auto& [address, memory_of_host] : this->host_memory)
        {
            output.add(memory_section(address), std::as_bytes(std::span{memory_of_host.data(), memory_of_host.size()}));
        }

        for (const auto& part : this->state_parts())
        {
            utils::buffer_serializer buffer{};
            part.write(buffer);
            output.add(part.name, buffer.get_buffer());
        }

        output.finish();
    }

    void uefi_emulator::impl::load_state(const std::filesystem::path& file)
    {
        if (this->in_stretch)
        {
            throw std::runtime_error("The machine cannot become another in the middle of an instruction");
        }

        uefi::state_file_reader reader{file};
        const auto description = read_description(reader);

        this->check_state(description);

        const auto parts = this->state_parts();
        auto expected = std::set<std::string>{std::string{description_section}, std::string{processor_section}};

        std::ranges::transform(this->host_memory, std::inserter(expected, expected.end()), [](const auto& entry) {
            return memory_section(entry.first);
        });

        std::ranges::transform(parts, std::inserter(expected, expected.end()), &state_part::name);

        for (const auto& name : reader.sections())
        {
            if (expected.erase(name) == 0)
            {
                reader.fail(
                    "it has " + name + ", which this build knows nothing of: it is " + of_build(description.build)
                );
            }
        }

        if (!expected.empty())
        {
            reader.fail(
                "it does not have " + *expected.begin() + ", which this build keeps in one: it is "
                + of_build(description.build)
            );
        }

        // From here on the machine is neither what it was nor what it is to be, until all of it is there.
        this->incomplete = true;
        this->tasks.clear();
        this->frames.clear();
        this->begun_digests.clear();
        std::ranges::for_each(this->images, [this](const auto& loaded) { this->write_watches.erase(loaded->base); });

        // The protocols that can be at other places, or be others. Those of a state that was not loaded to its end are
        // not watched.
        const auto forget = [this](const uint64_t object) {
            const auto watch = this->write_watches.find(object);

            if (watch == this->write_watches.end())
            {
                return;
            }

            this->watched_slots.erase(
                this->watched_slots.lower_bound(object), this->watched_slots.lower_bound(object + watch->second.size)
            );

            this->write_watches.erase(watch);
        };

        std::ranges::for_each(this->file_objects(), forget);
        std::ranges::for_each(this->file_systems | std::views::transform(&file_system::protocol), forget);
        std::ranges::for_each(this->block_devices | std::views::keys, forget);

        this->images.clear();
        this->watch_hooks.clear();

        // One device can be in the state where another one is in a machine that has just been made.
        this->forget_places();

        for (const auto& part : parts)
        {
            read_section(reader, part.name, description.build, part.read);
        }

        if (this->frames.empty() || !this->what_prevents_saving().empty())
        {
            reader.fail("its calls into the program are none a machine is saved with");
        }

        for (auto& [address, memory_of_host] : this->host_memory)
        {
            memory_of_host.clear();

            reader.read(
                memory_section(address), std::as_writable_bytes(std::span{memory_of_host.data(), memory_of_host.size()})
            );
        }

        if (!this->emu.restore_processor(reader.read(processor_section)))
        {
            reader.fail("the processor in it is " + of_build(description.build));
        }

        this->finish_loading();
        this->incomplete = false;
    }

    // What is not in a state, because it is of the host or follows from the settings, for the machine that came from
    // one.
    void uefi_emulator::impl::finish_loading()
    {
        if (!this->variable_rules.save())
        {
            this->fail_to_keep_variables();
        }

        if (this->tpm)
        {
            this->tpm->keep();
        }

        for (const auto& loaded : this->images)
        {
            this->watch_writes_into(*loaded);
            this->watch_places_in(loaded->name, loaded->base);
        }

        std::ranges::for_each(this->file_objects(), [this](const uint64_t object) { this->watch_file_object(object); });

        std::ranges::for_each(this->file_systems, [this](const file_system& own) {
            this->watch_file_system(own.protocol);
        });

        std::ranges::for_each(this->block_devices, [this](const auto& own) {
            this->watch_block_device(own.first, own.second);
        });

        for (const auto& [base, mapped] : this->mapped_images)
        {
            this->watch_places_in(mapped.second, base);
        }

        this->watch_addresses();
        this->update_watches();

        this->should_stop = false;
        this->paused = false;
        this->stop_reason.clear();
        this->exit_status.reset();
        this->looked_after = this->executed;

        const auto& states = this->settings.state_at;

        this->next_state = static_cast<size_t>(
            std::ranges::upper_bound(states, this->executed_instructions()) - states.begin()
        );

        this->leave_out_past_inputs();
    }

    void uefi_emulator::save_state(const std::filesystem::path& file) const
    {
        this->impl_->save_state(file);
    }

    std::string_view uefi_emulator::why_state_waits() const
    {
        return this->impl_->state_is_due() ? this->impl_->what_prevents_saving() : std::string_view{};
    }

    void uefi_emulator::load_state(const std::filesystem::path& file)
    {
        this->impl_->load_state(file);
    }

    bool is_on_uefi_disk(const uefi_settings& settings, const std::filesystem::path& file)
    {
        return settings.disk_image.empty() && !file.empty() && uefi::is_below(uefi::served_directory(settings), file);
    }

    bool is_on_uefi_network(const uefi_settings& settings, const std::filesystem::path& file)
    {
        const auto directory = uefi::shared_directory(settings);
        return !directory.empty() && !file.empty() && uefi::is_below(directory, file);
    }

    uefi_state_info read_uefi_state_info(const std::filesystem::path& file)
    {
        uefi::state_file_reader reader{file};
        return read_description(reader);
    }
}
