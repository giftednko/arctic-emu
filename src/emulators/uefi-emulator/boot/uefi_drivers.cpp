#include "../uefi_internal.hpp"

#include <algorithm>
#include <ranges>

// The driver model: who has which protocol of which handle open, and the drivers that are brought to the controllers
// they support (UEFI 2.10, 7.3.9 to 7.3.13, and chapter 11).

namespace sogen
{
    namespace
    {
        namespace opened = uefi::open_protocol;

        // EFI_DRIVER_BINDING_PROTOCOL
        constexpr uint64_t supported_slot = 0x00;
        constexpr uint64_t start_slot = 0x08;
        constexpr uint64_t stop_slot = 0x10;
        constexpr uint64_t version_field = 0x18;
        constexpr uint64_t image_field = 0x20;

        constexpr bool failed(const uefi::status status)
        {
            return (status & uefi::error_bit) != 0;
        }

        void add_once(std::vector<uint64_t>& list, const uint64_t entry)
        {
            if (std::ranges::find(list, entry) == list.end())
            {
                list.push_back(entry);
            }
        }
    }

    // --[ The firmware's work
    // ]-----------------------------------------------------------------------------------------

    guest_task<uefi::status> uefi_emulator::impl::conclude(guest_task<uefi::status> task)
    {
        const auto status = co_await task;
        this->run_notifications({answer{status}});

        co_return status;
    }

    void uefi_emulator::impl::run_task(guest_task<uefi::status> task)
    {
        this->tasks.push_back(this->conclude(std::move(task)));
        this->tasks.back().start();
        this->end_tasks();
    }

    uefi::status uefi_emulator::impl::run_task(call& c, guest_task<uefi::status> task)
    {
        c.deferred = true;
        this->run_task(std::move(task));

        return uefi::success;
    }

    void uefi_emulator::impl::end_tasks()
    {
        std::exception_ptr error{};

        for (auto task = this->tasks.begin(); task != this->tasks.end();)
        {
            if (!task->is_over())
            {
                ++task;
                continue;
            }

            error = error ? error : task->error();
            task = this->tasks.erase(task);
        }

        if (error)
        {
            std::rethrow_exception(error);
        }
    }

    // --[ Who has what open ]-----------------------------------------------------------------------------------------

    void uefi_emulator::impl::note_open(const protocol_open& wanted)
    {
        const auto same = std::ranges::find_if(this->opens, [&](const protocol_open& entry) {
            return entry.is_of(wanted.handle, wanted.protocol) && entry.agent == wanted.agent
                && entry.controller == wanted.controller && entry.attributes == wanted.attributes;
        });

        if (same != this->opens.end())
        {
            ++same->count;
        }
        else if (wanted.agent != 0)
        {
            this->opens.push_back(wanted);
        }
    }

    // What OpenProtocol answers to a wish as things are, before a driver is stopped for it.
    uefi::status uefi_emulator::impl::judge_open(const protocol_open& wanted) const
    {
        const auto has_agent = this->handles.contains(wanted.agent);
        const auto has_controller = this->handles.contains(wanted.controller);
        const auto by_driver = (wanted.attributes & opened::by_driver) != 0;
        const auto exclusive = (wanted.attributes & opened::exclusive) != 0;

        switch (wanted.attributes)
        {
        case opened::by_handle_protocol:
        case opened::get:
        case opened::test:
            break;

        case opened::by_child_controller:
            if (!has_agent || !has_controller || wanted.controller == wanted.handle)
            {
                return uefi::invalid_parameter;
            }

            break;

        case opened::by_driver:
        case opened::by_driver | opened::exclusive:
            if (!has_agent || !has_controller)
            {
                return uefi::invalid_parameter;
            }

            break;

        case opened::exclusive:
            if (!has_agent)
            {
                return uefi::invalid_parameter;
            }

            break;

        default:
            return uefi::invalid_parameter;
        }

        if (!this->handles.contains(wanted.handle))
        {
            return uefi::invalid_parameter;
        }

        if (!this->find_protocol(wanted.handle, wanted.protocol))
        {
            return uefi::unsupported;
        }

        const auto is_open = [&](const auto& matches) {
            return std::ranges::any_of(this->opens, [&](const protocol_open& entry) {
                return entry.is_of(wanted.handle, wanted.protocol) && matches(entry);
            });
        };

        const auto is_open_with = [&](const uint32_t attribute) {
            return is_open([attribute](const protocol_open& entry) { return (entry.attributes & attribute) != 0; });
        };

        if (by_driver && is_open([&](const protocol_open& entry) {
                return entry.agent == wanted.agent && entry.controller == wanted.controller
                    && entry.attributes == wanted.attributes;
            }))
        {
            return uefi::already_started;
        }

        if (((by_driver || exclusive) && is_open_with(opened::exclusive))
            || (by_driver && !exclusive && is_open_with(opened::by_driver)))
        {
            return uefi::access_denied;
        }

        return uefi::success;
    }

    guest_task<uefi::status> uefi_emulator::impl::open_protocol(
        protocol_open wanted,
        const uint64_t result,
        std::string caller
    )
    {
        const auto test = wanted.attributes == opened::test;
        auto status = result == 0 && !test ? uefi::invalid_parameter : this->judge_open(wanted);

        // Who wants it alone has the driver that manages it stopped, which may take the protocol away with it.
        if (status == uefi::success && (wanted.attributes & opened::exclusive) != 0)
        {
            status = co_await this->stop_drivers(wanted.handle, wanted.protocol) ? this->judge_open(wanted)
                                                                                 : uefi::access_denied;
        }

        if (status == uefi::success)
        {
            this->note_open(wanted);
        }
        else if (status == uefi::unsupported)
        {
            this->log.info(
                "UEFI: %s asked a handle for the protocol %s, which it does not have\n",
                caller.c_str(),
                uefi::name_of(wanted.protocol).c_str()
            );
        }

        const auto is_there = status == uefi::success || status == uefi::already_started;

        if (!test && (is_there || status == uefi::unsupported))
        {
            this->write<uint64_t>(result, this->find_protocol(wanted.handle, wanted.protocol).value_or(0));
        }

        if (!test && is_there)
        {
            this->note_protocol_user(wanted.protocol, caller);
        }

        co_return status;
    }

    uefi::status uefi_emulator::impl::close_protocol(const protocol_open& closed)
    {
        if (!this->handles.contains(closed.handle) || !this->handles.contains(closed.agent)
            || (closed.controller != 0 && !this->handles.contains(closed.controller)))
        {
            return uefi::invalid_parameter;
        }

        const auto count = std::erase_if(this->opens, [&](const protocol_open& entry) {
            return entry.is_of(closed.handle, closed.protocol) && entry.agent == closed.agent
                && entry.controller == closed.controller;
        });

        return count != 0 ? uefi::success : uefi::not_found;
    }

    guest_task<bool> uefi_emulator::impl::stop_drivers(const uint64_t handle, const uefi::guid protocol)
    {
        const auto is_managed = [&](const protocol_open& entry) {
            return entry.is_of(handle, protocol) && (entry.attributes & opened::by_driver) != 0;
        };

        for (;;)
        {
            const auto driver = std::ranges::find_if(this->opens, is_managed);

            if (driver == this->opens.end())
            {
                co_return true;
            }

            const auto agent = driver->agent;
            const auto status = co_await this->disconnect_controller(handle, agent, 0);

            const auto holds_on = std::ranges::any_of(this->opens, [&](const protocol_open& entry) {
                return is_managed(entry) && entry.agent == agent;
            });

            if (failed(status) || holds_on)
            {
                co_return false;
            }
        }
    }

    guest_task<uefi::status> uefi_emulator::impl::free_protocol(
        const uint64_t handle,
        const uefi::guid protocol,
        const uint64_t interface
    )
    {
        if (co_await this->stop_drivers(handle, protocol))
        {
            constexpr auto passing = opened::by_handle_protocol | opened::get | opened::test;

            std::erase_if(this->opens, [&](const protocol_open& entry) {
                return entry.is_of(handle, protocol) && (entry.attributes & passing) != 0;
            });

            if (std::ranges::none_of(this->opens, [&](const protocol_open& entry) {
                    return entry.is_of(handle, protocol);
                }))
            {
                co_return this->find_protocol(handle, protocol) == interface ? uefi::success : uefi::not_found;
            }
        }

        // It stays, and so do its drivers.
        co_await this->connect_controller(handle, {}, 0, true);

        co_return uefi::access_denied;
    }

    guest_task<uefi::status> uefi_emulator::impl::take_protocol_away(
        const uint64_t handle,
        const uefi::guid protocol,
        const uint64_t interface
    )
    {
        const auto status = co_await this->free_protocol(handle, protocol, interface);
        co_return status == uefi::success ? this->uninstall_protocol(handle, protocol, interface) : status;
    }

    guest_task<uefi::status> uefi_emulator::impl::take_protocols_away(const uint64_t handle, const protocol_list wanted)
    {
        for (auto entry = wanted.begin(); entry != wanted.end(); ++entry)
        {
            if (co_await this->take_protocol_away(handle, entry->first, entry->second) == uefi::success)
            {
                continue;
            }

            // All of them or none, and one status for whatever kept one of them (UEFI 2.10, 7.3.18).
            for (auto gone = wanted.begin(); gone != entry; ++gone)
            {
                auto same_handle = handle;
                this->install_protocol(same_handle, gone->first, gone->second);
            }

            co_return uefi::invalid_parameter;
        }

        co_return uefi::success;
    }

    guest_task<uefi::status> uefi_emulator::impl::replace_protocol(
        const uint64_t handle,
        const uefi::guid protocol,
        const uint64_t interface,
        const uint64_t replacement
    )
    {
        if (const auto status = co_await this->free_protocol(handle, protocol, interface); status != uefi::success)
        {
            co_return status;
        }

        for (auto& [id, place] : this->handles.at(handle))
        {
            place = id == protocol ? replacement : place;
        }

        this->announce_protocol(handle, protocol);
        co_await this->connect_controller(handle, {}, 0, true);

        co_return uefi::success;
    }

    // --[ Drivers and controllers ]-----------------------------------------------------------------------------------

    guest_task<std::vector<uint64_t>> uefi_emulator::impl::drivers_for(
        const uint64_t controller,
        std::vector<uint64_t> preferred
    )
    {
        const auto binding_of = [this](const uint64_t handle) {
            return this->find_protocol(handle, uefi::guids::driver_binding);
        };

        auto order = std::move(preferred);

        // Then the drivers the platform names for the controller, those of a family, which says which of them comes
        // first, and the ones the bus names. The platform and the bus have the handles of images.
        const auto place = this->allocate_pool(uefi::boot_services_data, sizeof(uint64_t));

        const auto add_named = [&] {
            for (const auto handle : this->handles_with(uefi::guids::driver_binding))
            {
                if (this->read<uint64_t>(*binding_of(handle) + image_field) == this->read<uint64_t>(place))
                {
                    add_once(order, handle);
                }
            }
        };

        constexpr size_t most_names = 0x100;

        const auto platforms = this->handles_with(uefi::guids::platform_driver_override);

        const auto platform = platforms.empty()
            ? std::nullopt
            : this->find_protocol(platforms.front(), uefi::guids::platform_driver_override);

        const auto bus = this->find_protocol(controller, uefi::guids::bus_specific_driver_override);

        if (platform && place != 0)
        {
            this->write<uint64_t>(place, 0);

            for (size_t i = 0; i < most_names
                 && !failed(co_await guest_call{
                     *this,
                     this->read<uint64_t>(*platform),
                     {*platform, controller, place},
                 });
                 ++i)
            {
                add_named();
            }
        }

        std::vector<std::pair<uint32_t, uint64_t>> families{};

        for (const auto handle : this->handles_with(uefi::guids::driver_family_override))
        {
            const auto family = this->find_protocol(handle, uefi::guids::driver_family_override);

            if (family && binding_of(handle))
            {
                const auto version = co_await guest_call{*this, this->read<uint64_t>(*family), {*family}};
                families.emplace_back(static_cast<uint32_t>(version), handle);
            }
        }

        std::ranges::stable_sort(families, std::ranges::greater{}, &std::pair<uint32_t, uint64_t>::first);
        std::ranges::for_each(families, [&](const auto& driver) { add_once(order, driver.second); });

        if (bus && place != 0)
        {
            this->write<uint64_t>(place, 0);

            for (size_t i = 0;
                 i < most_names && !failed(co_await guest_call{*this, this->read<uint64_t>(*bus), {*bus, place}});
                 ++i)
            {
                add_named();
            }
        }

        this->free_pool(place);

        // Then all the others, the highest version first.
        auto rest = this->handles_with(uefi::guids::driver_binding);

        std::ranges::stable_sort(rest, std::ranges::greater{}, [&](const uint64_t handle) {
            return this->read<uint32_t>(*binding_of(handle) + version_field);
        });

        std::ranges::for_each(rest, [&](const uint64_t handle) { add_once(order, handle); });

        co_return order;
    }

    guest_task<uefi::status> uefi_emulator::impl::connect_drivers(
        const uint64_t controller,
        const std::vector<uint64_t> preferred,
        const uint64_t remaining_path
    )
    {
        auto drivers = co_await this->drivers_for(controller, preferred);
        auto one_started = false;

        for (auto found = true; found;)
        {
            found = false;

            for (auto driver = drivers.begin(); driver != drivers.end() && !found; ++driver)
            {
                const auto binding = this->find_protocol(*driver, uefi::guids::driver_binding);

                if (!binding
                    || failed(
                        co_await guest_call{
                            *this,
                            this->read<uint64_t>(*binding + supported_slot),
                            {*binding, controller, remaining_path},
                        }
                    ))
                {
                    continue;
                }

                // Each driver has one try, and those before it may support the controller now.
                found = true;

                const auto status = co_await guest_call{
                    *this,
                    this->read<uint64_t>(*binding + start_slot),
                    {*binding, controller, remaining_path},
                };

                one_started = one_started || !failed(status);
                drivers.erase(driver);
                break;
            }
        }

        const auto nothing_remains = remaining_path != 0
            && this->read<uint8_t>(remaining_path) == uefi::device_path::type_end
            && this->read<uint8_t>(remaining_path + 1) == uefi::device_path::subtype_end_entire;

        co_return one_started || nothing_remains ? uefi::success : uefi::not_found;
    }

    std::vector<uint64_t> uefi_emulator::impl::children_of(
        const uint64_t controller,
        const std::optional<uint64_t> driver
    ) const
    {
        std::vector<uint64_t> children{};

        for (const auto& entry : this->opens)
        {
            if (entry.handle == controller && (entry.attributes & opened::by_child_controller) != 0
                && entry.agent == driver.value_or(entry.agent))
            {
                add_once(children, entry.controller);
            }
        }

        return children;
    }

    guest_task<uefi::status> uefi_emulator::impl::connect_controller(
        const uint64_t controller,
        const std::vector<uint64_t> preferred,
        const uint64_t remaining_path,
        const bool recursive
    )
    {
        if (!this->handles.contains(controller))
        {
            co_return uefi::invalid_parameter;
        }

        if (this->handles_with(uefi::guids::driver_binding).empty())
        {
            co_return uefi::not_found;
        }

        const auto status = co_await this->connect_drivers(controller, preferred, remaining_path);

        if (!recursive)
        {
            co_return status;
        }

        // Each controller comes once, since a program can give it several parents and make it a child of its own
        // children. There is no task inside another for each level: a chain that is given up would take them apart on
        // the host's stack.
        std::set<uint64_t> connected{controller};
        std::vector<uint64_t> to_come{};

        const auto add_children_of = [&](const uint64_t parent) {
            const auto children = this->children_of(parent);
            to_come.insert(to_come.end(), children.rbegin(), children.rend());
        };

        add_children_of(controller);

        while (!to_come.empty())
        {
            const auto child = to_come.back();

            to_come.pop_back();

            if (this->handles.contains(child) && connected.insert(child).second)
            {
                co_await this->connect_drivers(child, {}, 0);
                add_children_of(child);
            }
        }

        co_return status;
    }

    guest_task<uefi::status> uefi_emulator::impl::disconnect_controller(
        const uint64_t controller,
        const uint64_t driver,
        const uint64_t child
    )
    {
        if (!this->handles.contains(controller) || (child != 0 && !this->handles.contains(child)))
        {
            co_return uefi::invalid_parameter;
        }

        const auto managers = [&] {
            return this->opens | std::views::filter([controller](const protocol_open& entry) {
                       return entry.handle == controller && (entry.attributes & opened::by_driver) != 0;
                   });
        };

        std::vector<uint64_t> drivers{};

        if (driver != 0)
        {
            drivers.push_back(driver);
        }
        else
        {
            std::ranges::for_each(managers(), [&](const protocol_open& entry) { add_once(drivers, entry.agent); });
        }

        // Nothing to do is a success (UEFI 2.10, 7.3.13). For a child that no driver of the controller has made the
        // specification has no status, and EDK II this one.
        auto status = uefi::success;
        auto one_stopped = false;

        for (const auto agent : drivers)
        {
            const auto binding = this->find_protocol(agent, uefi::guids::driver_binding);

            if (!binding)
            {
                co_return uefi::invalid_parameter;
            }

            if (std::ranges::none_of(managers(), [agent](const protocol_open& entry) { return entry.agent == agent; }))
            {
                continue;
            }

            auto children = this->children_of(controller, agent);

            if (child != 0 && std::ranges::find(children, child) == children.end())
            {
                status = status == uefi::success ? uefi::not_found : status;
                continue;
            }

            const auto all = children.size();

            if (child != 0)
            {
                children = {child};
            }

            uefi::status stopped{};
            const auto stop_function = this->read<uint64_t>(*binding + stop_slot);

            if (!children.empty())
            {
                const auto list = this->allocate_pool(uefi::boot_services_data, children.size() * sizeof(uint64_t));

                if (list == 0)
                {
                    co_return uefi::out_of_resources;
                }

                this->write_memory(list, children.data(), children.size() * sizeof(uint64_t));
                stopped = co_await guest_call{*this, stop_function, {*binding, controller, children.size(), list}};
                this->free_pool(list);
            }

            if (!failed(stopped) && children.size() == all)
            {
                stopped = co_await guest_call{*this, stop_function, {*binding, controller, 0, 0}};
            }

            status = failed(stopped) ? uefi::device_error : status;
            one_stopped = one_stopped || !failed(stopped);
        }

        co_return one_stopped ? uefi::success : status;
    }

    guest_task<uefi::status> uefi_emulator::impl::connect_changed(const uint64_t since, const uefi::status status)
    {
        std::vector<uint64_t> changed{};

        for (const auto handle : this->handle_order)
        {
            const auto change = this->handle_changes.find(handle);

            if (change != this->handle_changes.end() && change->second > since)
            {
                changed.push_back(handle);
            }
        }

        for (const auto handle : changed)
        {
            co_await this->connect_controller(handle, {}, 0, true);
        }

        co_return status;
    }
}
