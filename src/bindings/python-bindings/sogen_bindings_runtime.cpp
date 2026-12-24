#include <nanobind/nanobind.h>
#include <nanobind/stl/array.h>

#include <platform/platform.hpp>
#include "sogen_internal.hpp"
#include <windows_emulator.hpp>
#include <threads/instrumentation_callback.hpp>
#include <algorithm>
#include <stdexcept>
#include <vector>

namespace sogen::py
{
    namespace
    {
        nb::dict service_external_file(
            sogen_process_context& self,
            const std::string& operation,
            const uint64_t value,
            const uint32_t length,
            const uint32_t information_class,
            const int64_t offset
        )
        {
            if (length > 65536 || (operation != "file_query" && operation != "file_read")
                || (offset < 0 && offset != -2))
            {
                throw std::invalid_argument("External file operation exceeds its synchronous read-only contract");
            }

            return self.emu->with_external_apc_queue([&]() {
                if (self.ctx->is_wow64_process || self.ctx->exit_status.has_value())
                {
                    throw std::invalid_argument("External file operation requires a live x64 process");
                }

                const auto finish =
                    [](const NTSTATUS status, const std::string_view data = {}, const bool complete = true) {
                        nb::dict result;
                        result["status"] = static_cast<uint32_t>(status);
                        result["data"] = nb::bytes(data.data(), data.size());
                        result["complete"] = complete;

                        return result;
                    };

                handle h{};
                h.bits = value;

                const auto* file = self.ctx->files.get(h);

                if (!file)
                {
                    return finish(STATUS_INVALID_HANDLE);
                }

                const auto* owned = self.emu->file_sys.owned_snapshot(windows_path{file->name});

                if (!owned)
                {
                    return finish(STATUS_NOT_SUPPORTED);
                }

                if (operation == "file_query")
                {
                    if (information_class != FileStandardInformation)
                    {
                        return finish(STATUS_NOT_SUPPORTED);
                    }

                    if (length < owned->standard.size())
                    {
                        return finish(STATUS_INFO_LENGTH_MISMATCH, {}, false);
                    }

                    return finish(
                        STATUS_SUCCESS, {reinterpret_cast<const char*>(owned->standard.data()), owned->standard.size()}
                    );
                }

                if (information_class || !file->is_file() || !(file->file_mode & 0x30))
                {
                    return finish(STATUS_NOT_SUPPORTED);
                }

                if (!(file->access_mask & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL)))
                {
                    return finish(STATUS_ACCESS_DENIED);
                }

                if (offset != -2 && !file->handle.seek_to(offset))
                {
                    return finish(STATUS_INVALID_PARAMETER);
                }

                std::string data(length, '\0');
                const auto read = file->handle.read(std::as_writable_bytes(std::span{data}));

                data.resize(read);

                return finish(read || !length ? STATUS_SUCCESS : STATUS_END_OF_FILE, data);
            });
        }

        nb::dict create_external_thread(
            sogen_process_context& self,
            const uint64_t start_address,
            const uint64_t argument,
            const uint64_t stack_reserve,
            const uint32_t create_flags,
            const uint32_t last_thread_id
        )
        {
            if (!self.ctx->peb64.value() || self.ctx->exit_status.has_value() || self.ctx->is_wow64_process
                || self.emu->vcpu_count() != 1 || create_flags > 1 || start_address >= 0x7FFFFFFF0000ULL
                || stack_reserve < 0x10000 || stack_reserve > 16 * 1024 * 1024 || (stack_reserve & 0xFFFF)
                || (last_thread_id & 3))
            {
                throw std::invalid_argument(
                    "External thread creation requires a live x64 owner, bounded reservation and flags 0 or 1"
                );
            }

            return self.emu->with_external_apc_queue([&]() {
                if (self.ctx->next_thread_id() > last_thread_id)
                {
                    throw std::invalid_argument("External thread identity reservation exhausted");
                }

                const auto h = self.ctx->create_thread(
                    self.emu->memory, start_address, argument, stack_reserve, create_flags
                );

                const auto* thread = self.ctx->threads.get(h);

                if (!thread || !thread->teb64.has_value())
                {
                    throw std::runtime_error("External thread creation did not produce its owned TEB");
                }

                nb::dict result;
                result["handle"] = h.bits;
                result["thread_id"] = thread->id;
                result["teb"] = thread->teb64->value();
                result["start_address"] = thread->start_address;

                return result;
            });
        }

        void release_external_thread(sogen_process_context& self, const uint64_t bits, const uint32_t thread_id)
        {
            self.emu->with_external_apc_queue([&]() {
                handle h{};
                h.bits = bits;

                auto* thread = self.ctx->threads.get(h);

                if (!thread || thread->id != thread_id || !thread->exit_status.has_value()
                    || thread == self.active_thread() || thread->ref_count != 1)
                {
                    throw std::invalid_argument("External thread release requires one exited inactive owned handle");
                }

                if (!self.ctx->threads.erase(h))
                {
                    throw std::runtime_error("External thread handle could not be released");
                }

                self.ctx->thread_handles_by_id.erase(thread_id);
            });
        }

        void prepare_external_thread(sogen_process_context& self, const uint64_t bits, const uint32_t thread_id)
        {
            self.emu->prepare_external_thread_context(bits, thread_id);
        }

        void require_apc_process(const sogen_process_context& self)
        {
            if (!self.ctx->peb64.value() || self.ctx->exit_status.has_value())
            {
                throw std::invalid_argument("APC admission requires an initialized, live process");
            }
        }

        uint32_t queue_user_apc(
            sogen_process_context& self,
            const uint32_t thread_id,
            const uint64_t routine,
            const uint64_t argument1,
            const uint64_t argument2,
            const uint64_t argument3,
            const uint32_t flags
        )
        {
            require_apc_process(self);

            if (self.ctx->is_wow64_process || self.emu->vcpu_count() != 1)
            {
                return static_cast<uint32_t>(STATUS_NOT_SUPPORTED);
            }

            return self.emu->with_external_apc_queue([&]() -> uint32_t {
                for (auto& [index, thread] : self.ctx->threads)
                {
                    (void)index;

                    if (thread.id == thread_id)
                    {
                        return static_cast<uint32_t>(thread.queue_user_apc({
                            .flags = flags,
                            .apc_routine = routine,
                            .apc_argument1 = argument1,
                            .apc_argument2 = argument2,
                            .apc_argument3 = argument3,
                        }));
                    }
                }

                throw std::invalid_argument("APC target thread does not belong to this process");
            });
        }

        uint32_t queue_deferred_user_apc(sogen_process_context& self, const uint32_t thread_id, const uint64_t cookie)
        {
            require_apc_process(self);

            if (!cookie)
            {
                throw std::invalid_argument("External APC cookie must be nonzero");
            }

            if (self.ctx->is_wow64_process || self.emu->vcpu_count() != 1)
            {
                return static_cast<uint32_t>(STATUS_NOT_SUPPORTED);
            }

            return self.emu->with_external_apc_queue([&]() -> uint32_t {
                emulator_thread* target = nullptr;

                for (auto& [index, thread] : self.ctx->threads)
                {
                    (void)index;

                    if (std::ranges::any_of(thread.pending_apcs, [cookie](const pending_apc& apc) {
                            return apc.external_cookie == cookie;
                        }))
                    {
                        throw std::invalid_argument("External APC cookie is already queued");
                    }

                    if (thread.id == thread_id)
                    {
                        target = &thread;
                    }
                }

                if (!target)
                {
                    throw std::invalid_argument("APC target thread does not belong to this process");
                }

                return static_cast<uint32_t>(target->queue_user_apc({.external_cookie = cookie}));
            });
        }

        bool remove_deferred_user_apc(sogen_process_context& self, const uint32_t thread_id, const uint64_t cookie)
        {
            require_apc_process(self);

            if (!cookie || self.ctx->is_wow64_process || self.emu->vcpu_count() != 1)
            {
                throw std::invalid_argument(
                    "External APC removal requires a nonzero cookie and single-executor x64 process"
                );
            }

            return self.emu->with_external_apc_queue([&]() {
                for (auto& [index, thread] : self.ctx->threads)
                {
                    (void)index;

                    if (thread.id != thread_id)
                    {
                        continue;
                    }

                    const auto apc = std::ranges::find_if(thread.pending_apcs, [cookie](const pending_apc& item) {
                        return item.external_cookie == cookie;
                    });

                    if (apc == thread.pending_apcs.end())
                    {
                        return false;
                    }

                    if (apc->external_preparation_started)
                    {
                        throw std::runtime_error("External APC preparation has already started");
                    }

                    if (thread.kernel_apc_pending_cookie == cookie)
                    {
                        thread.kernel_apc_pending_cookie = 0;
                    }

                    thread.pending_apcs.erase(apc);

                    return true;
                }

                throw std::invalid_argument("APC target thread does not belong to this process");
            });
        }

        nb::dict describe_process(const sogen_process_context& self, const size_t max_threads)
        {
            const auto& process = *self.ctx;

            if (!max_threads || max_threads > 1024 || process.threads.size() > max_threads)
            {
                throw std::invalid_argument("Process view exceeds the selected thread bound (1..1024)");
            }

            if (process.sid.size() > 68)
            {
                throw std::runtime_error("Process SID exceeds the Windows SID bound");
            }

            if (!process.peb64.value())
            {
                throw std::runtime_error("Process setup is required before inspection");
            }

            nb::dict result;
            result["version"] = 1;
            result["process_id"] = process.process_id;
            result["is_wow64"] = process.is_wow64_process;
            result["peb64"] = process.peb64.value();

            // The Windows loader can replace the initial parameter allocation.
            result["process_parameters64"] = process.peb64.read().ProcessParameters;
            result["initial_process_parameters64"] = process.process_params64.value();
            result["peb32"] = process.peb32 ? nb::cast(process.peb32->value()) : nb::none();

            result["process_parameters32"] = process.peb32 ? nb::cast(process.peb32->read().ProcessParameters)
                                                           : nb::none();

            result["initial_process_parameters32"] = process.process_params32
                ? nb::cast(process.process_params32->value())
                : nb::none();

            result["user_sid"] = nb::bytes(reinterpret_cast<const char*>(process.sid.data()), process.sid.size());
            result["security_scope"] = "user_sid_only";

            const auto* active = self.active_thread();
            result["active_thread_id"] = active ? nb::cast(active->id) : nb::none();

            std::vector<const emulator_thread*> ordered;
            ordered.reserve(process.threads.size());

            for (const auto& [index, thread] : process.threads)
            {
                (void)index;
                ordered.push_back(&thread);
            }

            std::ranges::sort(ordered, {}, &emulator_thread::id);

            nb::list threads;

            for (const auto* thread : ordered)
            {
                nb::dict item;
                item["id"] = thread->id;
                item["teb64"] = thread->teb64 ? nb::cast(thread->teb64->value()) : nb::none();
                item["teb32"] = thread->teb32 ? nb::cast(thread->teb32->value()) : nb::none();
                item["stack_allocation_base"] = thread->stack_base;
                item["stack_allocation_size"] = thread->stack_size;
                item["wow64_stack_allocation_base"] = nb::cast(thread->wow64_stack_base);
                item["wow64_stack_allocation_size"] = nb::cast(thread->wow64_stack_size);
                item["start_address"] = thread->start_address;
                item["argument"] = thread->argument;
                item["setup_done"] = thread->setup_done;
                item["suspend_count"] = thread->suspended;
                item["executed_instructions"] = thread->executed_instructions;
                item["exit_status"] = nb::cast(thread->exit_status);

                threads.append(item);
            }

            result["threads"] = threads;

            return result;
        }

        // Build a property accessor pair for a callback slot. Pairs nicely with
        // callback_registry::slot_for so all callback wiring lives in one table.
        template <auto Member>
        void bind_callback_property(nb::class_<callback_registry>& c, const char* name, const char* slot_name)
        {
            c.def_prop_rw(
                name,
                [](callback_registry& self) { return self.*Member; },
                [slot_name](callback_registry& self, nb::object callback) { self.set(slot_name, std::move(callback)); },
                nb::arg("callback").none()
            );
        }

        void register_api_call_decorator(nb::module_& m)
        {
            m.def(
                "api_call",
                [](function_calling_convention cc, nb::object params, nb::object restype) {
                    return nb::cpp_function(
                        [cc, params = std::move(params), restype = std::move(restype)](nb::handle fn) -> nb::object {
                            nb::setattr(fn, "_sogen_api_cc", nb::cast(cc));
                            nb::setattr(fn, "_sogen_api_params", params);
                            nb::setattr(fn, "_sogen_api_restype", restype);

                            return nb::borrow<nb::object>(fn);
                        }
                    );
                },
                nb::arg("cc"),
                nb::arg("params") = nb::none(),
                nb::arg("restype") = nb::none()
            );
        }

        void alias_windows_symbol(nb::module_& root, nb::module_& windows, const char* name)
        {
            nb::setattr(root, name, windows.attr(name));
        }
    }

    void register_windows_runtime_bindings(nb::module_& m)
    {
        m.attr("external_user_apc_model_version") = 1;
        m.attr("deferred_user_apc_model_version") = 1;
        m.attr("kernel_user_apc_pending_version") = 1;
        m.attr("external_kernel_apc_state_version") = 1;
        m.attr("external_callback_model_version") = 1;
        m.attr("external_process_termination_version") = 1;
        m.attr("user_process_termination_version") = 1;
        m.attr("thread_resume_callback_version") = 1;
        m.attr("external_object_handle_version") = 1;
        m.attr("external_device_control_version") = 1;
        m.attr("external_file_query_version") = 1;
        m.attr("external_user_file_handles_version") = 1;
        m.attr("external_readonly_sections_version") = 1;
        m.attr("ksec_cng_notification_model_version") = 1;
        m.attr("pcw_registration_model_version") = 1;
        m.attr("cng_entropy_model_version") = 1;
        m.attr("nsi_snapshot_model_version") = 3;
        m.attr("service_snapshot_model_version") = 2;
        m.attr("sspi_package_model_version") = 1;
        m.attr("host_schannel_credential_model_version") = 1;
        m.attr("host_schannel_context_model_version") = 1;
        m.attr("host_cng_provider_model_version") = 1;
        m.attr("activation_context_snapshot_model_version") = 1;
        m.attr("owned_filesystem_snapshot_model_version") = 3;
        m.attr("volume_device_mapping_model_version") = 1;
        m.attr("mountmgr_volume_mapping_model_version") = 1;
        m.attr("registry_profile_model_version") = 1;
        m.attr("registry_delete_key_model_version") = 1;
        m.attr("registry_create_key_model_version") = 1;
        m.attr("registry_set_value_model_version") = 1;
        m.attr("token_maximum_access_model_version") = 1;
        m.attr("registry_child_information_version") = 1;
        m.attr("registry_key_security_model_version") = 1;
        m.attr("registry_empty_sacl_model_version") = 1;
        m.attr("owned_file_name_query_model_version") = 1;
        m.attr("isolated_network_model_version") = 1;
        m.attr("loopback_network_model_version") = 2;
        m.attr("initial_stack_guarantee_model_version") = 1;
        m.attr("device_endpoint_model_version") = 1;
        m.attr("device_endpoint_process_exit_version") = 1;
        m.attr("idle_yield_model_version") = 1;
        m.attr("idle_wakeup_query_version") = 1;
        m.attr("instruction_breakpoint_model_version") = 1;
        m.attr("external_thread_wait_model_version") = 1;
        m.attr("child_launch_parameters_model_version") = 1;
        m.attr("token_access_model_version") = 1;
        m.attr("primary_token_snapshot_version") = 1;
        m.attr("primary_token_inheritance_version") = 1;
        m.attr("memory_permission_view_version") = 1;
        m.attr("allocation_lifetime_view_version") = 1;
        m.attr("image_view_protection_version") = 1;
        m.attr("secured_memory_version") = 1;
        m.attr("process_instrumentation_callback_version") = 1;
        m.attr("initial_thread_identity_version") = 1;
        m.attr("process_identity_model_version") = 1;
        m.attr("lifecycle_observation_version") = 1;
        m.attr("process_view_version") = 1;
        m.attr("external_thread_creation_version") = 1;
        m.attr("external_thread_release_version") = 1;
        m.attr("external_thread_preparation_version") = 1;
        m.attr("execution_clock_model_version") = 1;
        m.attr("execution_clock_profile_version") = 1;

        nb::enum_<device_endpoint_operation>(m, "DeviceOperation")
            .value("create", device_endpoint_operation::create)
            .value("control", device_endpoint_operation::control)
            .value("cleanup", device_endpoint_operation::cleanup)
            .value("close", device_endpoint_operation::close);

        nb::class_<device_endpoint_request>(m, "DeviceRequest")
            .def_ro("operation", &device_endpoint_request::operation)
            .def_ro("context", &device_endpoint_request::context)
            .def_ro("thread_id", &device_endpoint_request::thread_id)
            .def_ro("process_id", &device_endpoint_request::process_id)
            .def_ro("requestor_mode", &device_endpoint_request::requestor_mode)
            .def_ro("desired_access", &device_endpoint_request::desired_access)
            .def_ro("share_access", &device_endpoint_request::share_access)
            .def_ro("disposition", &device_endpoint_request::disposition)
            .def_ro("options", &device_endpoint_request::options)
            .def_ro("attributes", &device_endpoint_request::attributes)
            .def_ro("file_attributes", &device_endpoint_request::file_attributes)
            .def_ro("root_directory", &device_endpoint_request::root_directory)
            .def_ro("allocation_size_pointer", &device_endpoint_request::allocation_size_pointer)
            .def_ro("ea_buffer", &device_endpoint_request::ea_buffer)
            .def_ro("ea_length", &device_endpoint_request::ea_length)
            .def_ro("control_code", &device_endpoint_request::control_code)
            .def_ro("input_buffer", &device_endpoint_request::input_buffer)
            .def_ro("input_length", &device_endpoint_request::input_length)
            .def_ro("output_buffer", &device_endpoint_request::output_buffer)
            .def_ro("output_length", &device_endpoint_request::output_length)
            .def_ro("event", &device_endpoint_request::event)
            .def_ro("apc_routine", &device_endpoint_request::apc_routine)
            .def_ro("apc_context", &device_endpoint_request::apc_context)
            .def_ro("io_status_block", &device_endpoint_request::io_status_block);

        nb::class_<device_endpoint_reply>(m, "DeviceReply")
            .def(nb::init<>())
            .def_rw("status", &device_endpoint_reply::status)
            .def_rw("information", &device_endpoint_reply::information)
            .def_rw("context", &device_endpoint_reply::context);

        register_api_call_decorator(m);

        nb::class_<hook_handle>(m, "Hook", nb::type_slots{owner_gc_slots<hook_handle>.data()})
            .def("remove", &hook_handle::remove)
            .def_prop_ro("active", &hook_handle::active);

        nb::class_<api_hook_registry>(m, "ApiHooks")
            .def("__setitem__", &api_hook_registry::set_item)
            .def("__delitem__", &api_hook_registry::del_item)
            .def("clear", &api_hook_registry::clear);

        nb::class_<hook_registry>(m, "Hooks")
            .def("memory_execution", &hook_registry::memory_execution)
            .def("memory_execution_at", &hook_registry::memory_execution_at)
            .def("memory_read", &hook_registry::memory_read)
            .def("memory_write", &hook_registry::memory_write)
            .def("instruction", &hook_registry::instruction)
            .def("interrupt", &hook_registry::interrupt)
            .def("memory_violation", &hook_registry::memory_violation)
            .def("basic_block", &hook_registry::basic_block)
            .def_prop_ro(
                "apis",
                [](hook_registry& self) -> api_hook_registry& { return *self.apis; },
                nb::rv_policy::reference_internal
            );

        nb::class_<memory_manager>(m, "MemoryManager")
            .def(
                "read_memory",
                [](const memory_manager& self, uint64_t address, size_t size) {
                    return read_memory_bytes(self, address, size);
                }
            )
            .def(
                "write_memory",
                [](memory_manager& self, uint64_t address, const nb::bytes& buffer) {
                    write_memory_bytes(self, address, buffer);
                }
            )
            .def(
                "allocate_memory",
                [](memory_manager& self,
                   size_t size,
                   memory_permission permissions,
                   bool reserve_only,
                   uint64_t start,
                   memory_region_kind kind) {
                    return self.allocate_memory(size, permissions, reserve_only, start, kind);
                },
                nb::arg("size"),
                nb::arg("permissions"),
                nb::arg("reserve_only") = false,
                nb::arg("start") = 0,
                nb::arg("kind") = memory_region_kind::private_allocation
            )
            .def(
                "protect_memory",
                [](memory_manager& self, uint64_t address, size_t size, memory_permission permissions) {
                    return self.protect_memory(address, size, nt_memory_permission{permissions});
                }
            )
            .def(
                "commit_memory",
                [](memory_manager& self, uint64_t address, size_t size, memory_permission permissions) {
                    return self.commit_memory(address, size, nt_memory_permission{permissions});
                }
            )
            .def(
                "protect_image_memory",
                [](memory_manager& self, uint64_t address, size_t size, memory_permission permissions) {
                    return self.protect_image_memory(address, size, nt_memory_permission{permissions});
                }
            )
            .def("decommit_memory", &memory_manager::decommit_memory)
            .def("release_memory", &memory_manager::release_memory)
            .def("secure_memory", &memory_manager::secure_memory)
            .def("unsecure_memory", &memory_manager::unsecure_memory)
            .def(
                "secured_memory_change_allowed",
                [](memory_manager& self, uint64_t address, size_t size, std::optional<memory_permission> permissions) {
                    return self.secured_memory_change_allowed(
                        address, size, permissions ? std::optional<nt_memory_permission>{*permissions} : std::nullopt
                    );
                },
                nb::arg("address"),
                nb::arg("size"),
                nb::arg("permissions") = nb::none()
            )
            .def("secured_memory_count", &memory_manager::secured_memory_count)
            .def("rundown_secured_memory", &memory_manager::rundown_secured_memory)
            .def(
                "find_free_allocation_base",
                static_cast<uint64_t (memory_manager::*)(size_t, uint64_t) const>(
                    &memory_manager::find_free_allocation_base
                )
            )
            .def("get_region_info", &memory_manager::get_region_info)
            .def("get_allocation_generation", &memory_manager::get_allocation_generation)
            .def("get_image_view_generation", &memory_manager::get_image_view_generation)
            .def("get_data_view_generation", &memory_manager::get_data_view_generation)
            .def("compute_memory_stats", &memory_manager::compute_memory_stats)
            .def_prop_rw(
                "default_allocation_address",
                &memory_manager::get_default_allocation_address,
                &memory_manager::set_default_allocation_address
            );

        nb::class_<emulator_thread>(m, "Thread")
            .def_prop_ro("id", [](const emulator_thread& self) { return self.id; })
            .def_prop_ro("name", [](const emulator_thread& self) { return u16_to_u8(self.name); })
            .def_prop_ro("start_address", [](const emulator_thread& self) { return self.start_address; })
            .def_prop_ro("argument", [](const emulator_thread& self) { return self.argument; })
            .def_prop_ro(
                "executed_instructions", [](const emulator_thread& self) { return self.executed_instructions; }
            )
            .def_prop_ro("current_ip", [](const emulator_thread& self) { return self.current_ip; })
            .def_prop_ro("previous_ip", [](const emulator_thread& self) { return self.previous_ip; })
            .def_prop_ro("setup_done", [](const emulator_thread& self) { return self.setup_done; })
            .def_prop_ro("exit_status", [](const emulator_thread& self) -> nb::object {
                if (!self.exit_status.has_value())
                {
                    return nb::none();
                }

                return nb::int_(*self.exit_status);
            });

        auto callbacks_class = nb::class_<callback_registry>(m, "Callbacks");
        bind_callback_property<&callback_registry::module_load_cb>(callbacks_class, "on_module_load", "module_load");

        bind_callback_property<&callback_registry::module_unload_cb>(
            callbacks_class, "on_module_unload", "module_unload"
        );

        bind_callback_property<&callback_registry::stdout_cb>(callbacks_class, "on_stdout", "stdout");
        bind_callback_property<&callback_registry::syscall_cb>(callbacks_class, "on_syscall", "syscall");

        bind_callback_property<&callback_registry::generic_access_cb>(
            callbacks_class, "on_generic_access", "generic_access"
        );

        bind_callback_property<&callback_registry::generic_activity_cb>(
            callbacks_class, "on_generic_activity", "generic_activity"
        );

        bind_callback_property<&callback_registry::suspicious_activity_cb>(
            callbacks_class, "on_suspicious_activity", "suspicious_activity"
        );

        bind_callback_property<&callback_registry::socket_activity_cb>(
            callbacks_class, "on_socket_activity", "socket_activity"
        );

        bind_callback_property<&callback_registry::exception_cb>(callbacks_class, "on_exception", "exception");
        bind_callback_property<&callback_registry::instruction_cb>(callbacks_class, "on_instruction", "instruction");

        bind_callback_property<&callback_registry::memory_protect_cb>(
            callbacks_class, "on_memory_protect", "memory_protect"
        );

        bind_callback_property<&callback_registry::memory_allocate_cb>(
            callbacks_class, "on_memory_allocate", "memory_allocate"
        );

        bind_callback_property<&callback_registry::memory_violate_cb>(
            callbacks_class, "on_memory_violate", "memory_violate"
        );

        bind_callback_property<&callback_registry::rdtsc_cb>(callbacks_class, "on_rdtsc", "rdtsc");
        bind_callback_property<&callback_registry::rdtscp_cb>(callbacks_class, "on_rdtscp", "rdtscp");
        bind_callback_property<&callback_registry::ioctrl_cb>(callbacks_class, "on_ioctrl", "ioctrl");
        bind_callback_property<&callback_registry::debug_string_cb>(callbacks_class, "on_debug_string", "debug_string");

        bind_callback_property<&callback_registry::thread_create_cb>(
            callbacks_class, "on_thread_create", "thread_create"
        );

        bind_callback_property<&callback_registry::thread_terminate_request_cb>(
            callbacks_class, "on_thread_terminate_request", "thread_terminate_request"
        );

        bind_callback_property<&callback_registry::thread_terminated_cb>(
            callbacks_class, "on_thread_terminated", "thread_terminated"
        );

        bind_callback_property<&callback_registry::process_exit_request_cb>(
            callbacks_class, "on_process_exit_request", "process_exit_request"
        );

        bind_callback_property<&callback_registry::process_terminate_request_cb>(
            callbacks_class, "on_process_terminate_request", "process_terminate_request"
        );

        bind_callback_property<&callback_registry::thread_set_name_cb>(
            callbacks_class, "on_thread_set_name", "thread_set_name"
        );

        bind_callback_property<&callback_registry::thread_switch_cb>(
            callbacks_class, "on_thread_switch", "thread_switch"
        );

        bind_callback_property<&callback_registry::thread_resume_cb>(
            callbacks_class, "on_thread_resume", "thread_resume"
        );

        bind_callback_property<&callback_registry::external_handle_cb>(
            callbacks_class, "on_external_handle", "external_handle"
        );

        bind_callback_property<&callback_registry::external_file_query_cb>(
            callbacks_class, "on_external_file_query", "external_file_query"
        );

        bind_callback_property<&callback_registry::external_section_cb>(
            callbacks_class, "on_external_section", "external_section"
        );

        bind_callback_property<&callback_registry::external_device_control_cb>(
            callbacks_class, "on_external_device_control", "external_device_control"
        );

        bind_callback_property<&callback_registry::external_apc_prepare_cb>(
            callbacks_class, "on_external_apc_prepare", "external_apc_prepare"
        );

        nb::class_<sogen_process_context>(m, "ProcessContext")
            .def("describe", &describe_process, nb::arg("max_threads") = 256)
            .def(
                "service_external_file",
                &service_external_file,
                nb::arg("operation"),
                nb::arg("handle"),
                nb::arg("length"),
                nb::arg("information_class") = 0,
                nb::arg("offset") = -2
            )
            .def_prop_ro(
                "instrumentation_callback",
                [](const sogen_process_context& self) { return self.ctx->instrumentation_callback; }
            )
            .def(
                "set_external_instrumentation_callback",
                [](sogen_process_context& self, uint64_t callback) {
                    return self.emu->with_external_apc_queue([&]() {
                        if (!self.ctx->peb64.value() || self.ctx->is_wow64_process)
                        {
                            throw std::invalid_argument("Instrumentation registration requires an owned x64 process");
                        }

                        return set_process_instrumentation_callback(*self.ctx, 0, 0, callback);
                    });
                },
                nb::arg("callback")
            )
            .def(
                "terminate_external_threads",
                [](sogen_process_context& self,
                   const std::vector<uint32_t>& expected_live,
                   const std::vector<uint32_t>& subjects,
                   const uint32_t status) {
                    self.emu->terminate_external_threads(expected_live, subjects, static_cast<NTSTATUS>(status));
                },
                nb::arg("expected_live"),
                nb::arg("subjects"),
                nb::arg("status")
            )
            .def(
                "complete_external_termination",
                [](sogen_process_context& self, const uint32_t thread_id, const uint32_t status) {
                    self.emu->complete_external_process_termination(thread_id, static_cast<NTSTATUS>(status));
                },
                nb::arg("thread_id"),
                nb::arg("status")
            )
            .def(
                "create_external_thread",
                &create_external_thread,
                nb::arg("start_address"),
                nb::arg("argument"),
                nb::arg("stack_reserve"),
                nb::arg("create_flags"),
                nb::arg("last_thread_id")
            )
            .def("release_external_thread", &release_external_thread, nb::arg("handle"), nb::arg("thread_id"))
            .def("prepare_external_thread", &prepare_external_thread, nb::arg("handle"), nb::arg("thread_id"))
            .def(
                "queue_user_apc",
                &queue_user_apc,
                nb::arg("thread_id"),
                nb::arg("routine"),
                nb::arg("argument1") = 0,
                nb::arg("argument2") = 0,
                nb::arg("argument3") = 0,
                nb::arg("flags") = 0
            )
            .def("queue_deferred_user_apc", &queue_deferred_user_apc, nb::arg("thread_id"), nb::arg("cookie"))
            .def("remove_deferred_user_apc", &remove_deferred_user_apc, nb::arg("thread_id"), nb::arg("cookie"))
            .def(
                "set_deferred_user_apc_pending",
                [](sogen_process_context& self, uint32_t id, uint64_t cookie) {
                    self.emu->set_external_user_apc_pending(id, cookie);
                },
                nb::arg("thread_id"),
                nb::arg("cookie")
            )
            .def_prop_ro(
                "primary_token_source",
                [](const sogen_process_context& self) {
                    return self.ctx->primary_token ? self.ctx->primary_token->source_sha256() : std::string{};
                }
            )
            .def_prop_ro(
                "primary_token_inheritance",
                [](const sogen_process_context& self) -> nb::object {
                    if (!self.ctx->primary_token || !self.ctx->primary_token->inheritance().process)
                    {
                        return nb::none();
                    }

                    const auto& profile = *self.ctx->primary_token;
                    const auto& lineage = profile.inheritance();
                    nb::dict value;

                    value["version"] = 1;
                    value["parent_process_id"] = lineage.parent_process;
                    value["process_id"] = lineage.process;
                    value["parent_token_id"] = lineage.parent_token_id;
                    value["token_id"] = lineage.token_id;
                    value["source_sha256"] = profile.source_sha256();

                    return value;
                }
            )
            .def(
                "inherit_primary_token",
                [](sogen_process_context& self, const sogen_process_context& parent, uint64_t token_id) {
                    if (self.emu == parent.emu || self.emu->get_executed_instructions() || !self.ctx->peb64.value()
                        || self.ctx->primary_token || self.ctx->is_wow64_process || !parent.ctx->primary_token
                        || parent.ctx->is_wow64_process)
                    {
                        throw std::invalid_argument(
                            "Token inheritance requires an unexecuted child and qualified captured parent"
                        );
                    }

                    self.emu->inherit_primary_token(*parent.ctx->primary_token, parent.ctx->process_id, token_id);
                },
                nb::arg("parent"),
                nb::arg("token_id")
            )
            .def(
                "set_primary_token_snapshot",
                [](sogen_process_context& self, const std::string& source_sha256, const nb::list& input) {
                    if (self.emu->get_executed_instructions() != 0 || !self.ctx->peb64.value()
                        || self.ctx->primary_token || self.ctx->is_wow64_process)
                    {
                        throw std::invalid_argument(
                            "Primary-token input requires an unexecuted, initialized x64 process without a token "
                            "profile"
                        );
                    }

                    if (input.empty() || input.size() > 64)
                    {
                        throw std::invalid_argument("Primary-token input exceeds its query bound");
                    }

                    std::vector<token_query_input> queries;

                    for (const auto item : input)
                    {
                        const auto fields = nb::cast<nb::dict>(item);
                        token_query_input query{};

                        query.information_class = nb::cast<uint32_t>(fields["information_class"]);
                        query.probe_status = nb::cast<uint32_t>(fields["probe_status"]);
                        query.original_address = nb::cast<uint64_t>(fields["original_address"]);

                        const auto data = nb::cast<nb::bytes>(fields["bytes"]);

                        if (data.size() > 65536)
                        {
                            throw std::invalid_argument("Token response exceeds its byte bound");
                        }

                        const auto* start = reinterpret_cast<const uint8_t*>(data.c_str());
                        query.bytes.assign(start, start + data.size());
                        queries.push_back(std::move(query));
                    }

                    primary_token_snapshot profile{source_sha256, std::move(queries)};
                    auto sid = profile.user_sid();

                    self.ctx->primary_token.emplace(std::move(profile));
                    self.ctx->sid = std::move(sid);

                    // Setup precedes admission, so existing TEBs still contain
                    // the generic model's NLS impersonation workaround.
                    for (auto& [index, thread] : self.ctx->threads)
                    {
                        (void)index;

                        if (thread.teb64)
                        {
                            thread.teb64->access([](auto& teb) { teb.IsImpersonating = 0; });
                        }
                    }
                }
            )
            .def(
                "set_primary_token_object_security",
                [](sogen_process_context& self, const std::string& source_sha256, const nb::bytes& input) {
                    if (self.emu->get_executed_instructions() || !self.ctx->primary_token || input.size() > 65536)
                    {
                        throw std::invalid_argument(
                            "Token object security requires an unexecuted captured-token process"
                        );
                    }

                    const auto* start = reinterpret_cast<const uint8_t*>(input.c_str());
                    self.ctx->primary_token->set_object_security(source_sha256, {start, start + input.size()});
                }
            )
            .def(
                "set_primary_token_attribute_errors",
                [](sogen_process_context& self, const std::string& source_sha256, const nb::list& input) {
                    if (self.emu->get_executed_instructions() != 0 || !self.ctx->primary_token || input.empty()
                        || input.size() > 64)
                    {
                        throw std::invalid_argument(
                            "Attribute errors require an unexecuted captured-token process and bounded queries"
                        );
                    }

                    std::vector<std::vector<std::u16string>> queries;

                    for (const auto row : input)
                    {
                        const auto names = nb::cast<nb::list>(row);

                        if (names.empty() || names.size() > 16)
                        {
                            throw std::invalid_argument("Attribute query name count exceeds its bound");
                        }

                        std::vector<std::u16string> query;

                        for (const auto name : names)
                        {
                            query.push_back(u8_to_u16(nb::cast<std::string>(name)));
                        }

                        queries.push_back(std::move(query));
                    }

                    self.ctx->primary_token->set_attribute_errors(source_sha256, std::move(queries));
                }
            )
            .def(
                "set_activation_context_snapshots",
                [](sogen_process_context& self, const nb::list& input) {
                    if (input.size() > 16)
                    {
                        throw std::invalid_argument("Activation-context capture count exceeded");
                    }

                    const auto read_bytes = [](const nb::handle value, const size_t maximum) {
                        const auto bytes = nb::cast<nb::bytes>(value);

                        if (bytes.size() > maximum)
                        {
                            throw std::invalid_argument("Activation-context capture extent exceeded");
                        }

                        const auto* start = reinterpret_cast<const uint8_t*>(bytes.c_str());

                        return std::vector<uint8_t>(start, start + bytes.size());
                    };

                    std::vector<activation_context_snapshot> entries;

                    for (const auto item : input)
                    {
                        const auto fields = nb::cast<nb::dict>(item);

                        if (nb::len(fields) != 5)
                        {
                            throw std::invalid_argument("Activation-context capture requires five fields");
                        }

                        activation_context_snapshot entry{};
                        entry.request = read_bytes(fields["request"], 0x1f8);
                        entry.reply = read_bytes(fields["reply"], 0x1f8);
                        entry.manifest = read_bytes(fields["manifest"], 8 * 1024 * 1024);
                        entry.context = read_bytes(fields["context"], 8 * 1024 * 1024);

                        const auto strings = nb::cast<nb::list>(fields["strings"]);

                        if (strings.size() != entry.strings.size())
                        {
                            throw std::invalid_argument("Activation-context capture requires four strings");
                        }

                        for (size_t index = 0; index < entry.strings.size(); ++index)
                        {
                            entry.strings[index] = read_bytes(strings[index], 4096);
                        }

                        entries.push_back(std::move(entry));
                    }

                    validate_activation_context_snapshots(entries);
                    self.ctx->activation_contexts = std::move(entries);
                }
            )
            .def_prop_ro(
                "sspi_context_count", [](const sogen_process_context& self) { return self.ctx->sspi_contexts.size(); }
            )
            .def_prop_ro(
                "sspi_credential_count",
                [](const sogen_process_context& self) { return self.ctx->sspi_credentials.size(); }
            )
            .def(
                "set_sspi_packages",
                [](sogen_process_context& self, const nb::list& input, const bool host_schannel) {
                    if (!self.ctx->sspi_connections.empty())
                    {
                        throw std::invalid_argument("Cannot replace an active SSPI package catalogue");
                    }

                    std::vector<sspi_package_snapshot> entries;

                    for (const auto item : input)
                    {
                        const auto fields = nb::cast<nb::dict>(item);
                        sspi_package_snapshot entry{};

                        entry.status = nb::cast<uint32_t>(fields["status"]);
                        entry.name = u8_to_u16(nb::cast<std::string>(fields["name"]));
                        entry.comment = u8_to_u16(nb::cast<std::string>(fields["comment"]));
                        entry.dll = u8_to_u16(nb::cast<std::string>(fields["dll"]));
                        entry.binding_fields = nb::cast<std::array<uint32_t, 24>>(fields["binding_fields"]);

                        entries.push_back(std::move(entry));
                    }

                    validate_sspi_packages(entries);

                    self.ctx->sspi_packages = std::move(entries);
                    self.ctx->sspi_packages_enabled = true;
                    self.ctx->host_schannel_enabled = host_schannel;
                },
                nb::arg("input"),
                nb::arg("host_schannel") = false
            )
            .def_prop_ro(
                "host_schannel_enabled",
                [](const sogen_process_context& self) { return self.ctx->host_schannel_enabled; }
            )
            .def(
                "set_service_snapshot",
                [](sogen_process_context& self, const nb::list& input) {
                    if (input.size() > 256)
                    {
                        throw std::invalid_argument("Service snapshot has too many entries");
                    }

                    std::vector<service_snapshot_entry> entries;

                    for (const auto item : input)
                    {
                        const auto fields = nb::cast<nb::dict>(item);
                        service_snapshot_entry entry{};

                        entry.name = u8_to_u16(nb::cast<std::string>(fields["name"]));
                        entry.present = nb::cast<bool>(fields["present"]);

                        if (fields.contains("allowed_access"))
                        {
                            entry.allowed_access = nb::cast<uint32_t>(fields["allowed_access"]);
                        }

                        const auto status = nb::cast<nb::list>(fields["status"]);

                        if (status.size() != entry.status.size())
                        {
                            throw std::invalid_argument("Service status requires seven fields");
                        }

                        for (size_t index = 0; index < entry.status.size(); ++index)
                        {
                            entry.status[index] = nb::cast<uint32_t>(status[index]);
                        }

                        entries.push_back(std::move(entry));
                    }

                    validate_service_snapshot(entries);
                    self.ctx->service_snapshot = std::move(entries);
                    self.ctx->service_snapshot_enabled = true;
                }
            )
            .def(
                "set_nsi_snapshot",
                [](sogen_process_context& self, const nb::list& input) {
                    if (input.size() > 64)
                    {
                        throw std::invalid_argument("NSI snapshot has too many entries");
                    }

                    std::vector<nsi_snapshot_entry> entries;

                    for (const auto item : input)
                    {
                        const auto fields = nb::cast<nb::dict>(item);
                        nsi_snapshot_entry entry{};

                        entry.operation = nb::cast<uint32_t>(fields["operation"]);
                        entry.table = nb::cast<uint64_t>(fields["table"]);
                        entry.first_arg = nb::cast<uint32_t>(fields["first_arg"]);
                        entry.second_arg = nb::cast<uint32_t>(fields["second_arg"]);

                        if (entry.operation == 0x120007)
                        {
                            entry.parameter_type = nb::cast<uint32_t>(fields["parameter_type"]);
                            entry.parameter_offset = nb::cast<uint32_t>(fields["parameter_offset"]);
                        }

                        entry.count = nb::cast<uint32_t>(fields["count"]);

                        const auto module = nb::cast<nb::bytes>(fields["module"]);
                        const auto sizes = nb::cast<nb::list>(fields["row_sizes"]);
                        const auto columns = nb::cast<nb::list>(fields["columns"]);

                        if (module.size() != entry.module.size() || sizes.size() != 4 || columns.size() != 4)
                        {
                            throw std::invalid_argument("Invalid NSI snapshot layout");
                        }

                        std::memcpy(entry.module.data(), module.data(), entry.module.size());

                        for (size_t index = 0; index < 4; ++index)
                        {
                            entry.row_sizes[index] = nb::cast<uint32_t>(sizes[index]);

                            const auto bytes = nb::cast<nb::bytes>(columns[index]);

                            if (bytes.size() > 16 * 1024 * 1024)
                            {
                                throw std::invalid_argument("NSI snapshot column exceeds its byte limit");
                            }

                            const auto* begin = static_cast<const uint8_t*>(bytes.data());
                            entry.columns[index].assign(begin, begin + bytes.size());
                        }

                        entries.push_back(std::move(entry));
                    }

                    validate_nsi_snapshot(entries);
                    self.ctx->nsi_snapshot = std::move(entries);
                    self.ctx->nsi_snapshot_enabled = true;
                }
            )
            .def(
                "set_cng_entropy",
                [](sogen_process_context& self, const nb::bytes& data) {
                    const auto* begin = static_cast<const uint8_t*>(data.data());
                    self.ctx->cng_entropy.assign(begin, begin + data.size());
                    self.ctx->cng_entropy_offset = 0;
                }
            )
            .def_prop_ro(
                "cng_entropy_offset", [](const sogen_process_context& self) { return self.ctx->cng_entropy_offset; }
            )
            .def_prop_ro("is_wow64_process", [](const sogen_process_context& self) { return self.is_wow64_process(); })
            .def_prop_ro(
                "exit_status",
                [](const sogen_process_context& self) -> nb::object {
                    if (!self.exit_status().has_value())
                    {
                        return nb::none();
                    }

                    return nb::int_(*self.exit_status());
                }
            )
            .def_prop_ro("live_thread_count", &sogen_process_context::live_thread_count)
            .def_prop_ro("process_id", [](const sogen_process_context& self) { return self.ctx->process_id; })
            .def_prop_ro("spawned_thread_count", &sogen_process_context::spawned_thread_count)
            .def_prop_ro("active_thread", &sogen_process_context::active_thread, nb::rv_policy::reference_internal)
            .def_prop_ro("callbacks", &sogen_process_context::callback_view, nb::rv_policy::reference_internal);

        nb::class_<sogen_windows_emulator>(m, "Emulator")
            .def(
                "start", &sogen_windows_emulator::start, nb::arg("count") = 0, nb::call_guard<nb::gil_scoped_release>()
            )
            .def(
                "start_until_idle",
                &sogen_windows_emulator::start_until_idle,
                nb::arg("count"),
                nb::call_guard<nb::gil_scoped_release>()
            )
            .def("stop", &sogen_windows_emulator::stop)
            .def("save_snapshot", &sogen_windows_emulator::save_snapshot)
            .def("restore_snapshot", &sogen_windows_emulator::restore_snapshot)
            .def("serialize_state", &sogen_windows_emulator::serialize_state)
            .def("deserialize_state", &sogen_windows_emulator::deserialize_state)
            .def(
                "setup_process_if_necessary",
                &sogen_windows_emulator::setup_process_if_necessary,
                nb::call_guard<nb::gil_scoped_release>()
            )
            .def(
                "yield_thread",
                &sogen_windows_emulator::yield_thread,
                nb::arg("alertable") = false,
                nb::call_guard<nb::gil_scoped_release>()
            )
            .def(
                "perform_thread_switch",
                &sogen_windows_emulator::perform_thread_switch,
                nb::call_guard<nb::gil_scoped_release>()
            )
            .def("activate_thread", &sogen_windows_emulator::activate_thread)
            .def_prop_ro(
                "executed_instructions",
                [](const sogen_windows_emulator& self) { return self.native().get_executed_instructions(); }
            )
            .def(
                "park_current_thread", [](sogen_windows_emulator& self) { return self.native().park_current_thread(); }
            )
            .def(
                "park_external_callback",
                [](sogen_windows_emulator& self) { return self.native().park_external_callback(); }
            )
            .def(
                "restore_external_callback",
                [](sogen_windows_emulator& self, const uint64_t token) {
                    self.native().restore_external_callback(token);
                },
                nb::arg("token")
            )
            .def(
                "complete_external_callback",
                [](sogen_windows_emulator& self, const uint64_t token) {
                    self.native().complete_external_callback(token);
                },
                nb::arg("token")
            )
            .def(
                "complete_external_wait",
                [](sogen_windows_emulator& self, const uint64_t token, const NTSTATUS status) {
                    self.native().complete_external_wait(token, status);
                },
                nb::arg("token"),
                nb::arg("status")
            )
            .def(
                "add_instruction_breakpoint",
                [](sogen_windows_emulator& self, const uint64_t address) {
                    return self.native().add_instruction_breakpoint(address);
                }
            )
            .def(
                "remove_instruction_breakpoint",
                [](sogen_windows_emulator& self, const uint64_t token) {
                    self.native().remove_instruction_breakpoint(token);
                }
            )
            .def_prop_ro(
                "instruction_breakpoint_hit",
                [](const sogen_windows_emulator& self) { return self.native().instruction_breakpoint_hit(); }
            )
            .def_prop_ro(
                "clock_profile",
                [](sogen_windows_emulator& self) -> nb::object {
                    const auto* clock = self.native().configured_clock();

                    if (!clock)
                    {
                        return nb::none();
                    }

                    const auto& profile = clock->profile();
                    nb::dict result{};

                    result["epoch_100ns"] = profile.epoch_100ns;
                    result["initial_elapsed_100ns"] = profile.initial_elapsed_100ns;
                    result["tsc_frequency_hz"] = profile.tsc_frequency_hz;
                    result["ticks_per_instruction"] = profile.ticks_per_instruction;

                    return result;
                }
            )
            .def_prop_ro(
                "virtual_time_100ns",
                [](sogen_windows_emulator& self) {
                    auto* clock = self.native().configured_clock();

                    if (!clock)
                    {
                        throw std::runtime_error("No explicit execution clock is configured");
                    }

                    return clock->elapsed_100ns();
                }
            )
            .def(
                "advance_time_100ns",
                [](sogen_windows_emulator& self, const uint64_t elapsed) {
                    auto* clock = self.native().configured_clock();

                    if (!clock)
                    {
                        throw std::runtime_error("No explicit execution clock is configured");
                    }

                    clock->advance_to(elapsed);
                },
                nb::arg("elapsed_100ns")
            )
            .def(
                "next_idle_wakeup",
                [](sogen_windows_emulator& self) {
                    const auto value = self.native().next_idle_wakeup();
                    nb::dict result;

                    result["version"] = 1;
                    result["deadline_100ns"] = value.deadline_100ns ? nb::cast(*value.deadline_100ns) : nb::none();
                    result["unknown_host_input"] = value.unknown_host_input;

                    return result;
                }
            )
            .def_prop_ro(
                "last_stop_reason",
                [](const sogen_windows_emulator& self) {
                    return stop_reason_to_string(self.native().last_stop_reason());
                }
            )
            .def_prop_ro(
                "last_stop_reason_code",
                [](const sogen_windows_emulator& self) { return static_cast<int>(self.native().last_stop_reason()); }
            )
            .def_prop_ro(
                "last_stop_detail", [](const sogen_windows_emulator& self) { return self.native().last_stop_detail(); }
            )
            .def_prop_ro(
                "backend_name", [](const sogen_windows_emulator& self) { return self.native().emu().get_name(); }
            )
            .def_prop_ro(
                "emulation_root", [](const sogen_windows_emulator& self) { return self.native().emulation_root; }
            )
            .def_prop_ro("process", &sogen_windows_emulator::process, nb::rv_policy::reference_internal)
            .def_prop_ro("memory", &sogen_windows_emulator::memory, nb::rv_policy::reference_internal)
            .def_prop_ro("current_thread", &sogen_windows_emulator::current_thread, nb::rv_policy::reference_internal)
            .def_prop_ro(
                "current_thread_id",
                [](const sogen_windows_emulator& self) -> nb::object {
                    const auto id = self.current_thread_id();

                    if (!id.has_value())
                    {
                        return nb::none();
                    }

                    return nb::int_(*id);
                }
            )
            .def_prop_ro(
                "callbacks",
                [](sogen_windows_emulator& self) -> callback_registry& { return *self.callbacks; },
                nb::rv_policy::reference_internal
            )
            .def_prop_ro(
                "hooks",
                [](sogen_windows_emulator& self) -> hook_registry& { return *self.hooks; },
                nb::rv_policy::reference_internal
            )
            .def("read_memory", &sogen_windows_emulator::read_memory)
            .def("write_memory", &sogen_windows_emulator::write_memory)
            .def("read_register", nb::overload_cast<x86_register>(&sogen_windows_emulator::read_register, nb::const_))
            .def(
                "write_register",
                nb::overload_cast<x86_register, uint64_t>(&sogen_windows_emulator::write_register, nb::const_)
            )
            .def("read_register", nb::overload_cast<arm64_register>(&sogen_windows_emulator::read_register, nb::const_))
            .def(
                "write_register",
                nb::overload_cast<arm64_register, uint64_t>(&sogen_windows_emulator::write_register, nb::const_)
            )
            .def(
                "read_register_bytes",
                nb::overload_cast<x86_register, size_t>(&sogen_windows_emulator::read_register_bytes, nb::const_)
            )
            .def(
                "write_register_bytes",
                nb::overload_cast<x86_register, const nb::bytes&>(
                    &sogen_windows_emulator::write_register_bytes, nb::const_
                )
            )
            .def(
                "read_register_bytes",
                nb::overload_cast<arm64_register, size_t>(&sogen_windows_emulator::read_register_bytes, nb::const_)
            )
            .def(
                "write_register_bytes",
                nb::overload_cast<arm64_register, const nb::bytes&>(
                    &sogen_windows_emulator::write_register_bytes, nb::const_
                )
            )
            .def("get_host_port", &sogen_windows_emulator::get_host_port)
            .def("get_emulator_port", &sogen_windows_emulator::get_emulator_port)
            .def("map_port", &sogen_windows_emulator::map_port);

        auto emulator_class = nb::borrow<nb::class_<sogen_windows_emulator>>(m.attr("Emulator"));

        emulator_class.def(
            "register_device_endpoint", [](sogen_windows_emulator& self, const std::string& path, nb::object callback) {
                if (!PyCallable_Check(callback.ptr()))
                {
                    throw std::invalid_argument("Device endpoint callback must be callable");
                }

                const auto name = u8_to_u16(path);

                if ((!name.starts_with(u"\\??\\") && !name.starts_with(u"\\Device\\")) || name.size() > 32767)
                {
                    throw std::invalid_argument("Device endpoint requires a bounded absolute NT path");
                }

                auto& endpoints = self.native().device_endpoints;

                for (const auto& [existing, registration] : endpoints)
                {
                    if (utils::string::equals_ignore_case(existing, name))
                    {
                        throw std::invalid_argument("Device endpoint is already registered");
                    }
                }

                auto registration = std::make_shared<device_endpoint_registration>();

                registration->dispatch = [callback = std::move(callback)](const device_endpoint_request& request) {
                    const nb::gil_scoped_acquire gil;
                    return nb::cast<device_endpoint_reply>(callback(nb::cast(request)));
                };

                endpoints.emplace(name, std::move(registration));
            }
        );

        emulator_class.def("device_endpoint_state", [](const sogen_windows_emulator& self) {
            nb::dict result;

            for (const auto& [name, endpoint] : self.native().device_endpoints)
            {
                nb::dict state;
                state["active_files"] = endpoint->active_files;
                state["abandoned_files"] = endpoint->abandoned_files;
                result[nb::str(u16_to_u8(name).c_str())] = state;
            }

            return result;
        });

        nb::setattr(m, "WindowsEmulator", m.attr("Emulator"));

        m.def("create_empty", [](nb::kwargs kwargs) { // NOLINT(performance-unnecessary-value-param)
#if defined(_M_ARM64) && !SOGEN_ENABLE_RUST_CODE
            // ARM64 builds have no x86-64 guest backend; applications pick their guest from the executable.
            if (!kwargs.contains("architecture") || nb::cast<std::string>(kwargs["architecture"]) != "arm64")
            {
                throw std::runtime_error(
                    "The Windows x86-64 personality is unavailable in this ARM64 build; pass architecture=\"arm64\""
                );
            }
#endif

            return sogen_windows_emulator(create_empty_emulator(kwargs));
        });

        m.def(
            "create_application",
            [](nb::object application, nb::kwargs kwargs) { // NOLINT(performance-unnecessary-value-param)
                return sogen_windows_emulator(create_application_emulator(application, nb::none(), kwargs));
            }
        );

        m.def(
            "create_application",
            [](nb::object application,
               nb::object application_args,
               nb::kwargs kwargs) { // NOLINT(performance-unnecessary-value-param)
                return sogen_windows_emulator(create_application_emulator(application, application_args, kwargs));
            }
        );
    }

    void register_runtime_bindings(nb::module_& m)
    {
        auto windows = nb::borrow<nb::module_>(m.attr("windows"));

        register_api_call_decorator(m);

        alias_windows_symbol(m, windows, "Hook");
        alias_windows_symbol(m, windows, "ApiHooks");
        alias_windows_symbol(m, windows, "Hooks");
        alias_windows_symbol(m, windows, "MemoryManager");
        alias_windows_symbol(m, windows, "Thread");
        alias_windows_symbol(m, windows, "Callbacks");
        alias_windows_symbol(m, windows, "ProcessContext");
        alias_windows_symbol(m, windows, "Emulator");
        alias_windows_symbol(m, windows, "WindowsEmulator");
        alias_windows_symbol(m, windows, "create_empty");
        alias_windows_symbol(m, windows, "create_application");
    }
}
