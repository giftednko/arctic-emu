#include "../std_include.hpp"
#include "device_endpoint.hpp"
#include "../windows_emulator.hpp"
#include <utils/finally.hpp>

namespace sogen
{
    namespace
    {
        device_endpoint_reply dispatch(
            const device_endpoint_registration& registration,
            const device_endpoint_request& request
        )
        {
            if (!registration.dispatch)
            {
                throw std::runtime_error("Device endpoint has no backend");
            }

            const auto reply = registration.dispatch(request);

            if (reply.status == STATUS_PENDING)
            {
                throw std::runtime_error("Device endpoint v1 does not support pending completion");
            }

            if (request.operation != device_endpoint_operation::create && reply.context != request.context)
            {
                throw std::runtime_error("Device endpoint changed its open context");
            }

            return reply;
        }

        class endpoint_file final : public io_device
        {
          public:
            endpoint_file(std::shared_ptr<device_endpoint_registration> registration, device_endpoint_request request)
                : registration_(std::move(registration)),
                  request_(request)
            {
                ++this->registration_->active_files;
            }

            ~endpoint_file() override
            {
                if (!this->closed_)
                {
                    --this->registration_->active_files;
                    ++this->registration_->abandoned_files;
                }
            }

            NTSTATUS io_control(windows_emulator& win_emu, const io_device_context& context) override
            {
                if (this->closed_ || this->cleaned_)
                {
                    return STATUS_INVALID_HANDLE;
                }

                auto request = this->request_;
                request.operation = device_endpoint_operation::control;
                request.thread_id = context.thread().id;
                request.control_code = context.io_control_code;
                request.input_buffer = context.input_buffer;
                request.input_length = context.input_buffer_length;
                request.output_buffer = context.output_buffer;
                request.output_length = context.output_buffer_length;
                request.event = win_emu.process.event_handle_of(context.event).bits;
                request.apc_routine = context.apc_routine;
                request.apc_context = context.apc_context;
                request.io_status_block = context.io_status_block.value();

                const auto reply = dispatch(*this->registration_, request);

                if (context.io_status_block)
                {
                    context.io_status_block.write({.Status = reply.status, .Information = reply.information});
                }

                return reply.status;
            }

            NTSTATUS close(windows_emulator&, const vcpu_context& vcpu) override
            {
                if (this->closing_)
                {
                    throw std::runtime_error("Reentrant device endpoint close is unsupported");
                }

                if (this->closed_)
                {
                    return STATUS_INVALID_HANDLE;
                }

                this->closing_ = true;

                const auto reset_closing = utils::finally([&] { this->closing_ = false; });
                auto request = this->request_;

                request.thread_id = vcpu.thread().id;

                if (!this->cleaned_)
                {
                    request.operation = device_endpoint_operation::cleanup;
                    dispatch(*this->registration_, request);
                    this->cleaned_ = true;
                }

                request.operation = device_endpoint_operation::close;
                dispatch(*this->registration_, request);
                this->closed_ = true;
                --this->registration_->active_files;

                return STATUS_SUCCESS;
            }

            void serialize_object(utils::buffer_serializer&) const override
            {
                throw std::runtime_error("Device endpoint backend snapshots are not supported");
            }

            void deserialize_object(utils::buffer_deserializer&) override
            {
                throw std::runtime_error("Device endpoint backend snapshots are not supported");
            }

          private:
            std::shared_ptr<device_endpoint_registration> registration_;
            device_endpoint_request request_;
            bool cleaned_{};
            bool closed_{};
            bool closing_{};
        };
    }

    device_endpoint_open_result open_device_endpoint(
        const std::shared_ptr<device_endpoint_registration>& registration,
        const device_endpoint_request& request
    )
    {
        if (!registration || request.operation != device_endpoint_operation::create || request.context)
        {
            throw std::invalid_argument("Invalid device endpoint create request");
        }

        const auto reply = dispatch(*registration, request);

        if (!NT_SUCCESS(reply.status))
        {
            return {.status = reply.status, .information = reply.information, .device = {}};
        }

        if (!reply.context)
        {
            throw std::runtime_error("Successful device create requires an owned backend context");
        }

        auto owned_request = request;
        owned_request.context = reply.context;

        return {
            .status = reply.status,
            .information = reply.information,
            .device = std::make_unique<endpoint_file>(registration, owned_request),
        };
    }

    void prepare_endpoint_process_exit(windows_emulator& emu, const vcpu_context& vcpu, const NTSTATUS status)
    {
        if (emu.device_endpoints.empty())
        {
            return;
        }

        if (emu.vcpu_count() != 1 || emu.process.is_wow64_process)
        {
            throw std::runtime_error("Device endpoint process exit requires one x64 vCPU");
        }

        std::vector<uint32_t> other_threads;

        for (const auto& thread : emu.process.threads | std::views::values)
        {
            if (&thread != vcpu.active_thread && !thread.exit_status.has_value())
            {
                other_threads.push_back(thread.id);
            }
        }

        for (const auto tid : other_threads)
        {
            auto* thread = emu.process.find_thread_by_id(tid);

            if (!thread)
            {
                throw std::runtime_error("Endpoint process exit lost a live thread");
            }

            emu.process.terminate_thread(emu, *thread, status);
        }

        std::vector<handle> files;

        for (const auto& [index, device] : emu.process.devices)
        {
            if (device.get_internal_device<endpoint_file>())
            {
                files.push_back(emu.process.devices.make_handle(index));
            }
        }

        for (const auto h : files)
        {
            auto* device = emu.process.devices.get(h);

            if (!device || !device->get_internal_device<endpoint_file>() || !device->ref_count)
            {
                throw std::runtime_error("Endpoint process exit lost a file reference");
            }

            {
                if (emu.process.devices.block_mutation(true))
                {
                    throw std::runtime_error("Endpoint process exit cannot nest handle-store ownership");
                }

                const auto unblock = utils::finally([&] { emu.process.devices.block_mutation(false); });
                const auto closed = device->close(emu, vcpu);

                if (!NT_SUCCESS(closed))
                {
                    throw std::runtime_error("Endpoint process exit did not close its file");
                }
            }

            // Duplicate handles in this store share a reference count. Process
            // exit releases every process-owned reference after one file close.
            device->ref_count = 1;

            if (!emu.process.devices.erase(h))
            {
                throw std::runtime_error("Endpoint process exit could not release its file");
            }
        }
    }
}
