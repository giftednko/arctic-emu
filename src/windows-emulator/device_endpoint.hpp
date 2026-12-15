#pragma once

#include "io_device.hpp"
#include <functional>

namespace sogen
{
    constexpr ULONG endpoint_case_insensitive = 0x40; // OBJ_CASE_INSENSITIVE.

    enum class device_endpoint_operation
    {
        create,
        control,
        cleanup,
        close,
    };

    struct device_endpoint_request
    {
        device_endpoint_operation operation{};
        uint64_t context{};
        uint64_t thread_id{};
        uint64_t process_id{};
        uint32_t requestor_mode{1};
        uint32_t desired_access{};
        uint32_t share_access{};
        uint32_t disposition{};
        uint32_t options{};
        uint32_t attributes{};
        uint32_t file_attributes{};
        uint64_t root_directory{};
        uint64_t allocation_size_pointer{};
        uint64_t ea_buffer{};
        uint32_t ea_length{};
        uint32_t control_code{};
        uint64_t input_buffer{};
        uint32_t input_length{};
        uint64_t output_buffer{};
        uint32_t output_length{};
        uint64_t event{};
        uint64_t apc_routine{};
        uint64_t apc_context{};
        uint64_t io_status_block{};
    };

    struct device_endpoint_reply
    {
        NTSTATUS status{STATUS_NOT_SUPPORTED};
        uint64_t information{};
        uint64_t context{};
    };

    struct device_endpoint_registration
    {
        std::function<device_endpoint_reply(const device_endpoint_request&)> dispatch;
        size_t active_files{};
        size_t abandoned_files{};
    };

    struct device_endpoint_open_result
    {
        NTSTATUS status{STATUS_NOT_SUPPORTED};
        uint64_t information{};
        std::unique_ptr<io_device> device;
    };

    device_endpoint_open_result open_device_endpoint(const std::shared_ptr<device_endpoint_registration>& registration,
                                                     const device_endpoint_request& request);
    void prepare_endpoint_process_exit(windows_emulator& emu, const vcpu_context& vcpu, NTSTATUS status);
}
