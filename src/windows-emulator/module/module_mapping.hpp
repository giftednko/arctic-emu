#pragma once

#include "mapped_module.hpp"
#include "../memory_manager.hpp"

namespace sogen
{

    struct pe_image_data
    {
        std::vector<std::byte> bytes;
        exported_symbols exports;
    };

    // Read provider metadata without creating a guest allocation or image-load notification.
    pe_image_data read_pe64_image(std::span<const std::byte> file_data);

    template <typename T>
    mapped_module map_module_from_data(memory_manager& memory, std::span<const std::byte> data, std::filesystem::path file,
                                       windows_path module_path, uint64_t relocation_base = 0);

    template <typename T>
    mapped_module map_module_from_memory(memory_manager& memory, uint64_t base_address, uint64_t image_size, windows_path module_path);

    bool unmap_module(memory_manager& memory, const mapped_module& mod);

} // namespace sogen
