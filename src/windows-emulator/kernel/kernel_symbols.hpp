#pragma once

#include "../std_include.hpp"

namespace sogen::kernel
{
    // The public symbols of an image, read from the program database (PDB) its debug directory names. They name the
    // routines and variables of the kernel that it does not export.
    class image_symbols
    {
      public:
        // Reads the PDB of the image file from a symbol store: <store>\<pdb name>\<GUID><age>\<pdb name>, as debuggers
        // keep them. A PDB that is not the image's (another GUID or age) is not taken. On failure, error says why.
        static std::optional<image_symbols> load(const std::filesystem::path& store, std::span<const std::byte> image_file,
                                                 std::string& error);

        std::optional<uint32_t> find(std::string_view name) const;
        // The symbol at or below an address, and how far the address is past it.
        std::optional<std::pair<std::string_view, uint32_t>> nearest(uint32_t rva) const;

        size_t size() const
        {
            return this->by_rva_.size();
        }

      private:
        std::vector<std::pair<uint32_t, std::string>> by_rva_{};
        std::unordered_map<std::string, uint32_t> by_name_{};
    };
}
