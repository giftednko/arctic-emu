#pragma once

#include "uefi_signature_database.hpp"

#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace sogen::uefi
{
    // The keys and databases of secure boot a directory of the host holds, by the name of their variable. A file
    // belongs to the variable its name begins with - PK, KEK, db, dbx, dbt or dbr, up to the first dot, dash,
    // underscore or space, in letters of any case - and any number of files to one. It holds certificates (X.509, as
    // DER or as PEM), signature lists as a variable has them, or such lists behind the descriptor of a signed update.
    // Any other file is left alone. Throws for a file that has a variable's name and none of that in it, and for a
    // platform key that is not one certificate.
    std::map<std::u16string_view, std::vector<uint8_t>> read_key_directory(const std::filesystem::path& directory);
}
