#include "../std_include.hpp"
#include "registry_manager.hpp"
#include "registry_utils.hpp"
#include "../process/token_snapshot.hpp"

#include <serialization_helper.hpp>

#include "hive_parser.hpp"

namespace sogen
{

    namespace
    {
        bool is_subpath(const utils::path_key& root, const utils::path_key& p)
        {
            auto root_it = root.get().begin();
            auto p_it = p.get().begin();

            for (; root_it != root.get().end(); ++root_it, ++p_it)
            {
                if (p_it == p.get().end() || *root_it != *p_it)
                {
                    return false;
                }
            }

            return true;
        }

        void register_hive(
            registry_manager::hive_map& hives,
            const utils::path_key& key,
            const std::filesystem::path& file
        )
        {
            hives[key] = std::make_unique<hive_parser>(file);
        }

        void register_optional_hive(
            registry_manager::hive_map& hives,
            const utils::path_key& key,
            const std::filesystem::path& file
        )
        {
            if (!std::filesystem::is_regular_file(file))
            {
                return;
            }

            hives[key] = std::make_unique<hive_parser>(file);
        }

        std::pair<utils::path_key, bool> perform_path_substitution(
            const std::map<utils::path_key, utils::path_key>& path_mapping,
            utils::path_key path
        )
        {
            for (const auto& mapping : path_mapping)
            {
                if (path == mapping.first)
                {
                    return {mapping.second, true};
                }

                if (is_subpath(mapping.first, path))
                {
                    return {mapping.second.get() / path.get().lexically_relative(mapping.first.get()), true};
                }
            }

            return {std::move(path), false};
        }

        // lexically_relative names a hive's own root ".", which no sub key of the hive matches.
        utils::path_key path_below_hive(const utils::path_key& key, const utils::path_key& hive)
        {
            return key == hive ? utils::path_key{} : utils::path_key{key.get().lexically_relative(hive.get())};
        }

        // path_key splits a key path at '/' as well as '\'.
        std::optional<std::vector<std::u16string_view>> split_plain_key_path(const std::u16string_view path)
        {
            if (path.empty() || path.find(u':') != std::u16string_view::npos)
            {
                return std::nullopt;
            }

            std::vector<std::u16string_view> parts{};

            for (size_t start = 0;;)
            {
                const auto end = std::min(path.find_first_of(u"\\/", start), path.size());
                const auto part = path.substr(start, end - start);

                if (part.empty() || part == u"." || part == u"..")
                {
                    return std::nullopt;
                }

                parts.push_back(part);

                if (end == path.size())
                {
                    return parts;
                }

                start = end + 1;
            }
        }
    }

    registry_manager::registry_manager() = default;
    registry_manager::~registry_manager() = default;
    registry_manager::registry_manager(registry_manager&&) noexcept = default;
    registry_manager& registry_manager::operator=(registry_manager&&) noexcept = default;

    registry_manager::registry_manager(const std::filesystem::path& hive_path)
        : hive_path_(std::filesystem::absolute(hive_path))
    {
        this->setup();
    }

    registry_manager::registry_manager(const registry_profile& profile)
    {
        if (profile.keys.empty() || profile.keys.size() > 4096 || profile.aliases.size() > 32
            || profile.user_sid.empty() || profile.user_sid.size() > 184 || !profile.user_sid.starts_with("S-1-"))
        {
            throw std::invalid_argument("Registry profile bounds or declared SID are invalid");
        }

        const auto validate_sid = [](const std::string& sid) {
            std::vector<std::string> parts;
            size_t begin = 0;

            for (;;)
            {
                const auto end = sid.find('-', begin);
                parts.push_back(sid.substr(begin, end == std::string::npos ? end : end - begin));

                if (end == std::string::npos)
                {
                    break;
                }

                begin = end + 1;
            }

            if (parts.size() < 3 || parts.size() > 18 || parts[0] != "S" || parts[1] != "1")
            {
                throw std::invalid_argument("Registry profile SID grammar is invalid");
            }

            for (size_t i = 2; i < parts.size(); ++i)
            {
                const auto& part = parts[i];
                uint64_t number = 0;
                const uint64_t limit = i == 2 ? 0xffffffffffffULL : 0xffffffffULL;

                if (part.empty() || (part.size() > 1 && part[0] == '0'))
                {
                    throw std::invalid_argument("Registry profile SID component is invalid");
                }

                for (const auto ch : part)
                {
                    if (ch < '0' || ch > '9' || number > (limit - (ch - '0')) / 10)
                    {
                        throw std::invalid_argument("Registry profile SID numeric bound");
                    }

                    number = number * 10 + (ch - '0');
                }
            }
        };

        validate_sid(profile.user_sid);

        const auto validate_path = [](const std::filesystem::path& path) {
            const auto name = path.string();
            std::string root;

            if (name.starts_with("\\Registry\\Machine"))
            {
                root = "\\Registry\\Machine";
            }
            else if (name.starts_with("\\Registry\\User"))
            {
                root = "\\Registry\\User";
            }

            if (root.empty() || name.size() > 32767 || name.find('/') != std::string::npos
                || name.find('\0') != std::string::npos || (name.size() > root.size() && name[root.size()] != '\\')
                || name.ends_with('\\') || name.find("\\\\") != std::string::npos)
            {
                throw std::invalid_argument("Registry profile requires explicit NT path components");
            }

            for (const auto ch : name)
            {
                if (static_cast<unsigned char>(ch) < 32 || static_cast<unsigned char>(ch) > 126)
                {
                    throw std::invalid_argument("Unqualified registry profile path");
                }
            }

            for (const auto& part : path)
            {
                if (part == "." || part == "..")
                {
                    throw std::invalid_argument("Unqualified registry profile alias");
                }
            }
        };

        size_t total = 0;

        for (const auto& row : profile.keys)
        {
            validate_path(row.path);

            const utils::path_key path{row.path};

            if (!this->profile_keys_.emplace(path, row).second || (row.status != 0 && row.status != 0xc0000034)
                || row.values.size() > 32768
                || (row.status && (!row.values.empty() || row.complete_values || row.value_order || row.subkey_order)))
            {
                throw std::invalid_argument("Registry profile observation is duplicated or unsupported");
            }

            if (row.subkey_information)
            {
                if (row.status || !row.subkey_order || row.subkey_order->size() != row.subkey_information->size())
                {
                    throw std::invalid_argument("Registry child information requires complete positive native order");
                }

                for (size_t index = 0; index < row.subkey_information->size(); ++index)
                {
                    const auto name = u8_to_u16((*row.subkey_order)[index]);

                    for (size_t info_class = 0; info_class < 2; ++info_class)
                    {
                        const auto& data = (*row.subkey_information)[index][info_class];
                        const size_t header = info_class == 0 ? 16 : 24;

                        total += data.size();

                        const auto name_end = header + name.size() * 2;

                        if (data.size() < name_end || (info_class == 0 && data.size() != name_end)
                            || data.size() > 65536 || total > 64 * 1024 * 1024
                            || std::memcmp(data.data() + header, name.data(), name.size() * 2) != 0)
                        {
                            throw std::invalid_argument(
                                "Registry child information name or extent differs from native order"
                            );
                        }

                        uint32_t name_length{};
                        std::memcpy(&name_length, data.data() + header - 4, sizeof(name_length));

                        if (name_length != name.size() * 2)
                        {
                            throw std::invalid_argument("Registry child information name length differs");
                        }

                        if (info_class == 1)
                        {
                            uint32_t class_offset{};
                            uint32_t class_length{};

                            std::memcpy(&class_offset, data.data() + 12, sizeof(class_offset));
                            std::memcpy(&class_length, data.data() + 16, sizeof(class_length));

                            if ((!class_length && class_offset != UINT32_MAX)
                                || (class_length
                                    && (class_length % 2 || class_offset < name_end
                                        || static_cast<uint64_t>(class_offset) + class_length > data.size())))
                            {
                                throw std::invalid_argument("Registry child information class extent is invalid");
                            }
                        }
                    }
                }
            }

            if (row.name_information)
            {
                const auto& data = *row.name_information;
                uint32_t name_length{};

                if (row.status || data.size() < 4 || data.size() > 65536)
                {
                    throw std::invalid_argument("Registry name information requires a bounded positive record");
                }

                std::memcpy(&name_length, data.data(), sizeof(name_length));

                if (name_length != data.size() - 4 || name_length % 2 != 0)
                {
                    throw std::invalid_argument("Registry name information extent is invalid");
                }

                std::u16string name(name_length / 2, u'\0');
                std::memcpy(name.data(), data.data() + 4, name_length);

                const utils::path_key normalized{std::filesystem::path{name}};

                if (name.find(u'\0') != std::u16string::npos
                    || !is_subpath(utils::path_key{uR"(\Registry)"}, normalized))
                {
                    throw std::invalid_argument("Registry name information is not an absolute native key name");
                }

                total += data.size();

                if (total > 64 * 1024 * 1024)
                {
                    throw std::invalid_argument("Registry name information byte bound exceeded");
                }
            }

            if (row.cached_information)
            {
                const auto& data = *row.cached_information;

                if (row.status || !row.complete_values || data.size() != sizeof(KEY_CACHED_INFORMATION))
                {
                    throw std::invalid_argument(
                        "Registry cached information requires a complete positive native record"
                    );
                }

                KEY_CACHED_INFORMATION info{};
                std::memcpy(&info, data.data(), sizeof(info));

                if (info.Values != row.values.size() || (row.subkey_order && info.SubKeys != row.subkey_order->size())
                    || info.NameLength != row.path.filename().u16string().size() * 2)
                {
                    throw std::invalid_argument("Registry cached information differs from captured key");
                }

                total += data.size();

                if (total > 64 * 1024 * 1024)
                {
                    throw std::invalid_argument("Registry cached information byte bound exceeded");
                }
            }

            if (row.security)
            {
                const auto digest = [](const std::string& value) {
                    return value.size() == 64 && std::ranges::all_of(value, [](char c) {
                               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                           });
                };

                if (row.status || !digest(row.security->token_sha256) || !digest(row.security->source_sha256))
                {
                    throw std::invalid_argument("Registry security requires a positive row and exact input digests");
                }

                total += row.security->descriptor.size();

                if (total > 64 * 1024 * 1024)
                {
                    throw std::invalid_argument("Registry security byte bound exceeded");
                }

                validate_registry_security_descriptor(row.security->descriptor);
            }

            auto& bucket = this->overlay_values_[path];

            for (const auto& value : row.values)
            {
                total += value.data.size();

                if (value.name.size() > 16383 || value.name.find('\0') != std::string::npos
                    || value.data.size() > 1024 * 1024 || total > 64 * 1024 * 1024
                    || !bucket.values.emplace(value.name, overlay_value{.type = value.type, .data = value.data}).second)
                {
                    throw std::invalid_argument("Registry profile value exceeds its bound or is duplicated");
                }
            }

            if (row.value_order)
            {
                utils::insensitive_string_map<bool> names;

                if (!row.complete_values || row.value_order->size() != row.values.size())
                {
                    throw std::invalid_argument("Registry profile value order is incomplete");
                }

                for (const auto& name : *row.value_order)
                {
                    if (!bucket.values.contains(name) || !names.emplace(name, true).second)
                    {
                        throw std::invalid_argument("Registry profile value order conflicts");
                    }
                }
            }

            if (row.subkey_order)
            {
                if (row.subkey_order->size() > 32768)
                {
                    throw std::invalid_argument("Registry profile child count exceeds its bound");
                }

                for (const auto& name : *row.subkey_order)
                {
                    if (name.empty() || name.size() > 255 || name.find_first_of("\\/\0", 0, 3) != std::string::npos
                        || !bucket.sub_keys.emplace(name, true).second)
                    {
                        throw std::invalid_argument("Registry profile child order conflicts");
                    }
                }
            }
        }

        for (const auto& [path, row] : this->profile_keys_)
        {
            if (row.status)
            {
                continue;
            }

            for (auto parent = path.get().parent_path(); parent.has_relative_path(); parent = parent.parent_path())
            {
                const auto ancestor = this->profile_keys_.find(utils::path_key{parent});

                if (ancestor != this->profile_keys_.end() && ancestor->second.status == 0xc0000034)
                {
                    throw std::invalid_argument("Registry profile positive key has an observed absent ancestor");
                }
            }
        }

        for (const auto& [from, to] : profile.aliases)
        {
            validate_path(from);
            validate_path(to);

            for (const auto& [observed, row] : this->profile_keys_)
            {
                if (is_subpath(utils::path_key{from}, observed))
                {
                    throw std::invalid_argument("Registry profile alias shadows an observed subtree");
                }
            }

            if (is_subpath(utils::path_key{from}, utils::path_key{to})
                || !this->path_mapping_.emplace(utils::path_key{from}, utils::path_key{to}).second)
            {
                throw std::invalid_argument("Registry profile alias overlaps an observation");
            }
        }

        for (const auto& [from, to] : this->path_mapping_)
        {
            auto current = to;

            for (size_t index = 0; index <= this->path_mapping_.size(); ++index)
            {
                auto [next, changed] = perform_path_substitution(this->path_mapping_, current);

                if (!changed)
                {
                    break;
                }

                if (next == from || index == this->path_mapping_.size())
                {
                    throw std::invalid_argument("Registry profile alias cycle");
                }

                current = std::move(next);
            }
        }

        this->profile_ = profile;
    }

    const std::string& registry_manager::profile_user_sid() const
    {
        if (!this->profile_)
        {
            throw std::runtime_error("No registry profile identity");
        }

        return this->profile_->user_sid;
    }

    const std::optional<registry_key_security>& registry_manager::key_security(const registry_key& key) const
    {
        return observed_key(key).security;
    }

    const registry_profile_key& registry_manager::observed_key(const registry_key& key) const
    {
        if (key.is_deleted())
        {
            throw std::runtime_error("Registry profile handle refers to a deleted key");
        }

        const auto path = registry_manager::get_full_key_path(key);
        const auto found = this->profile_keys_.find(path);

        if (found == this->profile_keys_.end() || found->second.status)
        {
            throw std::runtime_error("Registry profile key is unavailable: " + path.get().string());
        }

        return found->second;
    }

    void registry_manager::setup()
    {
        this->path_mapping_.clear();
        this->overlay_values_.clear();
        this->key_generations_.clear();
        this->hives_.clear();

        const std::filesystem::path root = R"(\registry)";
        const std::filesystem::path machine = root / "machine";
        const std::filesystem::path user = root / "user";

        register_hive(this->hives_, machine / "system", this->hive_path_ / "SYSTEM");
        register_hive(this->hives_, machine / "software", this->hive_path_ / "SOFTWARE");

        register_optional_hive(this->hives_, machine / "hardware", this->hive_path_ / "HARDWARE");

        // SYSTEM-only hives that applications cannot open. Newer Windows builds refuse REG SAVE for them,
        // even from SYSTEM, so a root grabbed there has none.
        register_optional_hive(this->hives_, machine / "security", this->hive_path_ / "SECURITY");
        register_optional_hive(this->hives_, machine / "sam", this->hive_path_ / "SAM");

        register_hive(this->hives_, root / "user", this->hive_path_ / "NTUSER.DAT");

        this->add_path_mapping(user / registry_utils::get_user_sid_string(*this), user);
        this->add_path_mapping(user / ".Default", user);

        this->add_path_mapping(machine / "system" / "CurrentControlSet", machine / "system" / "ControlSet001");

        this->add_path_mapping(
            machine / "system" / "ControlSet001" / "Control" / "ComputerName" / "ActiveComputerName",
            machine / "system" / "ControlSet001" / "Control" / "ComputerName" / "ComputerName"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Classes", machine / "SOFTWARE" / "Classes" / "Wow6432Node"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Classes" / "Wow6432Node" / "AppID", machine / "SOFTWARE" / "Classes" / "AppID"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Classes" / "Wow6432Node" / "PROTOCOLS",
            machine / "SOFTWARE" / "Classes" / "PROTOCOLS"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Classes" / "Wow6432Node" / "TypeLib", machine / "SOFTWARE" / "Classes" / "TypeLib"
        );

        this->add_path_mapping(machine / "SOFTWARE" / "Wow6432Node" / "Clients", machine / "SOFTWARE" / "Clients");

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Cellular",
            machine / "SOFTWARE" / "Microsoft" / "Cellular"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "COM3", machine / "SOFTWARE" / "Microsoft" / "COM3"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Cryptography" / "Calais" / "Current",
            machine / "SOFTWARE" / "Microsoft" / "Cryptography" / "Calais" / "Current"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Cryptography" / "Calais" / "Readers",
            machine / "SOFTWARE" / "Microsoft" / "Cryptography" / "Calais" / "Readers"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Cryptography" / "Services",
            machine / "SOFTWARE" / "Microsoft" / "Cryptography" / "Services"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "CTF" / "SystemShared",
            machine / "SOFTWARE" / "Microsoft" / "CTF" / "SystemShared"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "CTF" / "TIP",
            machine / "SOFTWARE" / "Microsoft" / "CTF" / "TIP"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "DeviceReg",
            machine / "SOFTWARE" / "Microsoft" / "DeviceReg"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "DFS", machine / "SOFTWARE" / "Microsoft" / "DFS"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Driver Signing",
            machine / "SOFTWARE" / "Microsoft" / "Driver Signing"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "EnterpriseCertificates",
            machine / "SOFTWARE" / "Microsoft" / "EnterpriseCertificates"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "EventSystem",
            machine / "SOFTWARE" / "Microsoft" / "EventSystem"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "FingerKB",
            machine / "SOFTWARE" / "Microsoft" / "FingerKB"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "FuzzyDS",
            machine / "SOFTWARE" / "Microsoft" / "FuzzyDS"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Input", machine / "SOFTWARE" / "Microsoft" / "Input"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "LanguageOverlay",
            machine / "SOFTWARE" / "Microsoft" / "LanguageOverlay"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Messaging",
            machine / "SOFTWARE" / "Microsoft" / "Messaging"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "MSMQ", machine / "SOFTWARE" / "Microsoft" / "MSMQ"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "MTF", machine / "SOFTWARE" / "Microsoft" / "MTF"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "MTFFuzzyFactors",
            machine / "SOFTWARE" / "Microsoft" / "MTFFuzzyFactors"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "MTFInputType",
            machine / "SOFTWARE" / "Microsoft" / "MTFInputType"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "MTFKeyboardMappings",
            machine / "SOFTWARE" / "Microsoft" / "MTFKeyboardMappings"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Non-Driver Signing",
            machine / "SOFTWARE" / "Microsoft" / "Non-Driver Signing"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Notepad" / "DefaultFonts",
            machine / "SOFTWARE" / "Microsoft" / "Notepad" / "DefaultFonts"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Ole", machine / "SOFTWARE" / "Microsoft" / "Ole"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Phone", machine / "SOFTWARE" / "Microsoft" / "Phone"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Pim", machine / "SOFTWARE" / "Microsoft" / "Pim"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Poom", machine / "SOFTWARE" / "Microsoft" / "Poom"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Ras", machine / "SOFTWARE" / "Microsoft" / "Ras"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Rpc", machine / "SOFTWARE" / "Microsoft" / "Rpc"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "SecurityManager",
            machine / "SOFTWARE" / "Microsoft" / "SecurityManager"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Semgr", machine / "SOFTWARE" / "Microsoft" / "Semgr"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Shell", machine / "SOFTWARE" / "Microsoft" / "Shell"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Software" / "Microsoft" / "Shared Tools" / "Msinfo",
            machine / "SOFTWARE" / "Microsoft" / "Software" / "Microsoft" / "Shared Tools" / "Msinfo"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "SystemCertificates",
            machine / "SOFTWARE" / "Microsoft" / "SystemCertificates"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "TermServLicensing",
            machine / "SOFTWARE" / "Microsoft" / "TermServLicensing"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Transaction Server",
            machine / "SOFTWARE" / "Microsoft" / "Transaction Server"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Unified Store",
            machine / "SOFTWARE" / "Microsoft" / "Unified Store"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "UserData",
            machine / "SOFTWARE" / "Microsoft" / "UserData"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Console",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Console"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Containers",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Containers"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "FontDPI",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "FontDPI"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "FontLink",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "FontLink"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "FontMapper",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "FontMapper"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Fonts",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Fonts"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "FontSubstitutes",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "FontSubstitutes"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "GRE_Initialize",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "GRE_Initialize"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion"
                / "Image File Execution Options",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Image File Execution Options"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "LanguagePack",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "LanguagePack"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "NetworkCards",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "NetworkCards"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Perflib",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Perflib"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Ports",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Ports"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Print",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Print"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "ProfileList",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "ProfileList"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Time Zones",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Time Zones"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Virtualization"
                / "HvSocket",
            machine / "SOFTWARE" / "Microsoft" / "Windows NT" / "CurrentVersion" / "Virtualization" / "HvSocket"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows Search",
            machine / "SOFTWARE" / "Microsoft" / "Windows Search"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "App Paths",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "App Paths"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Control Panel"
                / "Cursors" / "Schemes",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Control Panel" / "Cursors" / "Schemes"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Control Panel"
                / "Theme",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Control Panel" / "Theme"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Control Panel"
                / "ThemeVolatile",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Control Panel" / "ThemeVolatile"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Explorer"
                / "AutoplayHandlers",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Explorer" / "AutoplayHandlers"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Explorer"
                / "DriveIcons",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Explorer" / "DriveIcons"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Explorer" / "KindMap",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Explorer" / "KindMap"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Group Policy",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Group Policy"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Parental Controls",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Parental Controls"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Policies",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Policies"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "PreviewHandlers",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "PreviewHandlers"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Setup",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Setup"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "Windows" / "CurrentVersion" / "Telephony"
                / "Locations",
            machine / "SOFTWARE" / "Microsoft" / "Windows" / "CurrentVersion" / "Telephony" / "Locations"
        );

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "Microsoft" / "XAML", machine / "SOFTWARE" / "Microsoft" / "XAML"
        );

        this->add_path_mapping(machine / "SOFTWARE" / "Wow6432Node" / "Policies", machine / "SOFTWARE" / "Policies");

        this->add_path_mapping(
            machine / "SOFTWARE" / "Wow6432Node" / "RegisteredApplications",
            machine / "SOFTWARE" / "RegisteredApplications"
        );
    }

    utils::path_key registry_manager::normalize_path(utils::path_key path) const
    {
        const size_t limit = this->profile_ ? this->path_mapping_.size() + 1 : 10;

        for (size_t i = 0; i < limit; ++i)
        {
            auto [new_path, changed] = perform_path_substitution(this->path_mapping_, std::move(path));
            path = std::move(new_path);

            if (!changed)
            {
                return path;
            }
        }

        if (this->profile_)
        {
            throw std::runtime_error("Registry profile alias did not converge");
        }

        return path;
    }

    void registry_manager::add_path_mapping(const utils::path_key& key, const utils::path_key& value)
    {
        this->path_mapping_[key] = value;
    }

    const utils::path_key& registry_manager::get_full_key_path(const registry_key& key)
    {
        if (!key.full_path)
        {
            key.full_path = key.path.get().empty() ? key.hive : utils::path_key{key.hive.get() / key.path.get()};
        }

        return *key.full_path;
    }

    uint64_t registry_manager::get_generation(const utils::path_key& full_path) const
    {
        const auto entry = this->key_generations_.find(full_path);

        if (entry == this->key_generations_.end())
        {
            return 0;
        }

        return entry->second;
    }

    std::optional<registry_key> registry_manager::get_key(const utils::path_key& key)
    {
        static const utils::path_key machine_root{"\\registry\\machine"};
        static const utils::path_key user_root{"\\registry\\user"};

        const auto normal_key = this->normalize_path(key);

        if (this->profile_)
        {
            const auto found = this->profile_keys_.find(normal_key);

            if (found == this->profile_keys_.end())
            {
                for (auto parent = normal_key.get().parent_path(); parent.has_relative_path();
                     parent = parent.parent_path())
                {
                    const auto ancestor = this->profile_keys_.find(utils::path_key{parent});

                    if (ancestor != this->profile_keys_.end() && ancestor->second.status == 0xc0000034)
                    {
                        return std::nullopt;
                    }
                }

                const auto parent = this->profile_keys_.find(utils::path_key{normal_key.get().parent_path()});

                if (parent != this->profile_keys_.end() && parent->second.status == 0 && parent->second.subkey_order)
                {
                    const bool present = std::ranges::any_of(*parent->second.subkey_order, [&](const auto& name) {
                        return utils::path_key{parent->first.get() / std::filesystem::path{u8_to_u16(name)}}
                        == normal_key;
                    });

                    if (!present)
                    {
                        return std::nullopt;
                    }
                }

                throw std::runtime_error("Registry profile unknown key: " + u16_to_u8(normal_key.get().u16string()));
            }

            if (found->second.status == 0xc0000034)
            {
                return std::nullopt;
            }

            registry_key result{};
            result.hive = normal_key;

            auto& lifetime = this->profile_lifetimes_[normal_key];

            if (!lifetime)
            {
                lifetime = std::make_shared<registry_key_lifetime>();
            }

            result.lifetime = lifetime;

            return result;
        }

        if (is_subpath(normal_key, machine_root) || is_subpath(normal_key, user_root))
        {
            registry_key reg_key{};
            reg_key.hive = normal_key;

            return {std::move(reg_key)};
        }

        const auto iterator = this->find_hive(normal_key);

        if (iterator == this->hives_.end())
        {
            return {};
        }

        registry_key reg_key{};
        reg_key.hive = iterator->first.get();
        reg_key.path = path_below_hive(normal_key, reg_key.hive);
        reg_key.generation = this->get_generation(registry_manager::get_full_key_path(reg_key));

        if (!this->key_exists(reg_key))
        {
            return std::nullopt;
        }

        return {std::move(reg_key)};
    }

    std::optional<registry_key> registry_manager::get_sub_key(
        const registry_key& parent,
        const std::u16string_view relative_path
    )
    {
        auto full_path = this->get_unmapped_sub_key_path(parent, relative_path);

        if (!full_path)
        {
            return this->get_key(utils::path_key{parent.hive.get() / parent.path.get() / relative_path});
        }

        registry_key reg_key{};
        reg_key.hive = parent.hive;
        reg_key.path = utils::path_key{parent.path.get() / relative_path};
        reg_key.generation = this->get_generation(*full_path);
        reg_key.full_path = std::move(full_path);

        if (!this->key_exists(reg_key))
        {
            return std::nullopt;
        }

        return {std::move(reg_key)};
    }

    std::optional<utils::path_key> registry_manager::get_unmapped_sub_key_path(
        const registry_key& parent,
        const std::u16string_view relative_path
    ) const
    {
        const auto parts = split_plain_key_path(relative_path);

        if (!parts || !this->hives_.contains(parent.hive))
        {
            return std::nullopt;
        }

        auto full_path = registry_manager::get_full_key_path(parent);

        for (const auto part : *parts)
        {
            full_path = utils::path_key{full_path.get() / part};

            if (this->path_mapping_.contains(full_path))
            {
                return std::nullopt;
            }
        }

        return full_path;
    }

    bool registry_manager::key_exists(const registry_key& key)
    {
        if (key.path.get().empty())
        {
            return true;
        }

        if (this->profile_)
        {
            return !key.is_deleted();
        }

        const auto& full_path = registry_manager::get_full_key_path(key);

        if (key.generation != this->get_generation(full_path) || this->is_deleted_hive_key(full_path))
        {
            return false;
        }

        return this->overlay_values_.contains(full_path) || this->get_hive_key(key).has_value();
    }

    bool registry_manager::is_root_key(const registry_key& key)
    {
        return registry_manager::get_full_key_path(key) == key.hive;
    }

    bool registry_manager::is_deleted_hive_key(const utils::path_key& full_path) const
    {
        const auto parent = this->overlay_values_.find(utils::path_key{full_path.get().parent_path()});

        if (parent == this->overlay_values_.end())
        {
            return false;
        }

        const auto entry = parent->second.sub_keys.find(u16_to_u8(full_path.get().filename().u16string()));

        return entry != parent->second.sub_keys.end() && !entry->second;
    }

    NTSTATUS registry_manager::delete_profile_key(const registry_key& key)
    {
        if (!this->profile_ || !key.lifetime || !key.granted_access)
        {
            throw std::runtime_error("Registry deletion requires a captured key with granted access");
        }

        if ((*key.granted_access & 0x10000u) == 0)
        {
            return STATUS_ACCESS_DENIED;
        }

        if (key.is_deleted())
        {
            return STATUS_SUCCESS;
        }

        if (this->get_sub_key_count(key) != 0)
        {
            return STATUS_CANNOT_DELETE;
        }

        const auto path = registry_manager::get_full_key_path(key);
        const utils::path_key parent_path{path.get().parent_path()};
        const auto parent = this->profile_keys_.find(parent_path);

        if (parent == this->profile_keys_.end() || parent->second.status || !parent->second.subkey_order)
        {
            throw std::runtime_error("Registry deletion requires complete parent enumeration");
        }

        auto updated = parent->second;

        const auto child = std::ranges::find_if(*updated.subkey_order, [&](const auto& name) {
            return utils::path_key{parent_path.get() / std::filesystem::path{u8_to_u16(name)}} == path;
        });

        if (child == updated.subkey_order->end())
        {
            throw std::runtime_error("Registry deletion conflicts with parent enumeration");
        }

        const auto index = std::distance(updated.subkey_order->begin(), child);
        const auto child_name = std::move(*child);

        updated.subkey_order->erase(child);

        if (updated.subkey_information)
        {
            updated.subkey_information->erase(updated.subkey_information->begin() + index);
        }

        if (updated.cached_information)
        {
            KEY_CACHED_INFORMATION info{};
            std::memcpy(&info, updated.cached_information->data(), sizeof(info));
            info.SubKeys = static_cast<ULONG>(updated.subkey_order->size());

            // Native deletion preserves LastWriteTime and the maximum until the last child is removed.
            if (info.SubKeys == 0)
            {
                info.MaxNameLen = 0;
            }

            std::memcpy(updated.cached_information->data(), &info, sizeof(info));
        }

        registry_profile_key absent{.path = path.get(), .status = 0xc0000034};

        parent->second = std::move(updated);
        this->overlay_values_.at(parent_path).sub_keys.erase(child_name);
        this->overlay_values_.erase(path);
        this->profile_keys_.at(path) = std::move(absent);
        key.lifetime->deleted = true;
        this->profile_lifetimes_.erase(path);

        return STATUS_SUCCESS;
    }

    registry_key registry_manager::create_profile_key(
        const std::filesystem::path& key,
        registry_key_security security,
        const uint64_t timestamp
    )
    {
        if (!this->profile_)
        {
            throw std::runtime_error("Registry profile creation requires a captured profile");
        }

        const auto path = this->normalize_path(utils::path_key{key});
        const utils::path_key parent_path{path.get().parent_path()};
        const auto parent = this->profile_keys_.find(parent_path);

        if (parent == this->profile_keys_.end() || parent->second.status || !parent->second.subkey_order)
        {
            throw std::runtime_error("Registry creation requires complete parent enumeration");
        }

        if (this->get_key(path))
        {
            throw std::runtime_error("Registry creation requires an absent key");
        }

        const auto name = key.filename().u16string();

        if (name.empty() || name.size() > 255 || name.find(u'\0') != std::u16string::npos)
        {
            throw std::runtime_error("Registry creation name is unqualified");
        }

        validate_registry_security_descriptor(security.descriptor);

        const auto name_bytes = static_cast<ULONG>(name.size() * sizeof(char16_t));
        auto updated = parent->second;

        const auto child = std::ranges::find_if(*updated.subkey_order, [&](const auto& existing) {
            return !(
                utils::path_key{std::filesystem::path{u8_to_u16(existing)}}
                < utils::path_key{std::filesystem::path{name}}
            );
        });

        if (child != updated.subkey_order->end()
            && utils::path_key{std::filesystem::path{u8_to_u16(*child)}}
                == utils::path_key{std::filesystem::path{name}})
        {
            throw std::runtime_error("Registry creation conflicts with parent enumeration");
        }

        const auto index = std::distance(updated.subkey_order->begin(), child);
        const auto child_name = u16_to_u8(name);

        updated.subkey_order->insert(child, child_name);

        if (updated.subkey_information)
        {
            std::array<std::vector<uint8_t>, 2> information;

            for (size_t kind = 0; kind < information.size(); ++kind)
            {
                const size_t header = kind == 0 ? 16 : 24;
                auto& bytes = information[kind];

                bytes.resize(header + name_bytes);
                std::memcpy(bytes.data(), &timestamp, sizeof(timestamp));
                std::memcpy(bytes.data() + header - 4, &name_bytes, sizeof(name_bytes));

                if (kind == 1)
                {
                    const uint32_t class_offset = UINT32_MAX;
                    std::memcpy(bytes.data() + 12, &class_offset, sizeof(class_offset));
                }

                std::memcpy(bytes.data() + header, name.data(), name_bytes);
            }

            updated.subkey_information->insert(updated.subkey_information->begin() + index, std::move(information));
        }

        if (updated.cached_information)
        {
            KEY_CACHED_INFORMATION info{};
            std::memcpy(&info, updated.cached_information->data(), sizeof(info));

            info.LastWriteTime.QuadPart = static_cast<LONGLONG>(timestamp);
            info.SubKeys = static_cast<ULONG>(updated.subkey_order->size());
            info.MaxNameLen = std::max(info.MaxNameLen, name_bytes);

            std::memcpy(updated.cached_information->data(), &info, sizeof(info));
        }

        registry_profile_key created{.path = path.get(), .complete_values = true};
        created.value_order.emplace();
        created.subkey_order.emplace();
        created.subkey_information.emplace();
        created.security = std::move(security);

        KEY_CACHED_INFORMATION cached{};
        cached.LastWriteTime.QuadPart = static_cast<LONGLONG>(timestamp);
        cached.NameLength = name_bytes;
        created.cached_information = std::vector<uint8_t>(sizeof(cached));
        std::memcpy(created.cached_information->data(), &cached, sizeof(cached));

        if (updated.name_information)
        {
            created.name_information = *updated.name_information;

            auto& bytes = *created.name_information;
            const auto old_size = bytes.size();

            bytes.resize(old_size + sizeof(char16_t) + name_bytes);

            const char16_t separator = u'\\';
            std::memcpy(bytes.data() + old_size, &separator, sizeof(separator));
            std::memcpy(bytes.data() + old_size + sizeof(separator), name.data(), name_bytes);

            const auto length = static_cast<uint32_t>(bytes.size() - sizeof(uint32_t));
            std::memcpy(bytes.data(), &length, sizeof(length));
        }

        registry_key result{};
        result.hive = path;
        result.lifetime = std::make_shared<registry_key_lifetime>();
        parent->second = std::move(updated);
        this->profile_keys_.insert_or_assign(path, std::move(created));
        this->profile_lifetimes_.insert_or_assign(path, result.lifetime);
        this->overlay_values_.at(parent_path).sub_keys.emplace(child_name, true);
        this->overlay_values_.try_emplace(path);

        const auto grandparent = this->profile_keys_.find(utils::path_key{parent_path.get().parent_path()});

        if (grandparent != this->profile_keys_.end() && grandparent->second.subkey_information)
        {
            auto& row = grandparent->second;

            for (size_t i = 0; i < row.subkey_order->size(); ++i)
            {
                if (utils::path_key{grandparent->first.get() / std::filesystem::path{u8_to_u16((*row.subkey_order)[i])}}
                    == parent_path)
                {
                    for (auto& bytes : (*row.subkey_information)[i])
                    {
                        std::memcpy(bytes.data(), &timestamp, sizeof(timestamp));
                    }

                    break;
                }
            }
        }

        return result;
    }

    std::optional<registry_key> registry_manager::create_key(const std::filesystem::path& key)
    {
        if (this->profile_)
        {
            throw std::runtime_error("Registry profile mutation/serialization is unsupported");
        }

        const auto normal_key = this->normalize_path(utils::path_key{key});
        const auto iterator = this->find_hive(normal_key);

        if (iterator == this->hives_.end())
        {
            return std::nullopt;
        }

        if (auto existing = this->get_key(normal_key))
        {
            return existing;
        }

        registry_key reg_key{};
        reg_key.hive = iterator->first.get();
        reg_key.path = path_below_hive(normal_key, reg_key.hive);
        reg_key.generation = this->get_generation(registry_manager::get_full_key_path(reg_key));

        auto display_path_string = key.u16string();
        std::ranges::replace(display_path_string, u'\\', u'/');

        const auto display_path = std::filesystem::path{display_path_string}.lexically_normal();

        std::vector<std::filesystem::path> display_components{};

        for (const auto& component : display_path)
        {
            if (!component.empty() && component != display_path.root_directory())
            {
                display_components.push_back(component);
            }
        }

        const auto component_count = static_cast<size_t>(std::ranges::distance(reg_key.path.get()));

        auto current_path = reg_key.hive.get();
        size_t component_index = 0;

        for (const auto& component : reg_key.path.get())
        {
            const auto parent_path = current_path;

            current_path /= component;

            const auto suffix_index = component_count - 1 - component_index;
            std::u16string display_name = component.u16string();

            if (suffix_index < display_components.size())
            {
                const auto& candidate = display_components[display_components.size() - 1 - suffix_index];
                const auto candidate_u16 = candidate.u16string();

                if (utils::string::to_lower(candidate_u16) == display_name)
                {
                    display_name = candidate_u16;
                }
            }

            const utils::path_key current_key{current_path};

            if (!this->get_key(current_key))
            {
                auto& parent_bucket = this->overlay_values_[utils::path_key{parent_path}];
                parent_bucket.sub_keys.insert_or_assign(u16_to_u8(display_name), true);
                this->overlay_values_.try_emplace(current_key);
            }

            ++component_index;
        }

        return {std::move(reg_key)};
    }

    bool registry_manager::can_create_key(const std::filesystem::path& key) const
    {
        if (this->profile_)
        {
            throw std::runtime_error("Registry profile mutation/serialization is unsupported");
        }

        const auto normal_key = this->normalize_path(utils::path_key{key});

        return this->find_hive(normal_key) != this->hives_.end();
    }

    void registry_manager::delete_key(const registry_key& key)
    {
        const auto full_path = registry_manager::get_full_key_path(key);
        const auto name = u16_to_u8(full_path.get().filename().u16string());
        auto& parent = this->overlay_values_[utils::path_key{full_path.get().parent_path()}];

        ++this->key_generations_[full_path];

        const auto backing_key = this->get_hive_key(key);

        if (!backing_key)
        {
            parent.sub_keys.erase(name);
            this->overlay_values_.erase(full_path);

            return;
        }

        parent.sub_keys.insert_or_assign(name, false);

        auto& values = this->overlay_values_[full_path].values;
        values.clear();

        for (size_t index = 0; index < backing_key->key.get_value_count(backing_key->file); ++index)
        {
            if (const auto* value = backing_key->key.get_value(backing_key->file, index))
            {
                values[value->name].deleted = true;
            }
        }
    }

    std::optional<registry_value> registry_manager::get_value(const registry_key& key, const std::string_view name)
    {
        const auto* observation = this->profile_ ? &this->observed_key(key) : nullptr;

        if (const auto overlay_entry = this->overlay_values_.find(registry_manager::get_full_key_path(key));
            overlay_entry != this->overlay_values_.end())
        {
            if (const auto value_entry = overlay_entry->second.values.find(std::string{name});
                value_entry != overlay_entry->second.values.end())
            {
                if (value_entry->second.deleted)
                {
                    return std::nullopt;
                }

                registry_value v{};
                v.type = value_entry->second.type;
                v.name = value_entry->first;
                v.data = value_entry->second.data;

                return v;
            }
        }

        if (observation)
        {
            if (!observation->complete_values)
            {
                throw std::runtime_error("Registry profile unknown value: " + std::string(name));
            }

            return std::nullopt;
        }

        const auto iterator = this->hives_.find(key.hive);

        if (iterator == this->hives_.end())
        {
            return std::nullopt;
        }

        const auto* entry = iterator->second->get_value(key.path.get(), name);

        if (!entry)
        {
            return std::nullopt;
        }

        registry_value v{};
        v.type = entry->type;
        v.name = entry->name;
        v.data = entry->data;

        return v;
    }

    std::optional<registry_value> registry_manager::get_value(const registry_key& key, const size_t index)
    {
        if (this->profile_)
        {
            const auto& row = this->observed_key(key);

            if (!row.value_order)
            {
                throw std::runtime_error("Registry profile native enumeration order is unknown");
            }

            if (index >= row.value_order->size())
            {
                return std::nullopt;
            }

            return this->get_value(key, (*row.value_order)[index]);
        }

        const auto overlay_entry = this->overlay_values_.find(registry_manager::get_full_key_path(key));
        const auto* bucket = overlay_entry == this->overlay_values_.end() ? nullptr : &overlay_entry->second;
        const auto backing_key = this->get_hive_key(key);

        auto remaining = index;
        auto skip_hive_values = false;

        if (backing_key)
        {
            const auto has_deleted_values = bucket
                && std::ranges::any_of(bucket->values, [](const auto& entry) { return entry.second.deleted; });

            if (!has_deleted_values)
            {
                const auto backing_count = backing_key->key.get_value_count(backing_key->file);

                if (index < backing_count)
                {
                    const auto* entry = backing_key->key.get_value(backing_key->file, index);
                    return entry ? this->get_value(key, entry->name) : std::nullopt;
                }

                remaining = index - backing_count;
                skip_hive_values = true;
            }
        }

        std::optional<registry_value> result{};

        walk_values(bucket, backing_key, skip_hive_values, [&](const registry_value& value) {
            if (remaining > 0)
            {
                --remaining;
                return true;
            }

            result = value;

            return false;
        });

        return result;
    }

    void registry_manager::for_each_value(const registry_key& key, const value_visitor& visit)
    {
        // Here the order is the recorded one.
        if (this->profile_)
        {
            const auto count = this->get_value_count(key);

            for (size_t i = 0; i < count; ++i)
            {
                const auto value = this->get_value(key, i);

                if (value && !visit(*value))
                {
                    return;
                }
            }

            return;
        }

        const auto overlay_entry = this->overlay_values_.find(registry_manager::get_full_key_path(key));
        const auto* bucket = overlay_entry == this->overlay_values_.end() ? nullptr : &overlay_entry->second;

        walk_values(bucket, this->get_hive_key(key), false, visit);
    }

    bool registry_manager::walk_values(
        const overlay_bucket* bucket,
        const std::optional<exposed_hive_key>& backing_key,
        const bool skip_hive_values,
        const value_visitor& visit
    )
    {
        if (backing_key && !skip_hive_values)
        {
            const auto backing_count = backing_key->key.get_value_count(backing_key->file);

            for (size_t backing_index = 0; backing_index < backing_count; ++backing_index)
            {
                const auto* entry = backing_key->key.get_value(backing_key->file, backing_index);

                if (!entry)
                {
                    continue;
                }

                if (bucket)
                {
                    if (const auto overlay_value = bucket->values.find(entry->name);
                        overlay_value != bucket->values.end())
                    {
                        if (!overlay_value->second.deleted
                            && !visit(
                                registry_value{
                                    .type = overlay_value->second.type,
                                    .name = overlay_value->first,
                                    .data = overlay_value->second.data,
                                }
                            ))
                        {
                            return false;
                        }

                        continue;
                    }
                }

                if (!visit(registry_value{.type = entry->type, .name = entry->name, .data = entry->data}))
                {
                    return false;
                }
            }
        }

        if (!bucket)
        {
            return true;
        }

        for (const auto& [name, value] : bucket->values)
        {
            if (value.deleted || (backing_key && backing_key->key.get_value(backing_key->file, name)))
            {
                continue;
            }

            if (!visit(registry_value{.type = value.type, .name = name, .data = value.data}))
            {
                return false;
            }
        }

        return true;
    }

    size_t registry_manager::get_value_count(const registry_key& key)
    {
        if (this->profile_)
        {
            const auto& row = this->observed_key(key);

            if (!row.complete_values)
            {
                throw std::runtime_error("Registry profile enumeration completeness is unknown");
            }

            return row.values.size();
        }

        const auto backing_key = this->get_hive_key(key);
        size_t result = backing_key ? backing_key->key.get_value_count(backing_key->file) : 0;

        const auto overlay_entry = this->overlay_values_.find(registry_manager::get_full_key_path(key));

        if (overlay_entry == this->overlay_values_.end())
        {
            return result;
        }

        for (const auto& [name, value] : overlay_entry->second.values)
        {
            const auto in_hive = backing_key && backing_key->key.get_value(backing_key->file, name);

            if (value.deleted && in_hive)
            {
                --result;
            }
            else if (!value.deleted && !in_hive)
            {
                ++result;
            }
        }

        return result;
    }

    void registry_manager::set_profile_value(
        const registry_key& key,
        std::string name,
        const uint32_t type,
        const std::span<const std::byte> data,
        const uint64_t timestamp
    )
    {
        auto updated = this->observed_key(key);

        if (!updated.complete_values || !updated.value_order)
        {
            throw std::runtime_error("Registry value mutation requires complete values and enumeration order");
        }

        const auto name_size = u8_to_u16(name).size() * sizeof(char16_t);

        if (name.size() > 16383 || name.find('\0') != std::string::npos || data.size() > 1024 * 1024)
        {
            throw std::runtime_error("Registry value mutation exceeds the captured profile bounds");
        }

        const auto path = registry_manager::get_full_key_path(key);
        auto& bucket = this->overlay_values_.at(path);
        const auto existing = bucket.values.find(name);

        if (existing != bucket.values.end())
        {
            if (existing->second.type == type && std::ranges::equal(existing->second.data, data))
            {
                return;
            }

            name = existing->first;
        }

        registry_profile_value value{.name = name, .type = type, .data = {data.begin(), data.end()}};
        const auto record = std::ranges::find(updated.values, name, &registry_profile_value::name);

        if (existing == bucket.values.end())
        {
            updated.values.push_back(value);
            updated.value_order->push_back(name);
        }
        else
        {
            if (record == updated.values.end())
            {
                throw std::runtime_error("Registry value mutation conflicts with the captured values");
            }

            *record = value;
        }

        if (updated.cached_information)
        {
            KEY_CACHED_INFORMATION info{};
            std::memcpy(&info, updated.cached_information->data(), sizeof(info));

            info.LastWriteTime.QuadPart = static_cast<LONGLONG>(timestamp);
            info.Values = static_cast<ULONG>(updated.values.size());
            info.MaxValueNameLen = std::max(info.MaxValueNameLen, static_cast<ULONG>(name_size));
            info.MaxValueDataLen = std::max(info.MaxValueDataLen, static_cast<ULONG>(data.size()));

            std::memcpy(updated.cached_information->data(), &info, sizeof(info));
        }

        bucket.values.insert_or_assign(name, overlay_value{.type = type, .data = std::move(value.data)});
        this->profile_keys_.at(path) = std::move(updated);

        const auto parent = this->profile_keys_.find(utils::path_key{path.get().parent_path()});

        if (parent != this->profile_keys_.end() && parent->second.subkey_information)
        {
            auto& row = parent->second;

            for (size_t i = 0; i < row.subkey_order->size(); ++i)
            {
                if (utils::path_key{parent->first.get() / std::filesystem::path{u8_to_u16((*row.subkey_order)[i])}}
                    == path)
                {
                    for (auto& bytes : (*row.subkey_information)[i])
                    {
                        std::memcpy(bytes.data(), &timestamp, sizeof(timestamp));
                    }

                    break;
                }
            }
        }
    }

    void registry_manager::set_value(
        const registry_key& key,
        std::string name,
        const uint32_t type,
        const std::span<const std::byte> data
    )
    {
        if (this->profile_)
        {
            throw std::runtime_error("Registry profile mutation/serialization is unsupported");
        }

        auto& bucket = this->overlay_values_[registry_manager::get_full_key_path(key)];
        auto& value = bucket.values[std::move(name)];

        value.type = type;
        value.data.assign(data.begin(), data.end());
        value.deleted = false;
    }

    bool registry_manager::delete_value(const registry_key& key, const std::string_view name)
    {
        const auto full_path = registry_manager::get_full_key_path(key);
        const auto backing_key = this->get_hive_key(key);
        const auto in_hive = backing_key && backing_key->key.get_value(backing_key->file, name);

        if (const auto overlay_entry = this->overlay_values_.find(full_path);
            overlay_entry != this->overlay_values_.end())
        {
            auto& values = overlay_entry->second.values;

            if (const auto value_entry = values.find(std::string{name}); value_entry != values.end())
            {
                if (value_entry->second.deleted)
                {
                    return false;
                }

                if (in_hive)
                {
                    value_entry->second = overlay_value{.deleted = true};
                }
                else
                {
                    values.erase(value_entry);
                }

                return true;
            }
        }

        if (!in_hive)
        {
            return false;
        }

        this->overlay_values_[full_path].values[std::string{name}].deleted = true;

        return true;
    }

    void registry_manager::serialize_runtime_state(utils::buffer_serializer& buffer) const
    {
        if (this->profile_)
        {
            throw std::runtime_error("Registry profile mutation/serialization is unsupported");
        }

        buffer.write_map(this->overlay_values_);
        buffer.write_map(this->key_generations_);

        buffer.write<uint64_t>(this->discarded_keys_.size());

        for (const auto& path : this->discarded_keys_)
        {
            buffer.write_string(std::filesystem::path{path}.u16string());
        }
    }

    void registry_manager::deserialize_runtime_state(utils::buffer_deserializer& buffer)
    {
        if (this->profile_)
        {
            throw std::runtime_error("Registry profile mutation/serialization is unsupported");
        }

        // Nothing of the state is replaced before all of it was read.
        auto values = buffer.read_map<decltype(this->overlay_values_)>();
        auto generations = buffer.read_map<decltype(this->key_generations_)>();

        decltype(this->discarded_keys_) discarded_keys{};

        const auto discarded = buffer.read<uint64_t>();

        for (uint64_t i = 0; i < discarded; ++i)
        {
            discarded_keys.insert(std::filesystem::path{buffer.read_string<char16_t>()}.native());
        }

        this->overlay_values_ = std::move(values);
        this->key_generations_ = std::move(generations);
        this->discarded_keys_ = std::move(discarded_keys);
    }

    registry_manager::hive_map::iterator registry_manager::find_hive(const utils::path_key& key)
    {
        for (auto i = this->hives_.begin(); i != this->hives_.end(); ++i)
        {
            if (is_subpath(i->first, key))
            {
                return i;
            }
        }

        return this->hives_.end();
    }

    registry_manager::hive_map::const_iterator registry_manager::find_hive(const utils::path_key& key) const
    {
        for (auto i = this->hives_.begin(); i != this->hives_.end(); ++i)
        {
            if (is_subpath(i->first, key))
            {
                return i;
            }
        }

        return this->hives_.end();
    }

    bool registry_manager::is_discarded(const registry_key& key) const
    {
        if (this->discarded_keys_.empty())
        {
            return false;
        }

        // The key itself, or any key above it.
        auto path = registry_manager::get_full_key_path(key).get().native();

        const std::filesystem::path::string_type separators{
            std::filesystem::path::value_type{'/'},
            std::filesystem::path::value_type{'\\'},
        };

        for (;;)
        {
            if (this->discarded_keys_.contains(path))
            {
                return true;
            }

            const auto separator = path.find_last_of(separators);

            if (separator == std::filesystem::path::string_type::npos || separator == 0)
            {
                return false;
            }

            path.resize(separator);
        }
    }

    void registry_manager::discard_key(const registry_key& key)
    {
        if (this->profile_)
        {
            throw std::runtime_error("Registry profile mutation/serialization is unsupported");
        }

        // The key goes from its parent's list while the hive still shows it, then what was put under it goes, and from
        // then on the hive is not asked about it.
        const auto full_path = registry_manager::get_full_key_path(key);

        this->delete_key(key);
        std::erase_if(this->overlay_values_, [&](const auto& entry) { return is_subpath(full_path, entry.first); });
        this->discarded_keys_.insert(full_path.get().native());
    }

    std::optional<exposed_hive_key> registry_manager::get_hive_key(const registry_key& key)
    {
        if (this->is_discarded(key))
        {
            return std::nullopt;
        }

        if (!key.backing_key)
        {
            const auto iterator = this->hives_.find(key.hive);
            auto* hive = iterator == this->hives_.end() ? nullptr : iterator->second.get();

            key.backing_key = std::pair{hive, hive ? hive->get_sub_key(key.path.get()) : nullptr};
        }

        const auto [hive, hive_key] = *key.backing_key;

        if (!hive_key)
        {
            return std::nullopt;
        }

        return exposed_hive_key{
            .key = *hive_key,
            .file = hive->get_file(),
        };
    }

    const std::vector<uint8_t>& registry_manager::get_key_name_information(const registry_key& key) const
    {
        const auto& row = this->observed_key(key);

        if (!row.name_information)
        {
            throw std::runtime_error("Registry profile native key name is unqualified");
        }

        return *row.name_information;
    }

    const std::vector<uint8_t>& registry_manager::get_cached_key_information(const registry_key& key) const
    {
        const auto& row = this->observed_key(key);

        if (!row.cached_information)
        {
            throw std::runtime_error("Registry profile cached-key metadata is unqualified");
        }

        return *row.cached_information;
    }

    const std::vector<uint8_t>* registry_manager::get_sub_key_information(
        const registry_key& key,
        const size_t index,
        const size_t information_class
    ) const
    {
        const auto& row = this->observed_key(key);

        if (!row.subkey_information || information_class > 1)
        {
            throw std::runtime_error("Registry profile child enumeration metadata is unqualified");
        }

        if (index >= row.subkey_information->size())
        {
            return nullptr;
        }

        return &(*row.subkey_information)[index][information_class];
    }

    std::optional<exposed_hive_key> registry_manager::get_original_hive_key(const registry_key& key)
    {
        if (this->get_generation(registry_manager::get_full_key_path(key)) != 0)
        {
            return std::nullopt;
        }

        return this->get_hive_key(key);
    }

    std::vector<std::byte> registry_manager::get_class_name(const registry_key& key)
    {
        const auto backing_key = this->get_original_hive_key(key);
        return backing_key ? backing_key->key.get_class_name(backing_key->file) : std::vector<std::byte>{};
    }

    uint32_t registry_manager::get_max_sub_key_class_length(const registry_key& key)
    {
        const auto backing_key = this->get_original_hive_key(key);
        return backing_key ? backing_key->key.get_max_sub_key_class_length() : 0;
    }

    std::optional<std::string_view> registry_manager::get_sub_key_name(const registry_key& key, const size_t index)
    {
        if (this->profile_)
        {
            const auto& row = this->observed_key(key);

            if (!row.subkey_order)
            {
                throw std::runtime_error("Registry profile native enumeration order is unknown");
            }

            if (index >= row.subkey_order->size())
            {
                return std::nullopt;
            }

            return (*row.subkey_order)[index];
        }

        const auto overlay_entry = this->overlay_values_.find(registry_manager::get_full_key_path(key));
        const auto* bucket = overlay_entry == this->overlay_values_.end() ? nullptr : &overlay_entry->second;
        const auto backing_key = this->get_hive_key(key);

        auto overlay_index = index;

        if (backing_key)
        {
            const auto backing_count = backing_key->key.get_sub_key_count(backing_key->file);

            const auto has_deleted_sub_keys = bucket
                && std::ranges::any_of(bucket->sub_keys, [](const auto& entry) { return !entry.second; });

            if (!has_deleted_sub_keys)
            {
                if (index < backing_count)
                {
                    if (const auto* name = backing_key->key.get_sub_key_name(backing_key->file, index))
                    {
                        return *name;
                    }

                    return std::nullopt;
                }

                overlay_index = index - backing_count;
            }
            else
            {
                for (size_t backing_index = 0; backing_index < backing_count; ++backing_index)
                {
                    const auto* name = backing_key->key.get_sub_key_name(backing_key->file, backing_index);

                    if (!name)
                    {
                        continue;
                    }

                    if (const auto sub_key = bucket->sub_keys.find(std::string{*name});
                        sub_key != bucket->sub_keys.end() && !sub_key->second)
                    {
                        continue;
                    }

                    if (overlay_index == 0)
                    {
                        return *name;
                    }

                    --overlay_index;
                }
            }
        }

        if (!bucket)
        {
            return std::nullopt;
        }

        for (const auto& [name, present] : bucket->sub_keys)
        {
            if (!present || (backing_key && backing_key->key.get_sub_key(backing_key->file, name)))
            {
                continue;
            }

            if (overlay_index == 0)
            {
                return name;
            }

            --overlay_index;
        }

        return std::nullopt;
    }

    size_t registry_manager::get_sub_key_count(const registry_key& key)
    {
        if (this->profile_)
        {
            const auto& row = this->observed_key(key);

            if (!row.subkey_order)
            {
                throw std::runtime_error("Registry profile enumeration completeness is unknown");
            }

            return row.subkey_order->size();
        }

        const auto backing_key = this->get_hive_key(key);
        size_t result = backing_key ? backing_key->key.get_sub_key_count(backing_key->file) : 0;

        const auto overlay_entry = this->overlay_values_.find(registry_manager::get_full_key_path(key));

        if (overlay_entry == this->overlay_values_.end())
        {
            return result;
        }

        for (const auto& [name, present] : overlay_entry->second.sub_keys)
        {
            const auto in_hive = backing_key && backing_key->key.get_sub_key(backing_key->file, name);

            if (!present && in_hive)
            {
                --result;
            }
            else if (present && !in_hive)
            {
                ++result;
            }
        }

        return result;
    }

    std::optional<std::u16string> registry_manager::read_u16string(const registry_key& key, size_t index)
    {
        const auto value_opt = this->get_value(key, index);

        if (!value_opt)
        {
            return {};
        }

        return registry_utils::decode_registry_string(*value_opt);
    }

} // namespace sogen
