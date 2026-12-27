#pragma once

#include "../std_include.hpp"
#include "windows_path.hpp"
#include "filesystem_mode.hpp"
#include "mount_provider.hpp"
#include "host_directory_provider.hpp"
#include <cstring>

namespace sogen
{

    struct file_system_test_access;

    struct owned_file_snapshot
    {
        windows_path path{};
        std::u16string relative_name{};
        std::array<uint8_t, 24> standard{};
        std::array<uint8_t, 40> basic{};
        std::optional<std::array<uint8_t, 16>> query_metadata{};
        std::vector<uint8_t> content{};
        std::filesystem::path backing{};
    };

    struct owned_filesystem_snapshot
    {
        windows_path name_space{};
        bool shared_catalog{};
        std::filesystem::path backing_directory{};
        std::vector<owned_file_snapshot> entries{};
        std::vector<uint8_t> volume_information{};
    };

    struct file_state
    {
        bool delete_pending{false};
        uint64_t posix_owner{0};
        uint64_t posix_owners_issued{0};

        uint64_t mark_delete_pending(const bool posix_semantics)
        {
            this->delete_pending = true;
            this->posix_owner = posix_semantics ? ++this->posix_owners_issued : 0;

            return this->posix_owner;
        }

        void cancel_delete()
        {
            this->delete_pending = false;
            this->posix_owner = 0;
        }
    };

    struct file_identity
    {
        std::u16string mount{};
        file_number number{};

        auto operator<=>(const file_identity&) const = default;

        void serialize(utils::buffer_serializer& buffer) const
        {
            buffer.write(this->mount);
            buffer.write(this->number);
        }

        void deserialize(utils::buffer_deserializer& buffer)
        {
            buffer.read(this->mount);
            buffer.read(this->number);
        }
    };

    class file_system
    {
      public:
        // A copy-on-write root keeps each drive's writes in its own layer below root_layer, named after the lowercase
        // drive letter.
        explicit file_system(
            const std::filesystem::path& root,
            filesystem_mode root_mode = default_root_mode,
            const std::filesystem::path& root_layer = {}
        );

        void mount(
            const windows_path& guest_path,
            std::unique_ptr<mount_provider> provider,
            filesystem_mode mode = default_mount_mode
        );

        void map(
            const windows_path& guest_path,
            std::filesystem::path host_path,
            filesystem_mode mode = default_mount_mode
        );

        void install_volume_device_mappings(std::unordered_map<char, std::u16string> mappings)
        {
            std::unordered_map<char, std::u16string> validated{};
            std::set<std::u16string> devices{};

            for (auto& [drive, device] : mappings)
            {
                const auto normalized_drive = utils::string::char_to_lower(drive);
                std::u16string normalized_device = device;

                for (auto& chr : normalized_device)
                {
                    chr = utils::string::char_to_lower(chr);
                }

                constexpr std::u16string_view prefix = u"\\device\\harddiskvolume";

                if (normalized_drive < 'a' || normalized_drive > 'z' || !normalized_device.starts_with(prefix)
                    || normalized_device.size() == prefix.size()
                    || !std::ranges::all_of(
                        std::u16string_view{normalized_device}.substr(prefix.size()),
                        [](const auto chr) { return chr >= u'0' && chr <= u'9'; }
                    )
                    || !devices.insert(normalized_device).second
                    || !validated.emplace(normalized_drive, std::move(device)).second)
                {
                    throw std::invalid_argument("Invalid or ambiguous volume device mapping");
                }
            }

            this->volume_device_mappings_ = std::move(validated);
        }

        bool has_volume_device_mappings() const
        {
            return !this->volume_device_mappings_.empty();
        }

        std::u16string volume_device_name(const char drive) const
        {
            const auto normalized_drive = utils::string::char_to_lower(drive);

            if (const auto found = this->volume_device_mappings_.find(normalized_drive);
                found != this->volume_device_mappings_.end())
            {
                return found->second;
            }

            if (this->has_volume_device_mappings())
            {
                throw std::runtime_error("Missing declared volume device mapping");
            }

            return u"\\Device\\HarddiskVolume" + u8_to_u16(std::to_string(normalized_drive - 'a' + 1));
        }

        std::u16string to_device_path(const windows_path& path) const
        {
            if (!path.is_absolute())
            {
                throw std::runtime_error("Device path requires an absolute path");
            }

            return this->volume_device_name(path.get_drive().value()) + u"\\" + path.without_drive().u16string();
        }

        std::u16string resolve_volume_device_path(std::u16string filename) const
        {
            std::u16string normalized = filename;

            for (auto& chr : normalized)
            {
                chr = utils::string::char_to_lower(chr);
            }

            constexpr std::u16string_view globalroot = u"\\??\\globalroot";

            if (normalized.starts_with(globalroot) && normalized.size() > globalroot.size()
                && normalized[globalroot.size()] == u'\\')
            {
                filename.erase(0, globalroot.size());
                normalized.erase(0, globalroot.size());
            }

            for (char drive = 'a'; drive <= 'z'; ++drive)
            {
                if (this->has_volume_device_mappings() && !this->volume_device_mappings_.contains(drive))
                {
                    continue;
                }

                auto device = this->volume_device_name(drive);

                for (auto& chr : device)
                {
                    chr = utils::string::char_to_lower(chr);
                }

                if (normalized.starts_with(device) && normalized.size() > device.size()
                    && normalized[device.size()] == u'\\')
                {
                    std::u16string path = u"\\??\\";
                    path.push_back(static_cast<char16_t>(drive));
                    path.push_back(u':');
                    path.append(filename.substr(device.size()));

                    return path;
                }
            }

            return filename;
        }

        std::set<char> list_drives() const;
        uint8_t drive_type(char drive) const;

        std::optional<struct compat_stat> stat(const windows_path& path) const;
        std::optional<file_identity> get_file_identity(const windows_path& path, i_file& file) const;
        std::optional<windows_path> find_by_file_id(char drive, uint64_t file_id) const;
        std::vector<directory_entry> list_directory(const windows_path& path) const;
        std::vector<std::u16string> list_directory_names(const windows_path& path) const;
        bool is_writable(const windows_path& path) const;

        open_result open(const windows_path& path, const std::u16string& mode);
        open_result open_read(const windows_path& path) const;
        NTSTATUS create_directory(const windows_path& path);
        NTSTATUS create_directories(const windows_path& path);
        NTSTATUS rename(const windows_path& from, const windows_path& to);
        NTSTATUS remove(const windows_path& path);

        std::shared_ptr<file_state> open_file_state(const windows_path& path);
        bool is_delete_pending(const windows_path& path) const;
        bool close_file_state(const windows_path& path, const std::shared_ptr<file_state>& state, uint64_t posix_owner);

        bool read_file(const windows_path& path, std::vector<std::byte>* data) const;
        std::vector<std::byte> read_file(const windows_path& path) const;
        static bool read_file(i_file& file, std::vector<std::byte>* data);
        std::optional<std::filesystem::path> translate(const windows_path& path) const;

        // A file the emulator supplies where the mounted directories have none - the kernel's own files, which a dump
        // of a system's user side leaves out. Its content is made when it is first read, and it can be neither
        // written nor removed. A file of the mounted directories at the same path comes first.
        using file_generator = std::function<std::vector<std::byte>()>;

        void provide_file(const windows_path& path, uint64_t size, file_generator generator);

        // Whether the file at the path is one the emulator supplies, because the mounted directories have none.
        bool is_provided(const windows_path& path) const
        {
            return this->find_provided(path) != nullptr;
        }

        const owned_file_snapshot* owned_snapshot(const windows_path& path) const
        {
            const auto found = this->owned_.find(path);
            return found == this->owned_.end() ? nullptr : &found->second;
        }

        bool has_owned_snapshot() const
        {
            return !this->owned_.empty();
        }

        const std::vector<uint8_t>& owned_volume_information() const
        {
            return this->owned_volume_information_;
        }

        bool in_owned_namespace(const windows_path& path) const
        {
            return this->owned_namespace_
                && (path == *this->owned_namespace_ || path.relative_to(*this->owned_namespace_).has_value());
        }

        void install_owned_snapshot(owned_filesystem_snapshot snapshot)
        {
            if (this->owned_installation_attempted_ || !snapshot.name_space.is_absolute()
                || (snapshot.shared_catalog ? snapshot.name_space.depth() != 0 : snapshot.name_space.depth() == 0)
                || snapshot.entries.empty() || snapshot.entries.size() > (snapshot.shared_catalog ? 128u : 64u)
                || !snapshot.backing_directory.is_absolute())
            {
                throw std::invalid_argument("Invalid owned filesystem snapshot identity/count");
            }

            this->owned_installation_attempted_ = true;

            if (!snapshot.volume_information.empty())
            {
                uint32_t label_bytes{};

                if (!snapshot.shared_catalog || snapshot.volume_information.size() < 18
                    || snapshot.volume_information.size() > 512)
                {
                    throw std::invalid_argument("Invalid owned volume information extent");
                }

                std::memcpy(&label_bytes, snapshot.volume_information.data() + 12, sizeof(label_bytes));

                if (label_bytes % 2 || label_bytes + 18 != snapshot.volume_information.size()
                    || snapshot.volume_information[16] > 1)
                {
                    throw std::invalid_argument("Invalid owned volume information layout");
                }
            }

            for (const auto& path : this->mounts_ | std::views::keys)
            {
                if (!snapshot.shared_catalog && path.depth() != 0
                    && (path == snapshot.name_space || path.relative_to(snapshot.name_space).has_value()
                        || snapshot.name_space.relative_to(path).has_value()))
                {
                    throw std::invalid_argument("Owned namespace overlaps an existing path mapping");
                }
            }

            std::unordered_map<windows_path, owned_file_snapshot> pending{};
            size_t total = 0;

            for (auto& entry : snapshot.entries)
            {
                int64_t eof{};
                int64_t allocation{};
                uint32_t attributes{};

                std::memcpy(&eof, entry.standard.data() + 8, sizeof(eof));
                std::memcpy(&allocation, entry.standard.data(), sizeof(allocation));
                std::memcpy(&attributes, entry.basic.data() + 32, sizeof(attributes));

                const bool directory = entry.standard[21] != 0;

                total += entry.content.size();

                if (!entry.path.is_absolute() || eof < 0 || allocation < 0 || entry.standard[20] != 0
                    || entry.standard[21] > 1 || !!(attributes & 16) != directory
                    || (!directory && static_cast<uint64_t>(eof) != entry.content.size())
                    || (directory && !entry.content.empty())
                    || entry.content.size() > (snapshot.shared_catalog ? 64 : 4) * 1024 * 1024
                    || total > (snapshot.shared_catalog ? 256 : 16) * 1024 * 1024
                    || !(
                        entry.path == snapshot.name_space || entry.path.relative_to(snapshot.name_space).has_value()
                        || snapshot.name_space.relative_to(entry.path).has_value()
                    ))
                {
                    throw std::invalid_argument("Invalid owned filesystem snapshot content/type");
                }

                const auto existing = this->translate(entry.path).value_or(std::filesystem::path{});

                if (snapshot.shared_catalog)
                {
                    if (std::filesystem::exists(existing))
                    {
                        if (std::filesystem::is_directory(existing) != directory)
                        {
                            throw std::invalid_argument("Shared catalog mapping type conflict");
                        }

                        if (!directory)
                        {
                            std::ifstream input(existing, std::ios::binary);
                            std::vector<uint8_t> bytes(entry.content.size());

                            input.read(
                                reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())
                            );

                            if (!input || input.peek() != std::ifstream::traits_type::eof() || bytes != entry.content)
                            {
                                throw std::invalid_argument("Shared catalog mapping content conflict");
                            }
                        }
                    }
                }
                else if (
                    this->mounts_.contains(entry.path.lexically_normal())
                    || (!existing.empty() && std::filesystem::exists(existing))
                )
                {
                    throw std::invalid_argument("Owned filesystem snapshot overlaps existing mapping/backing");
                }

                if (!pending.emplace(entry.path, std::move(entry)).second)
                {
                    throw std::invalid_argument("Duplicate owned filesystem snapshot path");
                }
            }

            if (!pending.contains(snapshot.name_space) || pending.at(snapshot.name_space).standard[21] != 1)
            {
                throw std::invalid_argument("Owned namespace must be a declared directory");
            }

            for (const auto& [path, entry] : pending)
            {
                if (path.depth() && (!pending.contains(path.parent()) || pending.at(path.parent()).standard[21] != 1))
                {
                    throw std::invalid_argument("Missing owned filesystem ancestor");
                }
            }

            if (!std::filesystem::create_directory(snapshot.backing_directory))
            {
                throw std::invalid_argument("Owned filesystem backing directory must be new");
            }

            size_t index = 0;

            for (auto& [path, entry] : pending)
            {
                entry.backing = snapshot.backing_directory / std::to_string(index++);

                if (entry.standard[21])
                {
                    std::filesystem::create_directory(entry.backing);
                }
                else
                {
                    std::ofstream output(entry.backing, std::ios::binary);

                    output.write(
                        reinterpret_cast<const char*>(entry.content.data()),
                        static_cast<std::streamsize>(entry.content.size())
                    );

                    output.close();

                    if (!output)
                    {
                        throw std::runtime_error("Cannot materialize owned filesystem input");
                    }
                }
            }

            this->owned_ = std::move(pending);

            for (const auto& [path, entry] : this->owned_)
            {
                this->mounts_[path.lexically_normal()] = mount_entry{
                    .provider = std::make_unique<host_directory_provider>(entry.backing),
                    .mode = filesystem_mode::read_write,
                };
            }

            this->owned_volume_information_ = std::move(snapshot.volume_information);

            if (!snapshot.shared_catalog)
            {
                this->owned_namespace_ = std::move(snapshot.name_space);
            }
        }

      private:
        friend struct file_system_test_access;

        struct mount_entry
        {
            std::unique_ptr<mount_provider> provider{};
            filesystem_mode mode{};
        };

        struct resolved_path
        {
            mount_provider* provider{};
            filesystem_mode mode{};
            windows_path mount_point{};
            windows_path relative{};
        };

        std::optional<resolved_path> resolve(const windows_path& path) const;
        std::map<std::u16string, struct compat_stat> folders_above_mounts(const windows_path& directory) const;

        struct provided_file
        {
            uint64_t size{};
            file_generator generator{};
            mutable std::shared_ptr<const std::vector<std::byte>> content{};
        };

        // The supplied file at a path that no mounted directory has a file at.
        const provided_file* find_provided(const windows_path& path) const;

        std::unordered_map<windows_path, mount_entry> mounts_{};
        std::unordered_map<windows_path, provided_file> provided_{};
        std::unordered_map<windows_path, std::weak_ptr<file_state>> open_files_{};

#ifdef OS_WINDOWS
        bool host_passthrough_{false};
#endif

        std::unordered_map<windows_path, owned_file_snapshot> owned_{};
        std::vector<uint8_t> owned_volume_information_{};
        std::optional<windows_path> owned_namespace_{};
        bool owned_installation_attempted_{};
        std::unordered_map<char, std::u16string> volume_device_mappings_{};
    };

} // namespace sogen
