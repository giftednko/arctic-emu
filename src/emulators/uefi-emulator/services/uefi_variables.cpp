#include "uefi_variables.hpp"
#include "../security/uefi_authenticated_variables.hpp"
#include "../boot/uefi_boot_options.hpp"
#include "../boot/uefi_device_path.hpp"

#include <algorithm>

namespace sogen::uefi
{
    namespace
    {
        namespace names = variable_names;

        constexpr auto access_bits = variable_bootservice_access | variable_runtime_access;

        constexpr auto authenticated_bits = variable_time_based_authenticated_write_access
            | variable_enhanced_authenticated_access;

        constexpr auto known_bits = variable_non_volatile | access_bits | variable_hardware_error_record
            | variable_counter_authentication | authenticated_bits | variable_append_write;

        constexpr auto key_attributes = variable_non_volatile | access_bits
            | variable_time_based_authenticated_write_access;

        // A name with four hexadecimal digits behind its beginning, as in Boot0001.
        bool is_numbered(const std::u16string_view name, const std::u16string_view beginning)
        {
            return name.size() == beginning.size() + 4 && name.starts_with(beginning)
                && std::ranges::all_of(name.substr(beginning.size()), [](const char16_t c) {
                       return (c >= u'0' && c <= u'9') || (c >= u'A' && c <= u'F');
                   });
        }

        bool is_terminated(const bytes text)
        {
            return std::ranges::find(text, uint8_t{0}) != text.end();
        }

        bool is_list_of_numbers(const bytes list)
        {
            return list.size() % sizeof(uint16_t) == 0;
        }

        bool is_path(const bytes path)
        {
            return is_device_path(std::as_bytes(path));
        }

        bool is_option(const bytes data)
        {
            const auto option = read_load_option(std::as_bytes(data));
            return option && is_device_path(option->path);
        }

        // A key of the boot manager's: what is pressed, up to three strokes, and the option they lead to.
        bool is_key_option(const bytes data)
        {
            constexpr size_t fixed = 10;
            constexpr size_t stroke = 4;

            return data.size() >= fixed && data.size() <= fixed + 3 * stroke && (data.size() - fixed) % stroke == 0;
        }

        // The specification has a list of the variables under its own identifiers (3.3), and there are no others. They
        // have the attributes it gives them, and what their readers rely on: a size, or a form.
        struct documented_variable
        {
            std::u16string_view name{};
            uint32_t attributes{};
            size_t size{};

            bool (*has_form)(bytes){};
        };

        constexpr auto stored = variable_non_volatile | access_bits;

        constexpr std::array<documented_variable, 38> single_variables{
            {
                {.name = u"AuditMode"},
                {.name = u"BootCurrent", .attributes = access_bits, .size = sizeof(uint16_t)},
                {.name = u"BootNext", .attributes = stored, .size = sizeof(uint16_t)},
                {.name = u"BootOrder", .attributes = stored, .has_form = is_list_of_numbers},
                {.name = u"BootOptionSupport", .attributes = access_bits, .size = sizeof(uint32_t)},
                {.name = u"ConIn", .attributes = stored, .has_form = is_path},
                {.name = u"ConInDev", .attributes = access_bits, .has_form = is_path},
                {.name = u"ConOut", .attributes = stored, .has_form = is_path},
                {.name = u"ConOutDev", .attributes = access_bits, .has_form = is_path},
                {.name = u"CryptoIndications", .attributes = stored},
                {.name = u"CryptoIndicationsSupported", .attributes = access_bits},
                {.name = u"CryptoIndicationsActivated", .attributes = access_bits},
                {.name = u"dbDefault"},
                {.name = u"dbrDefault"},
                {.name = u"dbtDefault"},
                {.name = u"dbxDefault"},
                {.name = u"DeployedMode"},
                {.name = u"DriverOrder", .attributes = stored, .has_form = is_list_of_numbers},
                {.name = u"ErrOut", .attributes = stored, .has_form = is_path},
                {.name = u"ErrOutDev", .attributes = access_bits, .has_form = is_path},
                {.name = u"HwErrRecSupport", .attributes = stored, .size = sizeof(uint16_t)},
                {.name = u"KEK"},
                {.name = u"KEKDefault"},
                {.name = u"Lang", .attributes = stored, .has_form = is_terminated},
                {.name = u"LangCodes", .attributes = access_bits, .has_form = is_terminated},
                {.name = u"OsIndications", .attributes = stored, .size = sizeof(uint64_t)},
                {.name = u"OsIndicationsSupported", .attributes = access_bits, .size = sizeof(uint64_t)},
                {.name = u"OsRecoveryOrder"},
                {.name = u"PK"},
                {.name = u"PKDefault"},
                {.name = u"PlatformLang", .attributes = stored, .has_form = is_terminated},
                {.name = u"PlatformLangCodes", .attributes = access_bits, .has_form = is_terminated},
                {.name = u"SecureBoot"},
                {.name = u"SetupMode"},
                {.name = u"SignatureSupport"},
                {.name = u"SysPrepOrder", .attributes = stored, .has_form = is_list_of_numbers},
                {.name = u"Timeout", .attributes = stored, .size = sizeof(uint16_t)},
                {.name = u"VendorKeys"},
            },
        };

        constexpr std::array<documented_variable, 5> numbered_variables{
            {
                {.name = u"Boot", .attributes = stored, .has_form = is_option},
                {.name = u"Driver", .attributes = stored, .has_form = is_option},
                {.name = u"SysPrep", .attributes = stored, .has_form = is_option},
                {.name = u"Key", .attributes = stored, .has_form = is_key_option},
                {.name = u"PlatformRecovery"},
            },
        };

        const documented_variable* find_documented(const std::u16string_view name)
        {
            if (const auto single = std::ranges::find(single_variables, name, &documented_variable::name);
                single != single_variables.end())
            {
                return &*single;
            }

            const auto numbered = std::ranges::find_if(numbered_variables, [&](const auto& candidate) {
                return is_numbered(name, candidate.name);
            });

            return numbered != numbered_variables.end() ? &*numbered : nullptr;
        }

        bool is_signature_database_name(const std::u16string_view name)
        {
            return name == names::authorized || name == names::forbidden || name == names::time_stamps
                || name == names::recovery;
        }

        bool is_platform_key(const variable_key& key)
        {
            return key.first == guids::global_variable && key.second == names::platform_key;
        }

        // A variable that is a signature database: the keys and the databases of images.
        bool holds_signatures(const variable_key& key)
        {
            return is_platform_key(key)
                || (key.first == guids::global_variable && key.second == names::key_exchange_key)
                || (key.first == guids::image_security_database && is_signature_database_name(key.second));
        }

        // The variables that need no authentication in setup mode, and otherwise that of a key (8.2.2).
        bool is_secure_boot_policy(const variable_key& key)
        {
            return holds_signatures(key) || (key.first == guids::global_variable && key.second == names::recovery_order)
                || is_numbered(key.second, u"OsRecovery");
        }

        bool is_mode_switch(const variable_key& key)
        {
            return key.first == guids::global_variable
                && (key.second == names::audit_mode || key.second == names::deployed_mode);
        }

        bool is_read_only(const variable_key& key)
        {
            constexpr std::array<std::u16string_view, 10> read_only{
                names::setup_mode,
                names::secure_boot,
                names::vendor_keys,
                names::signature_support,
                u"PKDefault",
                u"KEKDefault",
                u"dbDefault",
                u"dbxDefault",
                u"dbtDefault",
                u"dbrDefault",
            };

            return key.first == guids::global_variable
                && (std::ranges::find(read_only, key.second) != read_only.end()
                    || is_numbered(key.second, u"PlatformRecovery"));
        }

        bool is_enhanced(const variable& entry)
        {
            return (entry.attributes & variable_enhanced_authenticated_access) != 0;
        }

        // What GetVariable has in front of the value of a variable with the enhanced authentication.
        size_t size_of_metadata(const variable& entry)
        {
            namespace layout = variable_authentication_3;

            const auto freshness = entry.nonce.empty() ? sizeof(time) : layout::nonce + entry.nonce.size();

            return layout::size + freshness + layout::identity + entry.authority.size();
        }

        uint64_t size_of(const variable_key& key, const variable& entry)
        {
            const auto authentication = is_enhanced(entry) ? size_of_metadata(entry) : entry.authority.size();
            return (key.second.size() + 1) * sizeof(char16_t) + authentication + entry.data.size();
        }

        bool is_deletion(const uint32_t attributes, const bytes value)
        {
            return (attributes & access_bits) == 0 || (value.empty() && (attributes & variable_append_write) == 0);
        }

        // Whether a variable can have these attributes. Without any, the call deletes one.
        status check_attributes(const uint32_t attributes)
        {
            if ((attributes & ~known_bits) != 0)
            {
                return invalid_parameter;
            }

            if ((attributes & variable_counter_authentication) != 0)
            {
                return unsupported;
            }

            if ((attributes & access_bits) == variable_runtime_access
                || (attributes & authenticated_bits) == authenticated_bits
                || (attributes != 0 && (attributes & access_bits) == 0))
            {
                return invalid_parameter;
            }

            return success;
        }

        // The records of hardware errors are variables of a name and of attributes of their own (8.2.4.2).
        bool is_hardware_error_record(const variable_key& key, const uint32_t attributes)
        {
            constexpr auto needed = variable_non_volatile | access_bits | variable_hardware_error_record;

            return key.first == guids::hardware_error_variable && is_numbered(key.second, u"HwErrRec")
                && (attributes & ~variable_append_write) == needed;
        }

        status check_name(const variable_key& key, const uint32_t attributes)
        {
            const auto unknown = (key.first == guids::global_variable && !find_documented(key.second))
                || (key.first == guids::image_security_database && !is_signature_database_name(key.second));

            const auto is_record = key.first == guids::hardware_error_variable
                || (attributes & variable_hardware_error_record) != 0;

            if (key.second.empty() || unknown
                || (is_record && attributes != 0 && !is_hardware_error_record(key, attributes)))
            {
                return invalid_parameter;
            }

            return success;
        }

        status check_form(const variable_key& key, const uint32_t attributes, const bytes data)
        {
            const auto* wanted = key.first == guids::global_variable ? find_documented(key.second) : nullptr;

            if (!wanted || is_deletion(attributes, data))
            {
                return success;
            }

            const auto fits = data.empty()
                || ((wanted->size == 0 || data.size() == wanted->size)
                    && (!wanted->has_form || wanted->has_form(data)));

            const auto may_be_so = wanted->attributes == 0
                || (attributes & ~variable_append_write) == wanted->attributes;

            return fits && may_be_so ? success : invalid_parameter;
        }

        std::vector<std::byte> to_data(const bytes value)
        {
            const auto data = std::as_bytes(value);
            return {data.begin(), data.end()};
        }

        bytes to_octets(const std::vector<std::byte>& data)
        {
            return {reinterpret_cast<const uint8_t*>(data.data()), data.size()};
        }

        // What the signature of a write covers in front of the new value (8.2.2).
        std::vector<uint8_t> signed_content(
            const variable_key& key,
            const uint32_t attributes,
            const authenticated_update& update
        )
        {
            const auto name = std::as_bytes(std::span{key.second});
            std::vector<uint8_t> content(name.size());

            std::memcpy(content.data(), name.data(), name.size());
            append_field(content, key.first);
            append_field(content, attributes);
            content.insert(content.end(), update.freshness.begin(), update.freshness.end());
            content.insert(content.end(), update.value.begin(), update.value.end());

            return content;
        }
    }

    const variable* variable_store::find(const variable_key& key) const
    {
        const auto entry = this->variables_.find(key);
        return entry == this->variables_.end() ? nullptr : &entry->second;
    }

    bytes variable_store::database(const std::u16string_view name) const
    {
        const auto& vendor = is_signature_database_name(name) ? guids::image_security_database : guids::global_variable;
        const auto* entry = this->find({vendor, std::u16string{name}});

        return entry ? to_octets(entry->data) : bytes{};
    }

    std::vector<signature> variable_store::keys_in(const std::u16string_view name) const
    {
        return read_signatures(this->database(name)).value_or(std::vector<signature>{});
    }

    // --[ Writes ]----------------------------------------------------------------------------------------------------

    status variable_store::write(
        const variable_key& key,
        const uint32_t attributes,
        const bytes data,
        const bool boot_services_exited
    )
    {
        if (this->file_.empty())
        {
            return this->apply(key, attributes, data, boot_services_exited);
        }

        auto variables = this->variables_;
        const auto before = *this;
        const auto result = this->apply(key, attributes, data, boot_services_exited);

        if (result == success && !this->save())
        {
            this->variables_ = std::move(variables);
            this->mode_ = before.mode_;
            this->enforces_ = before.enforces_;
            this->vendor_keys_ = before.vendor_keys_;
            this->provisioned_ = before.provisioned_;

            return device_error;
        }

        return result;
    }

    status variable_store::apply(
        const variable_key& key,
        const uint32_t attributes,
        const bytes data,
        const bool boot_services_exited
    )
    {
        if (this->only_reports_ && (is_secure_boot_policy(key) || is_read_only(key) || is_mode_switch(key)))
        {
            return security_violation;
        }

        for (const auto refused : {check_attributes(attributes), check_name(key, attributes)})
        {
            if (refused != success)
            {
                return refused;
            }
        }

        if (is_mode_switch(key))
        {
            return this->write_mode(key, attributes, data, boot_services_exited);
        }

        if (is_read_only(key))
        {
            return write_protected;
        }

        if (is_secure_boot_policy(key) && (attributes & ~variable_append_write) != key_attributes)
        {
            return invalid_parameter;
        }

        if (const auto refused = check_form(key, attributes, data); refused != success)
        {
            return refused;
        }

        const auto* existing = this->find(key);

        if (boot_services_exited)
        {
            // Without the boot services a volatile variable can only be read, and one of theirs is not there (8.2.2).
            constexpr auto kept = variable_non_volatile | variable_runtime_access;

            if (existing && (existing->attributes & kept) != kept)
            {
                return (existing->attributes & variable_runtime_access) != 0 ? write_protected : invalid_parameter;
            }

            if (!existing && !is_deletion(attributes, data) && (attributes & kept) != kept)
            {
                return invalid_parameter;
            }
        }

        if (existing && attributes != 0 && (attributes & ~variable_append_write) != existing->attributes)
        {
            return invalid_parameter;
        }

        if ((attributes & variable_time_based_authenticated_write_access) != 0)
        {
            return this->write_time_based(key, attributes, data, boot_services_exited);
        }

        if ((attributes & variable_enhanced_authenticated_access) != 0)
        {
            return this->write_enhanced(key, attributes, data);
        }

        if (existing && (existing->attributes & authenticated_bits) != 0)
        {
            return write_protected;
        }

        return this->change(key, attributes, data, {});
    }

    status variable_store::write_mode(
        const variable_key& key,
        const uint32_t attributes,
        const bytes data,
        const bool boot_services_exited
    )
    {
        const auto audit = key.second == names::audit_mode;
        const auto open = this->mode_ == secure_boot_mode::user || (audit && this->mode_ == secure_boot_mode::setup);

        if (boot_services_exited || !open)
        {
            return write_protected;
        }

        if (attributes != access_bits || data.size() != 1 || data.front() > 1)
        {
            return invalid_parameter;
        }

        if (data.front() == 1)
        {
            this->provisioned_ = true;
            this->enter(audit ? secure_boot_mode::audit : secure_boot_mode::deployed, false);
        }

        return success;
    }

    status variable_store::write_time_based(
        const variable_key& key,
        const uint32_t attributes,
        const bytes data,
        const bool boot_services_exited
    )
    {
        authenticated_update update{};

        if (const auto refused = read_time_based_update(data, update); refused != success)
        {
            return refused;
        }

        const auto* existing = this->find(key);
        const auto policy = is_secure_boot_policy(key);

        const auto unlocked = policy
            && (this->mode_ == secure_boot_mode::setup || this->mode_ == secure_boot_mode::audit);

        const auto append = (attributes & variable_append_write) != 0;
        variable authentication{.time_stamp = update.time_stamp};

        if (append && existing && !is_later(update.time_stamp, existing->time_stamp))
        {
            authentication.time_stamp = existing->time_stamp;
        }

        if (!unlocked)
        {
            if (existing && !append && !is_later(update.time_stamp, existing->time_stamp))
            {
                return security_violation;
            }

            update_signer signer{};

            if (const auto refused = signer.verify(update.signature, signed_content(key, attributes, update));
                refused != success)
            {
                return refused;
            }

            // Only the platform key itself writes itself and the key exchange keys; the certificates of a key exchange
            // key write the databases as well, and those of the recovery database what an operating system recovers
            // with.
            auto allowed = signer.is_one_of(this->keys_in(names::platform_key));

            if (policy && !is_platform_key(key) && key.second != names::key_exchange_key)
            {
                allowed = allowed || signer.leads_to_one_of(this->keys_in(names::key_exchange_key))
                    || (!holds_signatures(key) && signer.leads_to_one_of(this->keys_in(names::recovery)));
            }

            if (!policy)
            {
                authentication.authority = signer.authority();
                allowed = !existing || existing->authority == authentication.authority;
            }

            if (!allowed)
            {
                return security_violation;
            }
        }

        if (holds_signatures(key) && !is_signature_database(update.value))
        {
            return invalid_parameter;
        }

        if (is_platform_key(key) && !update.value.empty())
        {
            const auto has_one = append && !this->database(names::platform_key).empty();

            if (has_one || !is_one_certificate(update.value))
            {
                return invalid_parameter;
            }
        }

        const auto result = this->change(key, attributes, update.value, authentication);

        if (result != success || !policy)
        {
            return result;
        }

        this->vendor_keys_ = this->vendor_keys_ && !unlocked;
        this->provisioned_ = this->provisioned_ || holds_signatures(key);

        const auto has_platform_key = !this->database(names::platform_key).empty();

        if (has_platform_key && unlocked)
        {
            this->enter(
                this->mode_ == secure_boot_mode::audit ? secure_boot_mode::deployed : secure_boot_mode::user,
                boot_services_exited
            );
        }
        else if (!has_platform_key && !unlocked)
        {
            this->enter(secure_boot_mode::setup, boot_services_exited);
        }
        else
        {
            this->publish(boot_services_exited);
        }

        return success;
    }

    status variable_store::write_enhanced(const variable_key& key, const uint32_t attributes, const bytes data)
    {
        authenticated_update update{};

        if (const auto refused = read_enhanced_update(data, update); refused != success)
        {
            return refused;
        }

        const auto* existing = this->find(key);
        const auto append = (attributes & variable_append_write) != 0;
        const auto has_nonce = !update.nonce.empty();

        if (existing && existing->nonce.empty() == has_nonce)
        {
            return security_violation;
        }

        if (has_nonce)
        {
            if (std::ranges::all_of(update.nonce, [](const uint8_t byte) { return byte == 0; }))
            {
                // A nonce the firmware is to choose, whose random numbers can be foretold.
                return unsupported;
            }

            if (existing && code_signing::same(existing->nonce, update.nonce))
            {
                return invalid_parameter;
            }
        }
        else if (existing && !append && !is_later(update.time_stamp, existing->time_stamp))
        {
            return security_violation;
        }

        auto content = signed_content(key, attributes, update);

        if (existing)
        {
            content.insert(content.end(), existing->nonce.begin(), existing->nonce.end());
        }

        variable authentication{.time_stamp = update.time_stamp, .nonce = {update.nonce.begin(), update.nonce.end()}};

        if (append && existing && !is_later(update.time_stamp, existing->time_stamp))
        {
            authentication.time_stamp = existing->time_stamp;
        }

        // Who takes the variable over signs what the present authority signs but for the certificate it hands over
        // with.
        if (!update.new_certificate.empty())
        {
            update_signer successor{};

            if (const auto refused = successor.verify(update.new_signature, content); refused != success)
            {
                return refused;
            }

            authentication.authority = successor.identity();
            content.insert(content.end(), update.new_certificate.begin(), update.new_certificate.end());
        }

        update_signer signer{};

        if (const auto refused = signer.verify(update.signature, content); refused != success)
        {
            return refused;
        }

        if (existing && existing->authority != signer.identity())
        {
            return security_violation;
        }

        if (authentication.authority.empty())
        {
            authentication.authority = signer.identity();
        }

        return this->change(key, attributes, update.value, authentication);
    }

    status variable_store::change(
        const variable_key& key,
        const uint32_t attributes,
        const bytes value,
        const variable& authentication
    )
    {
        const auto* existing = this->find(key);

        if (is_deletion(attributes, value))
        {
            return this->variables_.erase(key) != 0 ? success : not_found;
        }

        if (!existing && value.empty())
        {
            return success;
        }

        auto entry = authentication;
        entry.attributes = attributes & ~variable_append_write;

        if (existing && (attributes & variable_append_write) != 0)
        {
            const auto added = holds_signatures(key) ? new_signatures(to_octets(existing->data), value)
                                                     : std::vector<uint8_t>{value.begin(), value.end()};

            entry.data = existing->data;

            const auto data = to_data(added);
            entry.data.insert(entry.data.end(), data.begin(), data.end());
        }
        else
        {
            entry.data = to_data(value);
        }

        return this->store(key, std::move(entry));
    }

    status variable_store::store(const variable_key& key, variable entry)
    {
        if (size_of(key, entry) > largest_variable)
        {
            return invalid_parameter;
        }

        const auto* existing = this->find(key);
        const auto freed = existing ? size_of(key, *existing) : 0;
        uint64_t remaining{};

        this->query(entry.attributes, remaining);

        if (size_of(key, entry) > remaining + freed)
        {
            return out_of_resources;
        }

        this->variables_[key] = std::move(entry);

        return success;
    }

    status variable_store::query(const uint32_t attributes, uint64_t& remaining) const
    {
        if (const auto refused = check_attributes(attributes); refused != success)
        {
            return refused;
        }

        uint64_t used{};

        for (const auto& [key, entry] : this->variables_)
        {
            const auto shared = ((entry.attributes ^ attributes) & variable_non_volatile) == 0;
            used += shared ? size_of(key, entry) : 0;
        }

        remaining = capacity - std::min(used, capacity);

        return success;
    }

    std::vector<std::byte> variable_store::read(const variable& entry)
    {
        if (!is_enhanced(entry))
        {
            return entry.data;
        }

        namespace layout = variable_authentication_3;

        const auto has_nonce = !entry.nonce.empty();
        std::vector<uint8_t> metadata{};

        append_field(metadata, layout::current_version);
        append_field(metadata, has_nonce ? layout::nonce_type : layout::time_stamp_type);
        append_field(metadata, static_cast<uint32_t>(size_of_metadata(entry)));
        append_field(metadata, uint32_t{0});

        if (has_nonce)
        {
            append_field(metadata, static_cast<uint32_t>(entry.nonce.size()));
            metadata.insert(metadata.end(), entry.nonce.begin(), entry.nonce.end());
        }
        else
        {
            append_field(metadata, entry.time_stamp);
        }

        append_field(metadata, layout::identity_sha256);
        append_field(metadata, static_cast<uint32_t>(entry.authority.size()));
        metadata.insert(metadata.end(), entry.authority.begin(), entry.authority.end());

        auto data = to_data(metadata);
        data.insert(data.end(), entry.data.begin(), entry.data.end());

        return data;
    }

    // --[ The modes of secure boot ]----------------------------------------------------------------------------------

    bool variable_store::enrol(const std::u16string_view name, const bytes database)
    {
        const auto& vendor = is_signature_database_name(name) ? guids::image_security_database : guids::global_variable;

        this->vendor_keys_ = true;
        this->provisioned_ = true;

        return this->store({vendor, std::u16string{name}}, {.attributes = key_attributes, .data = to_data(database)})
            == success;
    }

    bool variable_store::set_default(const std::u16string_view name, const bytes database)
    {
        return this->store(
                   {guids::global_variable, std::u16string{name} + u"Default"},
                   {.attributes = access_bits, .data = to_data(database)}
               )
            == success;
    }

    void variable_store::enter(const secure_boot_mode mode, const bool boot_services_exited)
    {
        this->mode_ = mode;

        if (mode == secure_boot_mode::audit)
        {
            this->variables_.erase({guids::global_variable, std::u16string{names::platform_key}});
        }

        this->publish(boot_services_exited);
    }

    void variable_store::publish(const bool boot_services_exited)
    {
        const auto set = [this](const std::u16string_view name, const bytes data) {
            this->variables_[{guids::global_variable, std::u16string{name}}] = variable{
                .attributes = access_bits,
                .data = to_data(data),
            };
        };

        const auto say = [&set](const std::u16string_view name, const bool value) {
            const std::array<uint8_t, 1> data{static_cast<uint8_t>(value ? 1 : 0)};
            set(name, data);
        };

        const auto has_platform_key = this->mode_ == secure_boot_mode::user
            || this->mode_ == secure_boot_mode::deployed;

        say(names::setup_mode, !has_platform_key && !this->only_reports_);
        say(names::audit_mode, this->mode_ == secure_boot_mode::audit);
        say(names::deployed_mode, this->mode_ == secure_boot_mode::deployed);
        say(names::vendor_keys, this->vendor_keys_);

        // Whether the images of this start were verified does not change once the boot services are left.
        if (!boot_services_exited)
        {
            this->enforces_ = has_platform_key;
            say(names::secure_boot, has_platform_key || this->only_reports_);
        }

        constexpr std::array supported{
            guids::certificate_sha1,
            guids::certificate_sha224,
            guids::certificate_sha256,
            guids::certificate_sha384,
            guids::certificate_sha512,
            guids::certificate_x509,
            guids::certificate_x509_sha256,
            guids::certificate_x509_sha384,
            guids::certificate_x509_sha512,
        };

        set(names::signature_support, {reinterpret_cast<const uint8_t*>(supported.data()), sizeof(supported)});
    }

    void variable_store::start()
    {
        const auto has_platform_key = !this->database(names::platform_key).empty();
        const auto last = this->mode_;

        if (has_platform_key)
        {
            this->mode_ = last == secure_boot_mode::deployed ? last : secure_boot_mode::user;
        }
        else
        {
            this->mode_ = last == secure_boot_mode::audit ? last : secure_boot_mode::setup;
        }

        this->publish(false);
    }

    void variable_store::only_report()
    {
        this->only_reports_ = true;
        this->publish(false);
    }
}
