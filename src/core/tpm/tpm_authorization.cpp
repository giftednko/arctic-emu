#include "tpm_core.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <stdexcept>

// How a command comes to be run: its handles, its sessions and what they authorize, the encryption of its first
// parameter, and the way back (library specification, part 1, chapters 17 to 21, and part 3, chapter 5).

namespace sogen::tpm
{
    namespace
    {
        namespace oa = object_attribute;
        namespace nva = nv_attribute;
        namespace sa = session_attribute;

        uint32_t numbered_as(const uint32_t code, const uint32_t modifier)
        {
            return (code & rc::format_one) != 0 && code < rc::initialize ? code + modifier : code;
        }

        uint32_t kind_of(const uint32_t handle)
        {
            switch (handle::type_of(handle))
            {
            case handle::pcr:
                return handle < pcr_count ? takes::pcr : 0;
            case handle::nv_index:
                return takes::nv;
            case handle::hmac_session:
                return takes::hmac_session;
            case handle::policy_session:
                return takes::policy_session;
            case handle::transient:
                return takes::transient;
            case handle::persistent:
                return takes::persistent;
            default:
                break;
            }

            switch (handle)
            {
            case rh::owner:
                return takes::owner;
            case rh::endorsement:
                return takes::endorsement;
            case rh::platform:
                return takes::platform;
            case rh::null:
                return takes::null;
            case rh::lockout:
                return takes::lockout;
            default:
                return 0;
            }
        }

        std::vector<command_session> read_sessions(reader& in, const core& tpm, const command_description& description)
        {
            std::vector<command_session> sessions{};
            std::array<bool, 256> taken{};

            while (!in.empty())
            {
                const auto position = sessions.size() + 1;
                const auto number = rc::session(position);

                require(position <= most_sessions_of_a_command, rc::size + number);

                command_session used{};

                try
                {
                    used.handle = in.get<uint32_t>();

                    const auto type = handle::type_of(used.handle);

                    require(
                        used.handle == rh::password || type == handle::hmac_session || type == handle::policy_session,
                        rc::value
                    );

                    used.nonce = read_digest(in);
                    used.attributes = in.get<uint8_t>();
                    require((used.attributes & sa::reserved) == 0, rc::reserved_bits);
                    used.authorization = read_digest(in);
                }
                catch (const failure& trouble)
                {
                    throw failure{numbered_as(trouble.code, number)};
                }

                if (used.handle == rh::password)
                {
                    require((used.attributes & ~sa::continue_session) == 0, rc::attributes + number);
                    require(used.nonce.empty(), rc::nonce + number);
                    sessions.push_back(std::move(used));

                    continue;
                }

                require(tpm.is_session_loaded(used.handle), rc::reference_s0 + static_cast<uint32_t>(position - 1));

                const auto& known = tpm.find_session(used.handle);
                require(known.policy == (handle::type_of(used.handle) == handle::policy_session), rc::handle + number);

                require(
                    std::ranges::none_of(sessions, [&](const auto& earlier) { return earlier.handle == used.handle; }),
                    rc::handle + number
                );

                // One session of a command may encrypt its parameter, one the response's, and one audit it.
                const auto take = [&](const uint8_t purpose, const bool possible) {
                    if (used.has(purpose))
                    {
                        require(possible && !taken[purpose], rc::attributes + number);
                        taken[purpose] = true;
                        require(purpose == sa::audit || known.symmetric.algorithm != alg::null, rc::symmetric + number);
                    }
                };

                take(sa::decrypt, description.has(flag::decrypts));
                take(sa::encrypt, description.has(flag::encrypts));
                take(sa::audit, !known.policy);

                if (used.has(sa::audit) && !used.has(sa::audit_reset) && known.audit && used.has(sa::audit_exclusive))
                {
                    require(tpm.now.exclusive_audit == (used.handle & handle::index_mask), rc::exclusive);
                }

                sessions.push_back(std::move(used));
            }

            return sessions;
        }

        std::optional<size_t> session_for(const command& current, const uint8_t purpose)
        {
            const auto found = std::ranges::find_if(current.sessions, [purpose](const command_session& used) {
                return used.has(purpose);
            });

            return found == current.sessions.end()
                ? std::nullopt
                : std::optional{static_cast<size_t>(found - current.sessions.begin())};
        }

        bytes parameter_key(const core& tpm, const command_session& used)
        {
            const auto& known = tpm.find_session(used.handle);
            return join({known.key, used.entity_authorization});
        }

        // The first parameter's bytes behind its size, made unreadable or readable. The nonce of whoever has made the
        // last one comes first.
        bytes encrypt_parameter(
            const session& known,
            const view key,
            const view newer,
            const view older,
            const view data,
            const bool encrypt
        )
        {
            if (known.symmetric.algorithm == alg::xor_)
            {
                return xor_obfuscation(known.symmetric.mode, key, newer, older, data);
            }

            const size_t key_size = known.symmetric.key_bits / 8;
            auto derived = kdfa(known.hash, key, "CFB", newer, older, (key_size + aes_block) * 8);
            const auto initial_value = std::span{derived}.subspan(key_size);

            return aes_crypt(alg::cfb, view{derived}.first(key_size), initial_value, data, encrypt);
        }
    }

    const command_description* find_command(const uint32_t code)
    {
        static const auto commands = [] {
            std::map<uint32_t, const command_description*> known{};

            for (const auto& description : all_commands())
            {
                known.emplace(description.code, &description);
            }

            return known;
        }();

        const auto found = commands.find(code);

        return found == commands.end() ? nullptr : found->second;
    }

    std::span<const command_description> all_commands()
    {
        static const auto commands = [] {
            std::vector<command_description> all{};

            for (const auto part : {
                     general_commands(),
                     pcr_commands(),
                     session_commands(),
                     policy_commands(),
                     object_commands(),
                     duplication_commands(),
                     asymmetric_commands(),
                     symmetric_commands(),
                     attestation_commands(),
                     hierarchy_commands(),
                     nv_commands(),
                     context_commands(),
                 })
            {
                all.insert(all.end(), part.begin(), part.end());
            }

            std::ranges::sort(all, {}, &command_description::code);

            return all;
        }();

        return commands;
    }

    bytes core::execute(const view request, const uint8_t from_locality)
    {
        this->locality = from_locality;

        try
        {
            return this->run(request);
        }
        catch (const failure& trouble)
        {
            auto response = make_response(trouble.code);

            if (trouble.code == rc::bad_tag)
            {
                // A tag that is none is answered as a TPM 1.2 would answer it.
                std::ranges::copy(numbers(tag::rsp_command), response.begin());
            }

            return response;
        }
        catch (const std::exception&)
        {
            this->now.failed = true;
            return make_response(rc::failure);
        }
    }

    bytes core::run(const view request)
    {
        this->end_event();

        reader in{request};

        require(request.size() >= header_size && request.size() <= largest_command, rc::command_size);

        const auto kind = in.get<uint16_t>();
        require(kind == tag::sessions || kind == tag::no_sessions, rc::bad_tag);
        require(in.get<uint32_t>() == request.size(), rc::command_size);

        const auto code = in.get<uint32_t>();
        const auto* description = find_command(code);

        require(description != nullptr, rc::command_code);
        require(!this->now.failed || code == cc::get_test_result || code == cc::get_capability, rc::failure);
        require(this->now.started != (code == cc::startup), rc::initialize);

        command current{.description = *description, .locality = this->locality, .in = reader{{}}};

        for (const auto& wanted : description->handles)
        {
            const auto position = current.handles.size() + 1;
            const auto handle = in.get<uint32_t>();

            require((kind_of(handle) & wanted.takes) != 0, rc::value + rc::numbered(position));
            current.handles.push_back(handle);
        }

        for (size_t i = 0; i < current.handles.size(); ++i)
        {
            this->require_loaded(current.handles[i], i + 1);
        }

        if (kind == tag::sessions)
        {
            const auto size = in.get<uint32_t>();
            constexpr uint32_t smallest_session = 9;

            require(size >= smallest_session && size <= in.rest().size(), rc::size);
            require(!description->has(flag::no_sessions), rc::auth_context);

            reader area{in.take(size)};
            current.sessions = read_sessions(area, *this, *description);
        }

        // What a session puts its seal under: the command, the names of what it is about, and its parameters.
        bytes hashed = numbers(code);

        for (const auto handle : current.handles)
        {
            const auto name = this->name_of(handle);
            hashed.insert(hashed.end(), name.begin(), name.end());
        }

        hashed.insert(hashed.end(), in.rest().begin(), in.rest().end());
        this->check_sessions(current, hashed);

        bytes parameters{in.rest().begin(), in.rest().end()};

        if (const auto position = session_for(current, sa::decrypt))
        {
            const auto& used = current.sessions[*position];
            const auto number = rc::session(*position + 1);

            require(parameters.size() >= sizeof(uint16_t), rc::insufficient + number);

            const size_t size = reader{parameters}.get<uint16_t>();
            require(size <= parameters.size() - sizeof(uint16_t), rc::size + number);

            const auto secret = view{parameters}.subspan(sizeof(uint16_t), size);
            const auto& known = this->find_session(used.handle);

            const auto readable = encrypt_parameter(
                known, parameter_key(*this, used), used.nonce, known.nonce, secret, false
            );

            std::ranges::copy(readable, parameters.begin() + sizeof(uint16_t));
        }

        current.in = reader{parameters};
        description->run(*this, current);

        if (!current.ended)
        {
            throw std::logic_error("A command of the TPM did not look for the end of its parameters");
        }

        if (!description->has(flag::keeps_order))
        {
            this->kept.shutdown = orderly_state::none;
        }

        return this->finish(current, hashed);
    }

    // --[ Authorization ]---------------------------------------------------------------------------------------------

    bool core::needs_policy(const uint32_t handle, const role wanted) const
    {
        if (wanted == role::duplicate)
        {
            return true;
        }

        if (wanted != role::admin)
        {
            return false;
        }

        const auto type = handle::type_of(handle);
        const auto is_object = type == handle::transient || type == handle::persistent;

        return !is_object || this->find_object(handle).area.has(oa::admin_with_policy);
    }

    bool core::may_use_authorization(const uint32_t handle, const role wanted, const bool writes) const
    {
        switch (handle::type_of(handle))
        {
        case handle::transient:
        case handle::persistent: {
            const auto& used = this->find_object(handle);
            const auto by_user = used.area.has(oa::user_with_auth);
            const auto by_admin = wanted == role::admin && !used.area.has(oa::admin_with_policy);

            return used.is_sequence() || (used.sensitive && (by_user || by_admin));
        }

        case handle::nv_index: {
            const auto& used = this->index(handle);

            if (writes)
            {
                return used.area.has(nva::auth_write);
            }

            if (used.area.type() == nva::pin_fail || used.area.type() == nva::pin_pass)
            {
                const auto pin = number_in(used);
                return used.area.has(nva::written) && (pin >> 32) < (pin & 0xFFFFFFFF);
            }

            return used.area.has(nva::auth_read);
        }

        default:
            return true;
        }
    }

    bool core::may_use_policy(const uint32_t handle, const role wanted, const bool writes) const
    {
        switch (handle::type_of(handle))
        {
        case handle::permanent: {
            const auto* control = this->control_of(handle);
            return control != nullptr && !control->policy.empty();
        }

        case handle::transient:
        case handle::persistent: {
            const auto& used = this->find_object(handle);
            return used.sensitive && !used.is_sequence();
        }

        case handle::nv_index: {
            const auto& area = this->index(handle).area;

            const auto permitted = this->needs_policy(handle, wanted)
                || area.has(writes ? nva::policy_write : nva::policy_read);

            return !area.policy.empty() && permitted;
        }

        default:
            return false;
        }
    }

    void core::check_sessions(command& current, const view hashed)
    {
        const auto& wanted = current.description.handles;

        for (size_t i = 0; i < wanted.size() && wanted[i].authorized != role::none; ++i)
        {
            require(i < current.sessions.size(), rc::auth_missing);

            auto& used = current.sessions[i];
            used.entity = current.handles[i];
            used.entity_authorization = this->authorization_of(current.handles[i]);
        }

        for (size_t i = 0; i < current.sessions.size(); ++i)
        {
            auto& used = current.sessions[i];
            const auto number = rc::session(i + 1);

            if (used.handle == rh::password)
            {
                require(used.entity.has_value(), rc::handle + number);
            }
            else
            {
                const auto& known = this->find_session(used.handle);
                require(!known.trial, rc::attributes + number);

                if (known.protected_binding)
                {
                    this->require_no_lockout(known.bound_to_lockout);
                }
            }

            try
            {
                if (used.entity)
                {
                    this->authorize(current, i, hashed);
                }
                else
                {
                    require(used.has(sa::audit) || used.has(sa::encrypt) || used.has(sa::decrypt), rc::attributes);
                    this->check_proof(current, i, hashed);
                }
            }
            catch (const failure& trouble)
            {
                throw failure{numbered_as(trouble.code, number)};
            }
        }
    }

    void core::authorize(command& current, const size_t position, const view hashed)
    {
        auto& used = current.sessions[position];
        const auto entity = *used.entity;
        const auto wanted = current.description.handles[position].authorized;
        const auto writes = current.description.has(flag::writes_index);
        const auto is_policy = handle::type_of(used.handle) == handle::policy_session;

        if (entity == rh::platform)
        {
            const auto needed = current.description.has(flag::may_need_presence | flag::needs_presence)
                && this->kept.physical_presence_commands.contains(current.description.code);

            require(!needed || this->somebody_is_present, rc::pp);
        }

        used.includes_authorization = true;

        if (is_policy)
        {
            const auto& known = this->find_session(used.handle);
            used.includes_authorization = known.needs_authorization || known.needs_password;
        }
        else if (used.handle != rh::password)
        {
            const auto& bound = this->find_session(used.handle).bound_to;

            used.includes_authorization = !bound
                || !same(*bound, join({this->name_of(entity), used.entity_authorization}));
        }

        if (used.includes_authorization && this->is_protected(entity))
        {
            this->require_no_lockout(entity == rh::lockout);
            this->kept.protected_object_used = true;
        }

        if (is_policy)
        {
            require(this->may_use_policy(entity, wanted, writes), rc::auth_unavailable);
            this->check_policy(current, position, hashed);
        }
        else
        {
            require(!this->needs_policy(entity, wanted), rc::auth_type);
            require(this->may_use_authorization(entity, wanted, writes), rc::auth_unavailable);
        }

        const auto settles_pin = handle::type_of(entity) == handle::nv_index && used.includes_authorization;

        try
        {
            this->check_proof(current, position, hashed);
        }
        catch (const failure&)
        {
            if (settles_pin)
            {
                this->settle_pin(entity, false);
            }

            throw;
        }

        if (settles_pin)
        {
            this->settle_pin(entity, true);
        }
    }

    void core::settle_pin(const uint32_t handle, const bool succeeded)
    {
        auto& used = this->index(handle);
        const auto type = used.area.type();

        if (!used.area.has(nva::written) || (type != nva::pin_fail && type != nva::pin_pass))
        {
            return;
        }

        const auto pin = number_in(used);
        auto count = static_cast<uint32_t>(pin >> 32);

        if (type == nva::pin_fail)
        {
            count = succeeded ? 0 : count + 1;
        }
        else
        {
            count += succeeded ? 1 : 0;
        }

        used.data = numbers(count, static_cast<uint32_t>(pin));
    }

    // The password, or the HMAC over the command that only somebody who knows the session's secrets can make.
    void core::check_proof(const command& current, const size_t position, const view hashed)
    {
        const auto& used = current.sessions[position];
        auto proven = false;

        if (used.handle == rh::password || (used.entity && this->find_session(used.handle).needs_password))
        {
            proven = same(without_trailing_zeros(used.authorization), used.entity_authorization);
        }
        else
        {
            const auto& known = this->find_session(used.handle);
            const auto key = join({known.key, used.includes_authorization ? view{used.entity_authorization} : view{}});

            if (key.empty() && used.authorization.empty())
            {
                return;
            }

            // The first session vouches for the nonces of those that encrypt, so that they cannot be exchanged.
            bytes others{};

            if (position == 0 && used.entity)
            {
                const auto decrypts = session_for(current, sa::decrypt);
                const auto encrypts = session_for(current, sa::encrypt);

                for (const auto& other : {decrypts, encrypts != decrypts ? encrypts : std::nullopt})
                {
                    if (other && *other != position)
                    {
                        const auto& nonce = this->find_session(current.sessions[*other].handle).nonce;
                        others.insert(others.end(), nonce.begin(), nonce.end());
                    }
                }
            }

            const auto command_hash = digest(known.hash, {hashed});

            const auto expected = hmac(
                known.hash, key, {command_hash, used.nonce, known.nonce, others, numbers(used.attributes)}
            );

            proven = same(expected, used.authorization);
        }

        if (proven)
        {
            return;
        }

        if (used.handle != rh::password)
        {
            const auto& known = this->find_session(used.handle);

            if (known.bound_to_lockout)
            {
                throw failure{this->note_failure(rh::lockout)};
            }

            const auto counts = known.protected_binding
                || (used.entity && used.includes_authorization && this->is_protected(*used.entity));

            throw failure{counts ? this->note_failure(used.entity.value_or(rh::null)) : rc::bad_auth};
        }

        throw failure{this->is_protected(*used.entity) ? this->note_failure(*used.entity) : rc::bad_auth};
    }

    void core::check_policy(const command& current, const size_t position, const view hashed) const
    {
        const auto& used = current.sessions[position];
        const auto& known = this->find_session(used.handle);
        const auto entity = *used.entity;
        const auto code = current.description.code;

        require(code != cc::policy_secret || known.needs_password || known.needs_authorization, rc::mode);
        require(!known.pcr_counter || *known.pcr_counter == this->cleared_at_reset.pcr_counter, rc::pcr_changed);

        view policy{};
        auto algorithm = alg::null;

        if (const auto* control = this->control_of(entity))
        {
            policy = control->policy;
            algorithm = control->policy_algorithm;
        }
        else if (handle::type_of(entity) == handle::nv_index)
        {
            const auto& area = this->index(entity).area;
            policy = area.policy;
            algorithm = area.name_algorithm;
        }
        else
        {
            const auto& area = this->find_object(entity).area;
            policy = area.policy;
            algorithm = area.name_algorithm;
        }

        require(same(policy, known.digest) && algorithm == known.hash, rc::policy_fail);
        require(known.timeout == 0 || (known.timeout >= this->now.time && known.epoch == this->now.epoch), rc::expired);

        if (known.command != 0)
        {
            require(known.command == code, rc::policy_cc);
        }
        else
        {
            const auto wanted = current.description.handles[position].authorized;
            require(wanted == role::user, rc::policy_fail);
        }

        if (known.localities != 0)
        {
            constexpr uint8_t first_extended = 32;

            const auto permitted = current.locality < 5
                ? known.localities < first_extended && ((known.localities >> current.locality) & 1) != 0
                : known.localities == current.locality;

            require(permitted, rc::locality);
        }

        require(!known.needs_presence || this->somebody_is_present, rc::pp);

        switch (known.wants)
        {
        case session::check::parameters:
            require(same(known.wanted, digest(known.hash, {hashed})), rc::policy_fail);
            break;

        case session::check::names: {
            bytes names{};

            for (const auto handle : current.handles)
            {
                names = join({names, this->name_of(handle)});
            }

            require(same(known.wanted, digest(known.hash, {names})), rc::policy_fail);
            break;
        }

        case session::check::template_: {
            require(code == cc::create || code == cc::create_primary || code == cc::create_loaded, rc::policy_fail);

            // The template is the second parameter, behind the sensitive data.
            auto names_size = sizeof(code);

            for (const auto handle : current.handles)
            {
                names_size += this->name_of(handle).size();
            }

            auto matches = false;

            try
            {
                reader parameters{hashed.subspan(names_size)};
                parameters.sized();
                matches = same(known.wanted, digest(known.hash, {parameters.sized()}));
            }
            catch (const failure&)
            {
                matches = false;
            }

            require(matches, rc::policy_fail);
            break;
        }

        default:
            break;
        }

        if (known.written)
        {
            require(handle::type_of(entity) == handle::nv_index, rc::policy_fail);
            require(this->index(entity).area.has(nva::written) == *known.written, rc::policy_fail);
        }
    }

    // --[ The response ]----------------------------------------------------------------------------------------------

    void core::audit(command& current, const view hashed, const view response_hashed)
    {
        const auto position = session_for(current, sa::audit);

        if (position)
        {
            auto& used = current.sessions[*position];
            auto& known = this->find_session(used.handle);
            const auto number = used.handle & handle::index_mask;

            if (!known.audit || used.has(sa::audit_reset))
            {
                known.audit = bytes(digest_size(known.hash));

                // A session that audits is bound to nothing any more.
                known.bound_to.reset();
                this->now.exclusive_audit = number;
            }
            else if (this->now.exclusive_audit != number)
            {
                this->now.exclusive_audit.reset();
            }

            used.attributes &= static_cast<uint8_t>(~sa::audit_exclusive);

            if (this->now.exclusive_audit == number)
            {
                used.attributes |= sa::audit_exclusive;
            }

            known.audit = digest(
                known.hash, {*known.audit, digest(known.hash, {hashed}), digest(known.hash, {response_hashed})}
            );
        }
        else if (!current.description.has(flag::no_sessions))
        {
            this->now.exclusive_audit.reset();
        }

        if (this->kept.audited_commands.contains(current.description.code))
        {
            const auto algorithm = this->kept.audit_algorithm;
            auto& audited = this->cleared_at_reset.command_audit;

            if (audited.empty())
            {
                audited.resize(digest_size(algorithm));
                ++this->kept.audit_counter;
            }

            audited = digest(algorithm, {audited, digest(algorithm, {hashed}), digest(algorithm, {response_hashed})});
        }
    }

    bytes core::finish(command& current, const view hashed)
    {
        auto parameters = current.out.data();

        // An entity that is gone has no authorization value any more, but for a sequence, which goes with the response.
        for (auto& used : current.sessions)
        {
            if (used.entity && !current.description.has(flag::flushed))
            {
                used.entity_authorization = this->is_loaded(*used.entity) ? this->authorization_of(*used.entity)
                                                                          : bytes{};
            }

            if (used.handle != rh::password)
            {
                auto& known = this->find_session(used.handle);
                known.nonce = this->kept.random.take(known.nonce.size());
            }
        }

        if (const auto position = session_for(current, sa::encrypt))
        {
            const auto& used = current.sessions[*position];
            const auto& known = this->find_session(used.handle);
            const size_t size = reader{parameters}.get<uint16_t>();
            const auto open = view{parameters}.subspan(sizeof(uint16_t), size);

            const auto secret = encrypt_parameter(
                known, parameter_key(*this, used), known.nonce, used.nonce, open, true
            );

            std::ranges::copy(secret, parameters.begin() + sizeof(uint16_t));
        }

        const auto response_hashed = join({numbers(rc::success, current.description.code), parameters});
        this->audit(current, hashed, response_hashed);

        writer body{};

        if (current.response_handle)
        {
            body.put(*current.response_handle);
        }

        if (current.sessions.empty())
        {
            body.put_bytes(parameters);
            return make_response(rc::success, body.data());
        }

        body.put(static_cast<uint32_t>(parameters.size())).put_bytes(parameters);

        for (const auto& used : current.sessions)
        {
            if (used.handle == rh::password)
            {
                body.put_sized({}).put(sa::continue_session).put_sized({});
                continue;
            }

            auto& known = this->find_session(used.handle);
            const auto key = join({known.key, used.includes_authorization ? view{used.entity_authorization} : view{}});
            bytes proof{};

            if (!known.needs_password && !(key.empty() && used.authorization.empty()))
            {
                proof = hmac(
                    known.hash,
                    key,
                    {digest(known.hash, {response_hashed}), known.nonce, used.nonce, numbers(used.attributes)}
                );
            }

            body.put_sized(known.nonce).put(used.attributes).put_sized(proof);

            if (!used.has(sa::continue_session))
            {
                this->end_session(used.handle);
            }
            else if (known.policy)
            {
                this->restart_policy(known);
            }
        }

        auto response = make_response(rc::success, body.data());
        std::ranges::copy(numbers(tag::sessions), response.begin());

        return response;
    }
}
