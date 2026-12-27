#include "tpm_core.hpp"

#include <algorithm>
#include <iterator>
#include <ranges>

namespace sogen::tpm
{
    namespace
    {
        namespace nva = nv_attribute;

        constexpr uint32_t every_pcr = (1U << pcr_count) - 1;
        constexpr uint8_t measured_start = 4;

        bool is_number(const nv_index& index)
        {
            const auto type = index.area.type();
            return type != nva::ordinary && type != nva::extend;
        }

        // What the start of the TPM makes of the locks of an index, and of its data where that does not last.
        uint32_t attributes_after_start(uint32_t attributes, const startup_kind kind)
        {
            attributes &= ~nva::read_locked;

            const auto lost = (attributes & nva::clear_st_clear) != 0
                || ((attributes & nva::orderly) != 0 && kind == startup_kind::reset);

            if (nva::type_of(attributes) != nva::counter && lost)
            {
                attributes &= ~nva::written;
            }

            if ((attributes & nva::written) == 0 || (attributes & nva::write_define) == 0)
            {
                attributes &= ~nva::write_locked;
            }

            return attributes;
        }
    }

    core::core(const view manufacturer_seed)
    {
        auto& state = this->kept;
        state.random = deterministic_random{manufacturer_seed};
        state.endorsement_seed = state.random.take(seed_size);
        state.platform_seed = state.random.take(seed_size);
        state.storage_seed = state.random.take(seed_size);
        state.endorsement_proof = state.random.take(proof_size);
        state.platform_proof = state.random.take(proof_size);
        state.storage_proof = state.random.take(proof_size);
        state.allocation.fill(every_pcr);
        state.audited_commands = {cc::set_command_code_audit_status};
        state.physical_presence_commands = {cc::pp_commands};
    }

    core::core(persistent_state state)
        : kept(std::move(state))
    {
    }

    // --[ Power and time ]--------------------------------------------------------------------------------------------

    void core::power_on()
    {
        this->now = {};
        this->now.clock = this->kept.clock;

        if (this->kept.next_allocation)
        {
            this->kept.allocation = *this->kept.next_allocation;
            this->kept.next_allocation.reset();
        }
    }

    void core::pass_time_to(const uint64_t milliseconds)
    {
        const auto passed = milliseconds - std::min(milliseconds, this->platform_time);

        this->platform_time = std::max(milliseconds, this->platform_time);

        if (passed == 0)
        {
            return;
        }

        this->now.time += passed;

        const auto interval = this->now.clock / clock_update_interval;

        this->now.clock += passed;

        if (this->now.started && this->now.clock / clock_update_interval != interval)
        {
            this->keep_clock();
        }

        this->heal();
    }

    void core::keep_clock()
    {
        this->kept.clock = this->now.clock;
        this->now.clock_safe = true;
    }

    uint8_t core::start_origin() const
    {
        return this->now.measured_before_startup ? measured_start : this->locality;
    }

    void core::start(const startup_kind kind)
    {
        auto& state = this->kept;
        const auto was_orderly = state.shutdown != orderly_state::none;
        const auto origin = this->start_origin();

        // The first PCR may have its value already (start_pcrs).
        this->cleared_at_restart = kind == startup_kind::resume ? state.saved_clear.value()
                                                                : clear_state{.pcrs = this->cleared_at_restart.pcrs};

        if (kind == startup_kind::reset)
        {
            this->cleared_at_reset = {};
            this->cleared_at_reset.null_seed = state.random.take(seed_size);
            this->cleared_at_reset.null_proof = state.random.take(proof_size);

            ++state.reset_count;
        }
        else
        {
            this->cleared_at_reset = state.saved_reset.value();
            ++this->cleared_at_reset.restart_count;
            this->cleared_at_reset.clear_count += kind == startup_kind::restart ? 1 : 0;
            ++this->cleared_at_reset.pcr_counter;
        }

        this->cleared_at_restart.origin = origin;

        this->start_indexes(kind);
        this->start_pcrs(kind);

        this->now.started = true;
        this->now.was_orderly = was_orderly;
        this->now.clock_safe = was_orderly;
        this->now.epoch = reader{state.random.take(sizeof(uint32_t))}.get<uint32_t>();

        state.lockout_enabled = state.lockout_enabled || state.lockout_recovery == 0;

        if (state.recovery_time != 0 && state.failed_tries < state.most_tries && !was_orderly
            && state.protected_object_used)
        {
            ++state.failed_tries;
        }

        state.protected_object_used = false;

        state.shutdown = orderly_state::none;
        state.saved_clear.reset();
        state.saved_reset.reset();

        this->heal();
    }

    void core::shut_down(const bool with_state)
    {
        auto& state = this->kept;

        this->keep_orderly_indexes();
        this->keep_clock();

        state.protected_object_used = false;
        state.shutdown = with_state ? orderly_state::saved : orderly_state::cleared;
        state.saved_clear.reset();
        state.saved_reset.reset();

        if (with_state)
        {
            state.saved_clear = this->cleared_at_restart;
            state.saved_reset = this->cleared_at_reset;
        }
    }

    // --[ Entities ]--------------------------------------------------------------------------------------------------

    void core::require_loaded(const uint32_t handle, const size_t position) const
    {
        const auto missing = rc::reference_h0 + static_cast<uint32_t>(position - 1);
        const auto number = rc::numbered(position);

        switch (handle::type_of(handle))
        {
        case handle::permanent:
            require(this->is_enabled(handle), rc::hierarchy + number);
            return;

        case handle::nv_index: {
            require(this->has_index(handle), rc::handle + number);

            const auto by_platform = this->index(handle).area.has(nva::platform_create);

            const auto enabled = by_platform ? this->cleared_at_restart.platform_nv_enabled
                                             : this->cleared_at_restart.owner_enabled;

            require(enabled, rc::handle + number);

            return;
        }

        case handle::hmac_session:
        case handle::policy_session: {
            const auto loaded = this->now.sessions.find(handle & handle::index_mask);
            require(loaded != this->now.sessions.end(), missing);
            require(loaded->second.policy == (handle::type_of(handle) == handle::policy_session), rc::handle + number);

            return;
        }

        case handle::transient:
            require(this->now.objects.contains(handle), missing);
            return;

        case handle::persistent: {
            const auto kept_object = this->kept.objects.find(handle);
            require(kept_object != this->kept.objects.end(), rc::handle + number);

            require(
                this->is_enabled(handle < handle::first_platform_persistent ? rh::owner : rh::platform),
                rc::handle + number
            );

            require(this->is_enabled(kept_object->second.hierarchy), rc::hierarchy + number);

            return;
        }

        default:
            return;
        }
    }

    bool core::is_loaded(const uint32_t handle) const
    {
        try
        {
            this->require_loaded(handle, 1);
            return true;
        }
        catch (const failure&)
        {
            return false;
        }
    }

    const object& core::find_object(const uint32_t handle) const
    {
        const auto& objects = handle::type_of(handle) == handle::persistent ? this->kept.objects : this->now.objects;
        return objects.at(handle);
    }

    object& core::find_object(const uint32_t handle)
    {
        return const_cast<object&>(std::as_const(*this).find_object(handle));
    }

    bytes core::name_of(const uint32_t handle) const
    {
        switch (handle::type_of(handle))
        {
        case handle::nv_index:
            return this->index(handle).area.name();

        case handle::transient:
        case handle::persistent:
            return this->find_object(handle).name;

        default:
            return numbers(handle);
        }
    }

    bytes core::qualified_name_of(const uint32_t handle) const
    {
        const auto type = handle::type_of(handle);

        return type == handle::transient || type == handle::persistent ? this->find_object(handle).qualified_name
                                                                       : numbers(handle);
    }

    const hierarchy_control* core::control_of(const uint32_t handle) const
    {
        switch (handle)
        {
        case rh::owner:
            return &this->kept.owner;
        case rh::endorsement:
            return &this->kept.endorsement;
        case rh::lockout:
            return &this->kept.lockout;
        case rh::platform:
            return &this->cleared_at_restart.platform;
        default:
            return nullptr;
        }
    }

    hierarchy_control* core::control_of(const uint32_t handle)
    {
        return const_cast<hierarchy_control*>(std::as_const(*this).control_of(handle));
    }

    bytes core::authorization_of(const uint32_t handle) const
    {
        if (const auto* control = this->control_of(handle))
        {
            return control->authorization;
        }

        switch (handle::type_of(handle))
        {
        case handle::nv_index:
            return this->index(handle).authorization;

        case handle::transient:
        case handle::persistent: {
            const auto& used = this->find_object(handle);

            if (used.is_sequence())
            {
                return used.data->authorization;
            }

            return used.sensitive ? used.sensitive->authorization : bytes{};
        }

        default:
            return {};
        }
    }

    bool core::is_enabled(const uint32_t hierarchy) const
    {
        switch (hierarchy)
        {
        case rh::owner:
            return this->cleared_at_restart.owner_enabled;
        case rh::endorsement:
            return this->cleared_at_restart.endorsement_enabled;
        case rh::platform:
            return this->now.platform_enabled;
        default:
            return true;
        }
    }

    const bytes& core::proof_of(const uint32_t hierarchy) const
    {
        switch (hierarchy)
        {
        case rh::owner:
            return this->kept.storage_proof;
        case rh::endorsement:
            return this->kept.endorsement_proof;
        case rh::platform:
            return this->kept.platform_proof;
        default:
            return this->cleared_at_reset.null_proof;
        }
    }

    const bytes& core::seed_of(const uint32_t hierarchy) const
    {
        switch (hierarchy)
        {
        case rh::owner:
            return this->kept.storage_seed;
        case rh::endorsement:
            return this->kept.endorsement_seed;
        case rh::platform:
            return this->kept.platform_seed;
        default:
            return this->cleared_at_reset.null_seed;
        }
    }

    uint32_t core::hierarchy_of(const uint32_t handle) const
    {
        switch (handle::type_of(handle))
        {
        case handle::nv_index:
            return this->index(handle).area.has(nva::platform_create) ? rh::platform : rh::owner;

        case handle::transient:
        case handle::persistent:
            return this->find_object(handle).hierarchy;

        case handle::permanent:
            return handle == rh::lockout ? rh::owner : handle;

        default:
            return rh::owner;
        }
    }

    uint32_t core::add_object(object loaded)
    {
        auto& objects = this->now.objects;
        require(objects.size() < most_loaded_objects, rc::object_memory);

        auto handle = handle::first_transient;

        while (objects.contains(handle))
        {
            ++handle;
        }

        objects.emplace(handle, std::move(loaded));

        return handle;
    }

    void core::flush_hierarchy(const uint32_t hierarchy)
    {
        std::erase_if(this->now.objects, [hierarchy](const auto& entry) {
            return entry.second.hierarchy == hierarchy;
        });
    }

    // --[ The protection against guessing ]---------------------------------------------------------------------------

    bool core::is_protected(const uint32_t handle) const
    {
        switch (handle::type_of(handle))
        {
        case handle::permanent:
            return handle == rh::lockout;

        case handle::nv_index:
            return !this->index(handle).area.has(nva::no_da);

        case handle::transient:
        case handle::persistent: {
            const auto& used = this->find_object(handle);
            return !used.is_sequence() && !used.area.has(object_attribute::no_da);
        }

        default:
            return false;
        }
    }

    void core::require_no_lockout(const bool of_lockout) const
    {
        require(of_lockout ? this->kept.lockout_enabled : this->kept.failed_tries < this->kept.most_tries, rc::lockout);
    }

    uint32_t core::note_failure(const uint32_t handle)
    {
        if (handle == rh::lockout)
        {
            this->kept.lockout_enabled = false;
            this->now.lockout_from = this->now.time;

            return rc::auth_fail;
        }

        if (this->kept.recovery_time != 0)
        {
            ++this->kept.failed_tries;
        }

        this->now.self_heal_from = this->now.time;

        return rc::auth_fail;
    }

    void core::heal()
    {
        constexpr uint64_t milliseconds = 1000;
        auto& state = this->kept;

        if (state.failed_tries != 0 && state.recovery_time == 0)
        {
            state.failed_tries = 0;
        }

        if (state.failed_tries != 0)
        {
            const auto period = uint64_t{state.recovery_time} * milliseconds;
            const auto forgotten = (this->now.time - this->now.self_heal_from) / period;

            state.failed_tries -= static_cast<uint32_t>(std::min<uint64_t>(state.failed_tries, forgotten));
            this->now.self_heal_from += forgotten * period;
        }

        if (!state.lockout_enabled && state.lockout_recovery != 0
            && this->now.time - this->now.lockout_from >= uint64_t{state.lockout_recovery} * milliseconds)
        {
            state.lockout_enabled = true;
        }
    }

    // --[ Tickets ]---------------------------------------------------------------------------------------------------

    ticket core::make_ticket(
        const uint16_t tag,
        const uint32_t hierarchy,
        const std::initializer_list<view> parts
    ) const
    {
        const auto content = join({numbers(tag), join(parts)});
        return {.tag = tag, .hierarchy = hierarchy, .digest = hmac(context_hash, this->proof_of(hierarchy), {content})};
    }

    bool core::is_ticket_valid(const ticket& ticket, const std::initializer_list<view> parts) const
    {
        return same(this->make_ticket(ticket.tag, ticket.hierarchy, parts).digest, ticket.digest);
    }

    // --[ PCRs ]------------------------------------------------------------------------------------------------------

    size_t core::bank_of(const uint16_t algorithm)
    {
        return static_cast<size_t>(std::ranges::find(hash_algorithms, algorithm) - hash_algorithms.begin());
    }

    bool core::has_pcr(const size_t bank, const uint32_t pcr) const
    {
        return ((this->kept.allocation.at(bank) >> pcr) & 1) != 0;
    }

    view core::pcr_value(const size_t bank, const uint32_t pcr) const
    {
        return view{this->cleared_at_restart.pcrs.at(bank).values.at(pcr)}.first(digest_size(hash_algorithms.at(bank)));
    }

    void core::set_pcr(const size_t bank, const uint32_t pcr, const uint8_t fill, const uint8_t last)
    {
        auto& value = this->cleared_at_restart.pcrs.at(bank).values.at(pcr);
        const auto size = digest_size(hash_algorithms.at(bank));

        std::fill_n(value.begin(), size, fill);
        value.at(size - 1) = last;
    }

    void core::extend_pcr(const size_t bank, const uint32_t pcr, const view digest)
    {
        if (!this->has_pcr(bank, pcr))
        {
            return;
        }

        const auto extended = tpm::digest(hash_algorithms.at(bank), {this->pcr_value(bank, pcr), digest});
        std::ranges::copy(extended, this->cleared_at_restart.pcrs.at(bank).values.at(pcr).begin());
        this->note_pcr_change(pcr);
    }

    void core::note_pcr_change(const uint32_t pcr)
    {
        this->cleared_at_reset.pcr_counter += is_counted(pcr) ? 1 : 0;
    }

    bool core::is_dynamic(const uint32_t pcr)
    {
        return pcr >= drtm_pcr && pcr < application_pcr;
    }

    bool core::is_counted(const uint32_t pcr)
    {
        return pcr != debug_pcr && pcr < 21;
    }

    bool core::may_extend(const uint32_t pcr, const uint8_t locality)
    {
        constexpr std::array<uint8_t, 6> dynamic{0x1C, 0x1C, 0x0C, 0x0E, 0x04, 0x04};
        constexpr uint8_t everybody = 0x1F;

        return (((is_dynamic(pcr) ? dynamic.at(pcr - drtm_pcr) : everybody) >> locality) & 1) != 0;
    }

    bool core::may_reset(const uint32_t pcr, const uint8_t locality)
    {
        constexpr std::array<uint8_t, 8> from_debug_pcr{0x0F, 0x00, 0x00, 0x00, 0x0C, 0x0C, 0x0C, 0x0F};
        return pcr >= debug_pcr && ((from_debug_pcr.at(pcr - debug_pcr) >> locality) & 1) != 0;
    }

    pcr_selections core::existing(const pcr_selections& wanted) const
    {
        auto selections = wanted;

        for (auto& selection : selections)
        {
            selection.pcrs &= this->kept.allocation.at(bank_of(selection.hash));
        }

        return selections;
    }

    bytes core::digest_of(const pcr_selections& selections, const uint16_t algorithm) const
    {
        hash_state state{algorithm};

        for (const auto& selection : selections)
        {
            for (uint32_t pcr = 0; pcr < pcr_count; ++pcr)
            {
                if (((selection.pcrs >> pcr) & 1) != 0)
                {
                    state.update(this->pcr_value(bank_of(selection.hash), pcr));
                }
            }
        }

        return state.finish();
    }

    void core::start_pcrs(const startup_kind kind)
    {
        constexpr uint32_t first_unsaved = debug_pcr;

        for (size_t bank = 0; bank < pcr_banks; ++bank)
        {
            for (uint32_t pcr = 0; pcr < pcr_count; ++pcr)
            {
                const auto is_saved = kind == startup_kind::resume && pcr < first_unsaved;
                const auto was_measured = pcr == 0 && kind != startup_kind::resume && this->now.measured_before_startup;

                if (is_saved || was_measured)
                {
                    continue;
                }

                const uint8_t fill = is_dynamic(pcr) ? 0xFF : 0;
                this->set_pcr(bank, pcr, fill, pcr == 0 ? this->cleared_at_restart.origin : fill);
            }
        }
    }

    void core::start_event()
    {
        auto& states = this->now.dynamic_event.emplace();

        std::ranges::transform(hash_algorithms, std::back_inserter(states), [](const uint16_t algorithm) {
            return hash_state{algorithm};
        });
    }

    void core::add_to_event(const view data)
    {
        if (this->now.dynamic_event)
        {
            std::ranges::for_each(*this->now.dynamic_event, [data](hash_state& state) { state.update(data); });
        }
    }

    void core::end_event()
    {
        if (!this->now.dynamic_event)
        {
            return;
        }

        auto states = std::move(*this->now.dynamic_event);

        this->now.dynamic_event.reset();

        // In front of TPM2_Startup it is the start of the machine that is measured, into the first PCR, which says so
        // by where it begins (part 1, "H-CRTM before TPM2_Startup() and TPM2_Startup() without H-CRTM").
        const auto started = this->now.started;
        const uint32_t pcr = started ? drtm_pcr : 0;

        for (size_t bank = 0; bank < pcr_banks; ++bank)
        {
            for (auto reset = drtm_pcr; started && is_dynamic(reset); ++reset)
            {
                this->set_pcr(bank, reset, 0, 0);
            }

            if (!started)
            {
                this->set_pcr(bank, 0, 0, measured_start);
            }

            this->extend_pcr(bank, pcr, states[bank].finish());
        }

        this->now.measured_before_startup = this->now.measured_before_startup || !started;
        this->cleared_at_reset.restart_count += started ? 1 : 0;
    }

    // --[ NV indexes ]------------------------------------------------------------------------------------------------

    bool core::has_index(const uint32_t handle) const
    {
        return this->kept.indexes.contains(handle);
    }

    const nv_index& core::index(const uint32_t handle) const
    {
        const auto orderly = this->now.orderly_indexes.find(handle);
        return orderly != this->now.orderly_indexes.end() ? orderly->second : this->kept.indexes.at(handle);
    }

    nv_index& core::index(const uint32_t handle)
    {
        return const_cast<nv_index&>(std::as_const(*this).index(handle));
    }

    void core::remove_index(const uint32_t handle)
    {
        const auto& removed = this->index(handle);

        if (removed.area.type() == nva::counter && removed.area.has(nva::written))
        {
            this->kept.highest_counter = std::max(this->kept.highest_counter, number_in(removed));
        }

        this->now.orderly_indexes.erase(handle);
        this->kept.indexes.erase(handle);
    }

    size_t core::nv_memory_used() const
    {
        size_t used{};

        for (const auto& index : this->kept.indexes | std::views::values)
        {
            used += index.area.marshalled().size() + index.authorization.size() + index.data.size();
        }

        for (const auto& [handle, object] : this->kept.objects)
        {
            used += sizeof(handle) + object.area.marshalled().size()
                + object.sensitive.value_or(sensitive_area{}).marshalled().size();
        }

        return used;
    }

    void core::start_indexes(const startup_kind kind)
    {
        const auto was_orderly = this->kept.shutdown != orderly_state::none;

        this->now.orderly_indexes.clear();

        for (auto& [handle, index] : this->kept.indexes)
        {
            const auto counts = index.area.type() == nva::counter && index.area.has(nva::orderly | nva::written);

            if (counts && !was_orderly)
            {
                // What the counter had come to is not known, but that it was less than this.
                index.data = numbers(number_in(index) | (orderly_counter_interval - 1));
            }

            if (kind != startup_kind::resume)
            {
                index.area.attributes = attributes_after_start(index.area.attributes, kind);
            }

            if (index.area.has(nva::orderly))
            {
                this->now.orderly_indexes.emplace(handle, index);
            }
        }
    }

    void core::keep_orderly_indexes()
    {
        for (const auto& [handle, index] : this->now.orderly_indexes)
        {
            this->kept.indexes[handle] = index;
        }
    }

    uint64_t core::number_in(const nv_index& index)
    {
        return is_number(index) && index.data.size() == sizeof(uint64_t) ? reader{index.data}.get<uint64_t>() : 0;
    }

    // --[ Sessions ]--------------------------------------------------------------------------------------------------

    session& core::find_session(const uint32_t handle)
    {
        return this->now.sessions.at(handle & handle::index_mask);
    }

    const session& core::find_session(const uint32_t handle) const
    {
        return this->now.sessions.at(handle & handle::index_mask);
    }

    bool core::is_session_loaded(const uint32_t handle) const
    {
        return this->now.sessions.contains(handle & handle::index_mask);
    }

    void core::end_session(const uint32_t handle)
    {
        const auto number = handle & handle::index_mask;
        this->now.sessions.erase(number);
        this->cleared_at_reset.saved_sessions.erase(number);

        if (this->now.exclusive_audit == number)
        {
            this->now.exclusive_audit.reset();
        }
    }

    void core::restart_policy(session& policy) const
    {
        policy = {
            .policy = true,
            .trial = policy.trial,
            .hash = policy.hash,
            .symmetric = policy.symmetric,
            .key = std::move(policy.key),
            .nonce = std::move(policy.nonce),
            .protected_binding = policy.protected_binding,
            .bound_to_lockout = policy.bound_to_lockout,
            .digest = bytes(digest_size(policy.hash)),
            .started = this->now.time,
            .epoch = this->now.epoch,
        };
    }

    bool core::is_gap_exhausted() const
    {
        const auto& state = this->cleared_at_reset;

        const auto oldest = std::ranges::min_element(state.saved_sessions, {}, [](const auto& entry) {
            return entry.second;
        });

        return oldest != state.saved_sessions.end() && state.session_contexts - oldest->second >= most_context_gap;
    }
}
