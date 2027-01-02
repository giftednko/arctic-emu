#pragma once

#include <type_traits>
#include <utility>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>
#include "analysis_event.hpp"
#include "disassembler.hpp"

namespace sogen
{

    struct mapped_module;
    class module_manager;
    class windows_emulator;
    class analysis_reporter;

    namespace symbols
    {
        class symbol_loader;
    }

    using string_set = std::set<std::string, std::less<>>;

    struct analysis_settings
    {
        bool concise_logging{false};
        bool verbose_logging{false};
        bool silent{false};
        bool buffer_stdout{false};
        bool instruction_summary{false};

        bool skip_syscalls{false};
        bool skip_modules{false};
        bool skip_generic_activity{false};

        bool reproducible{false};
        bool stealth{false};
        bool secure_platform{false};
        bool spoof_gpu_features{false};
        bool elevated{false};
        bool log_first_section_execution{false};
        bool watch_rdtsc{false};

        string_set modules{};
        string_set ignored_functions{};
    };

    struct accessed_import
    {
        uint64_t address{};
        execution_context access_context{};
        uint64_t access_inst_count{};
        std::string import_name{};
        std::string import_module{};
    };

    // Watching a few megabytes through a working phase yields millions of accesses, hence the
    // aggregation per accessing instruction. reads and writes stay exact whatever the limits cut:
    // what is left out is reported as omitted, untracked or capped.
    struct memory_watch_site
    {
        uint64_t rip{};
        std::string rip_module{};
        uint64_t count{};
        uint64_t reported{};
        uint64_t min_address{};
        uint64_t max_address{};
        std::set<uint64_t> pages{};
    };

    struct memory_watch_range
    {
        std::string name{};
        uint64_t base{};
        uint64_t size{};
        bool watch_reads{false};
        bool watch_writes{false};

        uint64_t reads{};
        uint64_t writes{};
        uint64_t reported_reads{};
        uint64_t reported_writes{};
        uint64_t untracked_read_events{};
        uint64_t untracked_write_events{};
        bool pages_capped{false};
        std::map<uint64_t, memory_watch_site> read_sites{};
        std::map<uint64_t, memory_watch_site> write_sites{};
    };

    struct memory_watch_state
    {
        uint64_t event_limit{};
        uint64_t site_limit{};
        uint64_t page_limit{};
        uint64_t page_entries{};
        std::vector<memory_watch_range> ranges{};
    };

    struct analysis_context
    {
        const analysis_settings* settings{};
        windows_emulator* win_emu{};
        symbols::symbol_loader* symbols{};
        bool has_report_output{};
        std::vector<analysis_reporter*> reporters{};

        std::string output{};
        bool has_reached_main{false};

        disassembler d{};
        std::unordered_map<uint32_t, uint64_t> instructions{};
        std::vector<accessed_import> accessed_imports{};
        std::set<uint64_t> rdtsc_cache{};
        std::set<uint64_t> rdtscp_cache{};
        std::set<std::pair<uint64_t, uint32_t>> cpuid_cache{};
        uint64_t traced_call_count{};
        std::optional<uint64_t> auto_break_before_call{};
        std::optional<uint64_t> syscall_to_resume_after_break{};
        memory_watch_state* memory_watch{};

        mutable std::pair<uint64_t, uint64_t> mapping_violation{0, 0};
        mutable uint64_t next_event_sequence{1};

        event_header make_event_header() const;
        execution_context make_execution_context() const;
        void emit_event(const analysis_event& event) const;

        template <typename Event, typename Initializer>
        void emit_observation(Initializer&& initialize) const
        {
            this->emit_observation<Event>(this->make_execution_context(), std::forward<Initializer>(initialize));
        }

        template <typename Event, typename Initializer>
        void emit_observation(execution_context context, Initializer&& initialize) const
        {
            static_assert(std::is_base_of_v<observation_event, Event>);

            analysis_event wrapped{std::in_place_type<Event>};
            auto& event = std::get<Event>(wrapped);

            initialize(event);
            event.header = this->make_event_header();
            event.execution = std::move(context);
            this->emit_event(wrapped);
        }

        template <typename Event>
        void emit_observation() const
        {
            this->emit_observation<Event>([](Event&) {});
        }

        template <typename Event>
        void emit_observation(execution_context context) const
        {
            this->emit_observation<Event>(std::move(context), [](Event&) {});
        }

        template <typename Event, typename Initializer>
        void emit_summary(Initializer&& initialize) const
        {
            static_assert(std::is_base_of_v<summary_event, Event>);

            analysis_event wrapped{std::in_place_type<Event>};
            auto& event = std::get<Event>(wrapped);

            initialize(event);
            event.header = this->make_event_header();
            this->emit_event(wrapped);
        }

        template <typename Event>
        void emit_summary() const
        {
            this->emit_summary<Event>([](Event&) {});
        }
    };

    void register_analysis_callbacks(analysis_context& c);

    std::optional<mapped_module*> get_module_if_interesting(
        module_manager& manager,
        const string_set& modules,
        uint64_t address
    );

} // namespace sogen
