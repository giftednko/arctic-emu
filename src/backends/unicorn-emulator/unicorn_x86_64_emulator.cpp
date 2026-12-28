#define UNICORN_EMULATOR_IMPL

#include "unicorn_x86_64_emulator.hpp"
#include "unicorn_emulator.hpp"

#include <x87_tag_word.hpp>

namespace sogen::unicorn
{
    namespace
    {
        static_assert(static_cast<uint32_t>(x86_register::end) == UC_X86_REG_ENDING);

        constexpr auto IA32_FS_BASE_MSR = 0xC0000100;
        constexpr auto IA32_GS_BASE_MSR = 0xC0000101;
        constexpr uint64_t syscall_instruction_size = 2;

        // QEMU keeps the x87 tag word in FSAVE's full form, and a write of it looks only at which registers are empty.
        uint16_t full_x87_tag(const uint16_t abridged_tag)
        {
            uint16_t full{};

            for (int i = 0; i < x87::register_count; ++i)
            {
                if ((abridged_tag & (1u << i)) == 0)
                {
                    full |= static_cast<uint16_t>(x87::full_tag_empty << (i * x87::full_tag_bits));
                }
            }

            return full;
        }

        struct msr_value
        {
            uint64_t id{};
            uint64_t value{};
        };

        uc_x86_insn map_hookable_instruction(const x86_hookable_instructions instruction)
        {
            switch (instruction)
            {
            case x86_hookable_instructions::syscall:
                return UC_X86_INS_SYSCALL;
            case x86_hookable_instructions::cpuid:
                return UC_X86_INS_CPUID;
            case x86_hookable_instructions::rdtsc:
                return UC_X86_INS_RDTSC;
            case x86_hookable_instructions::rdtscp:
                return UC_X86_INS_RDTSCP;
            case x86_hookable_instructions::rdmsr:
                return UC_X86_INS_RDMSR;
            case x86_hookable_instructions::wrmsr:
                return UC_X86_INS_WRMSR;
            case x86_hookable_instructions::hlt:
                return UC_X86_INS_HLT;
            default:
                throw std::runtime_error("Bad instruction for mapping");
            }
        }

        static_assert(software_interrupt_flag == UC_X86_INTR_SOFTWARE);
        static_assert(interrupt_error_shift == UC_X86_INTR_ERROR_SHIFT);
        static_assert(divide_overflow_error == UC_X86_DIVIDE_OVERFLOW);

        class unicorn_x86_64_emulator final : public unicorn_emulator<x86_64_emulator>
        {
          public:
            // The processor model is the one whose features are exactly what the instruction translator implements:
            // no AVX, and with it none of the VEX-coded extensions.
            explicit unicorn_x86_64_emulator(const x86_processor processor)
                : unicorn_emulator(
                      UC_ARCH_X86,
                      UC_MODE_64,
                      processor == x86_processor::amd ? UC_CPU_X86_EPYC_GENOA : UC_CPU_X86_PENTIUM_GOLD_G5400
                  ),
                  make_(processor)
            {
                this->enable_kernel_half();
            }

            bool has_interrupt_line() const override
            {
                return true;
            }

            void set_interrupt_line(const int priority) override
            {
                uce(uc_x86_interrupt_line(*this, priority, &unicorn_x86_64_emulator::acknowledge_interrupt, this));
            }

            void set_interrupt_acknowledge(const std::function<int()>& callback) override
            {
                this->interrupt_acknowledge_ = callback;
            }

            void set_time_stamp_source(const std::function<uint64_t()>& source) override
            {
                this->time_stamp_source_ = source;
                uce(uc_x86_time_stamp(*this, source ? &unicorn_x86_64_emulator::read_time_stamp : nullptr, this));
            }

            std::optional<uint64_t> processor_deadline() override
            {
                bool armed{};
                uint64_t time_stamp{};

                uce(uc_x86_timer_deadline(*this, &armed, &time_stamp));

                return armed ? std::optional{time_stamp} : std::nullopt;
            }

            void raise_non_maskable_interrupt() override
            {
                uce(uc_x86_nmi(*this));
            }

            void deliver_exception() override
            {
                uce(uc_x86_deliver_exception(*this));
            }

            void run_system_call() override
            {
                uce(uc_x86_run_syscall(*this));
            }

            void skip_system_call_trap() override
            {
                uce(uc_x86_skip_syscall_trap(*this));
            }

            void enter_64bit_code(const uint16_t selector) override
            {
                uce(uc_x86_enter_64bit_code(*this, selector));
            }

            std::optional<uint64_t> translate_access(const uint64_t address, const memory_operation operation) override
            {
                uint64_t physical{};
                const auto result = uc_vmem_translate(*this, address, static_cast<uc_prot>(operation), &physical);

                return result == UC_ERR_OK ? std::optional{physical} : std::nullopt;
            }

            bool in_guest_mode() override
            {
                int mode{};
                uce(uc_x86_guest_mode(*this, &mode));

                return mode == UC_X86_GUEST_SVM || mode == UC_X86_GUEST_VMX;
            }

            bool serves_guest() override
            {
                int mode{};
                uce(uc_x86_guest_mode(*this, &mode));

                return mode == UC_X86_GUEST_VMX_HOST;
            }

            void set_physical_memory(const x86_physical_memory& memory) override
            {
                this->physical_memory_ = memory;

                const auto used = static_cast<bool>(this->physical_memory_.read);

                uce(uc_x86_physical_memory(
                    *this,
                    used ? &unicorn_x86_64_emulator::access_physical : nullptr,
                    used ? &unicorn_x86_64_emulator::translate_physical : nullptr,
                    this
                ));
            }

            void set_ports(const x86_ports& ports) override
            {
                this->ports_ = ports;

                if (std::exchange(this->ports_hooked_, true))
                {
                    return;
                }

                function_wrapper<uint32_t, uc_engine*, uint32_t, int> in(
                    [this](uc_engine*, const uint32_t port, const int size) {
                        uint32_t value{};

                        this->run_hook_guarded([&] {
                            if (this->ports_.read)
                            {
                                value = this->ports_.read(static_cast<uint16_t>(port), static_cast<size_t>(size));
                            }
                        });

                        return value;
                    }
                );

                unicorn_hook in_hook{*this};

                uce(uc_hook_add(
                    *this,
                    in_hook.make_reference(),
                    UC_HOOK_INSN,
                    in.get_function(),
                    in.get_user_data(),
                    0,
                    std::numeric_limits<pointer_type>::max(),
                    UC_X86_INS_IN
                ));

                this->add_hook(std::move(in), std::move(in_hook));

                function_wrapper<void, uc_engine*, uint32_t, int, uint32_t> out(
                    [this](uc_engine*, const uint32_t port, const int size, const uint32_t value) {
                        this->run_hook_guarded([&] {
                            if (this->ports_.write)
                            {
                                this->ports_.write(static_cast<uint16_t>(port), static_cast<size_t>(size), value);
                            }
                        });
                    }
                );

                unicorn_hook out_hook{*this};

                uce(uc_hook_add(
                    *this,
                    out_hook.make_reference(),
                    UC_HOOK_INSN,
                    out.get_function(),
                    out.get_user_data(),
                    0,
                    std::numeric_limits<pointer_type>::max(),
                    UC_X86_INS_OUT
                ));

                this->add_hook(std::move(out), std::move(out_hook));
            }

            void select_processor(const uint32_t index) override
            {
                if (index == this->processor_)
                {
                    return;
                }

                size_t size{};
                uce(uc_x86_processor_state(*this, nullptr, nullptr, &size));

                if (this->processor_states_.size() <= std::max(index, this->processor_))
                {
                    this->processor_states_.resize(std::max(index, this->processor_) + size_t{1});
                }

                auto& leaving = this->processor_states_[this->processor_];
                auto& entering = this->processor_states_[index];

                leaving.resize(size);
                entering.resize(size);
                uce(uc_x86_processor_state(*this, leaving.data(), entering.data(), &size));
                this->processor_ = index;
            }

            std::optional<x86_processor> processor_make() const override
            {
                return this->make_;
            }

            std::vector<std::byte> save_processor() const override
            {
                size_t size{};
                uce(uc_x86_save_state(*this, nullptr, &size));

                std::vector<std::byte> state(size);
                uce(uc_x86_save_state(*this, state.data(), &size));

                return state;
            }

            bool restore_processor(const std::span<const std::byte> state) override
            {
                this->forget_run();

                // The state has the interrupt line, but not who acknowledges the interrupt that waits at it.
                this->set_interrupt_line(-1);

                const auto result = uc_x86_load_state(*this, state.data(), state.size());

                if (result != UC_ERR_ARG)
                {
                    uce(result);
                }

                return result == UC_ERR_OK;
            }

            void forget_translations() override
            {
                uce(uc_ctl_flush_tlb(static_cast<uc_engine*>(*this)));
            }

            size_t counted_instructions() const override
            {
                size_t instructions{};
                uce(uc_emu_counted(*this, &instructions));

                return instructions;
            }

            bool has_emulated_processor() const override
            {
                return true;
            }

            void write_system_register(const uint32_t id, const uint64_t value) override
            {
                msr_value msr_val{
                    .id = id,
                    .value = value,
                };

                this->write_register(x86_register::msr, &msr_val, sizeof(msr_val));
            }

            void seed_random_instructions(const uint64_t seed) override
            {
                msr_value msr_val{
                    .id = UC_X86_MSR_RDRAND_SEED,
                    .value = seed,
                };

                this->write_register(x86_register::msr, &msr_val, sizeof(msr_val));
            }

            // What RDRAND and RDSEED return next is the processor's and not a thread's, so the registers leave it out.
            void serialize_state(utils::buffer_serializer& buffer, const bool is_snapshot) const override
            {
                unicorn_emulator::serialize_state(buffer, is_snapshot);

                msr_value random_seed{.id = UC_X86_MSR_RDRAND_SEED};
                uce(uc_reg_read(*this, static_cast<int>(x86_register::msr), &random_seed));

                buffer.write(random_seed.value);
            }

            void deserialize_state(utils::buffer_deserializer& buffer, const bool is_snapshot) override
            {
                unicorn_emulator::deserialize_state(buffer, is_snapshot);
                this->seed_random_instructions(buffer.read<uint64_t>());
            }

            size_t read_raw_register(const int reg, void* value, const size_t size) override
            {
                if (reg != static_cast<int>(x86_register::fptag))
                {
                    return unicorn_emulator::read_raw_register(reg, value, size);
                }

                uint16_t full_tag{};
                const auto result_size = unicorn_emulator::read_raw_register(reg, &full_tag, sizeof(full_tag));
                const auto abridged = x87::abridged_tag(full_tag);

                memset(value, 0, size);
                memcpy(value, &abridged, (std::min)(size, sizeof(abridged)));

                return result_size;
            }

            size_t write_raw_register(const int reg, const void* value, const size_t size) override
            {
                if (reg != static_cast<int>(x86_register::fptag))
                {
                    return unicorn_emulator::write_raw_register(reg, value, size);
                }

                uint16_t abridged{};
                memcpy(&abridged, value, (std::min)(size, sizeof(abridged)));

                const auto full_tag = full_x87_tag(abridged);

                return unicorn_emulator::write_raw_register(reg, &full_tag, sizeof(full_tag));
            }

            void load_gdt(const pointer_type address, const uint32_t limit) override
            {
                uc_x86_mmr gdt{};
                gdt.base = address;
                gdt.limit = limit;

                this->write_register(x86_register::gdtr, &gdt, sizeof(gdt));
            }

            void load_idt(const pointer_type address, const uint32_t limit) override
            {
                uc_x86_mmr idt{};
                idt.base = address;
                idt.limit = limit;

                this->write_register(x86_register::idtr, &idt, sizeof(idt));
            }

            void load_task_register(const uint16_t selector, const pointer_type base) override
            {
                // A present, busy 64-bit TSS.
                uc_x86_mmr task{};
                task.selector = selector;
                task.base = base;
                task.limit = 0x67;
                task.flags = 0x8B00;

                this->write_register(x86_register::tr, &task, sizeof(task));
            }

            void set_segment_base(const x86_register base, const pointer_type value) override
            {
                msr_value msr_val{
                    .id = 0,
                    .value = value,
                };

                switch (base)
                {
                case x86_register::fs:
                case x86_register::fs_base:
                    msr_val.id = IA32_FS_BASE_MSR;
                    break;

                case x86_register::gs:
                case x86_register::gs_base:
                    msr_val.id = IA32_GS_BASE_MSR;
                    break;

                default:
                    return;
                }

                this->write_register(x86_register::msr, &msr_val, sizeof(msr_val));
            }

            pointer_type get_segment_base(const x86_register base) override
            {
                msr_value msr_val{};

                switch (base)
                {
                case x86_register::fs:
                case x86_register::fs_base:
                    msr_val.id = IA32_FS_BASE_MSR;
                    break;

                case x86_register::gs:
                case x86_register::gs_base:
                    msr_val.id = IA32_GS_BASE_MSR;
                    break;

                default:
                    return 0;
                }

                size_t result_size = sizeof(msr_value);
                uce(uc_reg_read2(*this, static_cast<int>(x86_register::msr), &msr_val, &result_size));

                return msr_val.value;
            }

            static int acknowledge_interrupt(uc_engine*, void* user_data)
            {
                auto& self = *static_cast<unicorn_x86_64_emulator*>(user_data);
                int vector = -1;

                self.run_hook_guarded([&] {
                    if (self.interrupt_acknowledge_)
                    {
                        vector = self.interrupt_acknowledge_();
                    }
                });

                return vector;
            }

            std::function<int()> interrupt_acknowledge_{};

            static uint64_t read_time_stamp(uc_engine*, void* user_data)
            {
                auto& self = *static_cast<unicorn_x86_64_emulator*>(user_data);
                uint64_t time_stamp{};

                self.run_hook_guarded([&] { time_stamp = self.time_stamp_source_(); });

                return time_stamp;
            }

            std::function<uint64_t()> time_stamp_source_{};

            static void access_physical(
                uc_engine*,
                const uint64_t address,
                void* data,
                const size_t size,
                const bool write,
                void* user_data
            )
            {
                auto& self = *static_cast<unicorn_x86_64_emulator*>(user_data);

                self.run_hook_guarded([&] {
                    if (write)
                    {
                        self.physical_memory_.write(address, data, size);
                    }
                    else
                    {
                        self.physical_memory_.read(address, data, size);
                    }
                });
            }

            // What comes back for a linear address is where the engine has its memory: the kernel half in the upper
            // half of the physical address space (UC_X86_KERNEL_PHYSICAL_MASK).
            static bool translate_physical(
                uc_engine*,
                const uint64_t address,
                const bool to_physical,
                uint64_t* result,
                void* user_data
            )
            {
                auto& self = *static_cast<unicorn_x86_64_emulator*>(user_data);
                std::optional<uint64_t> translated{};

                self.run_hook_guarded([&] {
                    translated = to_physical ? self.physical_memory_.physical_of(address)
                                             : self.physical_memory_.linear_of(address);
                });

                if (!translated)
                {
                    return false;
                }

                *result = to_physical ? *translated : (*translated & UC_X86_KERNEL_PHYSICAL_MASK);

                return true;
            }

            x86_processor make_{};
            x86_physical_memory physical_memory_{};
            x86_ports ports_{};
            bool ports_hooked_{};
            std::vector<std::vector<std::byte>> processor_states_{};
            uint32_t processor_{0};

            bool read_descriptor_table(const int reg, descriptor_table_register& table) override
            {
                const auto which = static_cast<x86_register>(reg);

                if (which != x86_register::gdtr && which != x86_register::idtr && which != x86_register::tr)
                {
                    return false;
                }

                uc_x86_mmr value{};
                this->read_register(which, &value, sizeof(value));

                table.base = value.base;
                table.limit = value.limit;

                return true;
            }

            emulator_hook* hook_instruction(const int instruction_type, instruction_hook_callback callback) override
            {
                unicorn_hook hook{*this};

                const auto inst_type = static_cast<x86_hookable_instructions>(instruction_type);

                if (inst_type == x86_hookable_instructions::invalid)
                {
                    function_wrapper<int, uc_engine*> wrapper([c = std::move(callback), this](uc_engine*) {
                        int skip = 0;

                        this->run_hook_guarded([&] {
                            skip = (c(*this, 0) == instruction_hook_continuation::skip_instruction) ? 1 : 0;
                        });

                        return skip;
                    });

                    uce(uc_hook_add(
                        *this,
                        hook.make_reference(),
                        UC_HOOK_INSN_INVALID,
                        wrapper.get_function(),
                        wrapper.get_user_data(),
                        0,
                        std::numeric_limits<pointer_type>::max()
                    ));

                    return this->add_hook(std::move(wrapper), std::move(hook));
                }

                if (inst_type == x86_hookable_instructions::syscall)
                {
                    function_wrapper<void, uc_engine*> wrapper([c = std::move(callback), this](uc_engine*) {
                        this->run_hook_guarded([&] {
                            const auto continuation = c(*this, 0);

                            if (continuation == instruction_hook_continuation::finalized_instruction_pointer)
                            {
                                this->reg(
                                    x86_register::rip, this->read_instruction_pointer() - syscall_instruction_size
                                );
                            }
                        });
                    });

                    const auto uc_instruction = map_hookable_instruction(inst_type);

                    uce(uc_hook_add(
                        *this,
                        hook.make_reference(),
                        UC_HOOK_INSN,
                        wrapper.get_function(),
                        wrapper.get_user_data(),
                        0,
                        std::numeric_limits<pointer_type>::max(),
                        uc_instruction
                    ));

                    return this->add_hook(std::move(wrapper), std::move(hook));
                }

                // What the translator makes of the result: the instruction runs, it was done by the hook, or (RDMSR and
                // WRMSR) it faults (uc_x86_msr_access).
                function_wrapper<int, uc_engine*> wrapper([c = std::move(callback), this](uc_engine*) {
                    int result = UC_X86_MSR_ACCESS_PROCESSOR;

                    this->run_hook_guarded([&] {
                        switch (c(*this, 0))
                        {
                        case instruction_hook_continuation::skip_instruction:
                            result = UC_X86_MSR_ACCESS_DONE;
                            break;

                        case instruction_hook_continuation::general_protection_fault:
                            result = UC_X86_MSR_ACCESS_FAULT;
                            break;

                        default:
                            break;
                        }
                    });

                    return result;
                });

                const auto uc_instruction = map_hookable_instruction(inst_type);

                uce(uc_hook_add(
                    *this,
                    hook.make_reference(),
                    UC_HOOK_INSN,
                    wrapper.get_function(),
                    wrapper.get_user_data(),
                    0,
                    std::numeric_limits<pointer_type>::max(),
                    uc_instruction
                ));

                return this->add_hook(std::move(wrapper), std::move(hook));
            }

            emulator_hook* hook_interrupt(interrupt_hook_callback callback) override
            {
                function_wrapper<void, uc_engine*, int> wrapper([c = std::move(callback),
                                                                 this](uc_engine*, const int interrupt_type) {
                    this->run_hook_guarded([&] { c(*this, interrupt_type); });
                });

                unicorn_hook hook{*this};

                uce(uc_hook_add(
                    *this,
                    hook.make_reference(),
                    UC_HOOK_INTR,
                    wrapper.get_function(),
                    wrapper.get_user_data(),
                    0,
                    std::numeric_limits<pointer_type>::max()
                ));

                return this->add_hook(std::move(wrapper), std::move(hook));
            }

            std::string get_name() const override
            {
                return "Unicorn Engine";
            }
        };
    }

    std::unique_ptr<x86_64_emulator> create_x86_64_emulator(const x86_processor processor)
    {
        return std::make_unique<unicorn_x86_64_emulator>(processor);
    }
} // namespace sogen::unicorn
