# Hiding the Emulation

A program can try to find out that it does not run on a real Windows machine, and then refuse to run or behave
differently. This page describes how Arctic is measured against such checks, what it does about them, and what a
program can still see.

## The detection sample

`src/samples/detection-sample` is a battery of checks, each of which tells an emulator or a virtual machine from a real
machine in one specific way. Every check prints `PASS` or `FAIL` with what it saw, and the exit code is the number of
failed checks. Without arguments all groups run; with arguments only the named ones do:

| Group | Checks | What it checks |
| --- | --- | --- |
| `cpuid` | 13 | vendor, brand string, the leaves' agreement with one another, hypervisor bit and hypervisor vendor leaf |
| `features` | 32 | every instruction set either runs or raises #UD, in agreement with CPUID and with what Windows publishes |
| `privileged` | 30 | `hlt`, `cli`, `in`, `rdmsr`, `mov` from `cr0` and the rest raise the exception Windows raises in ring 3 |
| `descriptors` | 19 | `sidt`, `sgdt`, `str`, `sldt`, the segment selectors, where the tables are and that they cannot be read |
| `exceptions` | 21 | the code, address and parameters of `ud2`, `int3`, `int 2d`, `icebp`, `int` without a gate, divide errors, the trap flag, access violations, guard pages, and where the context is |
| `syscall` | 7 | direct `syscall`, the registers it leaves, an unknown service number |
| `semantics` | 88 | the results of the vector, string and bit instructions, and the floating point exceptions, against those of a real processor |
| `state` | 10 | MXCSR, the x87 control word, `fnstenv`, RFLAGS, the debug registers |
| `breakpoint` | 1 | a hardware breakpoint set with `SetThreadContext` |
| `memory` | 10 | self-modifying code, write watch (six checks), `KUSER_SHARED_DATA`, `int 2e` |
| `kernel` | 14 | the kernel half from user mode: reads, writes and calls fault, and system calls refuse kernel pointers and the kernel's selectors |
| `time` | 13 | `rdtsc` against `cpuid`, `Sleep` against three clocks, the TSC frequency, uptime, when the process and its thread were created, the processor time of 40 ms of work |
| `threads` | 7 | two busy threads, user APCs, a special one, a waitable timer, ids that Windows hands out, what the system's list says each thread does |
| `processors` | 3 | processor count, an APIC id per processor, `rdtscp` |
| `debugger` | 11 | the PEB, the heap flags, the debug port and object, the kernel debugger, the devices emulators are known by |
| `version` | 1 | the Windows version from three places |
| `processes` | 7 | the process list, the ids of the threads of all processes, the three threads the idle process has for each processor, the parent process, the creation times in the list, the kernel module list, the checksums the kernel tells for its modules |
| `hardware` | 38 | memory and disk size, the disk and its volume, SMBIOS and ACPI tables, the registry's hardware keys, network adapters, the screen, that all of them describe one machine, and what the file system says it can do |

That is 325 checks. On a real Windows 11 machine all of them pass, except that the three with `bare metal` in their
name fail where Windows itself runs under Hyper-V, which is the case on most Windows 11 machines: the machine the
sample was written on passes the other 322.

Run it natively for the reference, then in the emulator:

```bash
detection-sample.exe
arctic.exe -e C:\root --stealth C:\detection-sample.exe
```

With `--stealth` all 325 checks pass. Without it 313 do: the analyzer then announces Hyper-V, runs on the host's clock
- on which the emulated processor's time falls behind - and shows the one process there is. `DetectionSampleTest` in
`windows-emulator-test` runs the groups that have to pass on every build.

The sample is a list of known checks, not a proof. What follows says what is behind the numbers, and the last section
what the sample does not ask.

## What Arctic does

Always, on the Unicorn backend:

- **Privilege levels.** User code runs in ring 3 and the code of drivers in ring 0. Privileged instructions raise
  `STATUS_PRIVILEGED_INSTRUCTION`, and an `int` without a gate for user mode an access violation, as on Windows.
- **The processor is one that exists**: an Intel Pentium Gold G5400. CPUID, the features Windows publishes in the
  shared page, the processor's registry key and SMBIOS all name it, and the instructions do what its CPUID says:
  what it lacks raises #UD, and what it has gives the results of the real instruction. Each logical processor has its
  own APIC id, and thread affinity works.
- **The processor's exceptions arrive as Windows delivers them**: a quotient overflow is `STATUS_INTEGER_OVERFLOW`,
  `int 2c` an assertion failure, `icebp` a single step, a non-canonical address an access violation without an
  address, and an address in the kernel half an access violation at that address. `int 2e` is the legacy system call.
  The flags a handler finds have the resume flag for a fault and not for a trap. An exception in 32-bit code that a
  64-bit program has gone to arrives as there. One that finds no room on the stack is a stack overflow for the
  program, and one whose stack is not there ends the program with the status of the exception.
- **What the kernel puts on a program's stack lies where Windows puts it.** Below the stack of an exception come the
  state the processor has beyond SSE, the machine frame, the exception record, the `CONTEXT_EX` and the context, and
  an APC has a frame of the same kind. The fields that the kernel does not fill keep what the program had there. A
  special user APC interrupts the program at the next return from the kernel, in front of all others.
- **The kernel leaves nothing of its own in the registers.** Behind a system call the volatile registers have the
  values Windows gives them, also when the call is refused, has to wait or has callbacks of a driver in it. A callback
  of the kernel's into the program and a new thread begin with the registers they have on Windows, and an
  instrumentation callback is entered at the same places.
- **A program can debug itself.** A hardware breakpoint on data is a single step behind the instruction that has
  touched it, with its bit in `Dr6`, and each thread has the breakpoints of its own context. A step over a system call
  ends right behind it, also when the call has to wait, and `NtContinue` with the trap flag goes on by one instruction.
- **The kernel half of the address space is there**, for ring 0 only. The descriptor tables, the kernel's image, the
  drivers, their pool and the kernel stacks are at kernel addresses of the kind a Windows 11 machine has. From ring 3
  they fault like kernel memory, and a system call that is handed a kernel pointer fails as on Windows.
- **The machine has an identity** (`hardware_profile.hpp`): an ASUS PRIME B360M-A with an AMI firmware, a Seagate
  ST1000DM010 with a GPT layout, the board's Realtek network adapter and 48 GB of memory. The firmware tables
  (SMBIOS, ACPI), the storage and volume requests on `\\.\PhysicalDrive0` and `\\.\C:`, the registry's hardware keys
  and device tree, the network store and the kernel's files on disk all describe that one machine. Serial numbers,
  the system UUID and the network address come from `emulator_settings::machine_seed`; without one the emulation root
  keeps a seed in `machine.seed`, so that a root is the same machine every time.
- **Write watch** (`MEM_WRITE_WATCH`, `GetWriteWatch`, `ResetWriteWatch`) reports the pages Windows reports: a page
  counts from its first access of any kind, after a reset from its next write, and what a system call writes for the
  program counts like what the program writes.
- An unknown system service returns `STATUS_INVALID_SYSTEM_SERVICE`. The service numbers of the emulated kernel's own
  stubs only work from those stubs.
- `sidt` and `str` answer as on Windows, threads start with the x87 control word `0x027F`, `Dr7` reads as zero while
  no breakpoint is armed, and `KUSER_SHARED_DATA` is read-only private memory.

With `--stealth` (analyzer), in addition:

- **Time follows the executed instructions**, at the pace of a 3.7 GHz processor, with a machine that has been up for
  a few hours. `rdtsc`, `QueryPerformanceCounter`, `GetTickCount64`, the system time and the shared page all read the
  same clock, and a wait advances it by the time waited. The emulation's speed therefore does not show: code between
  two `rdtsc` takes as many "cycles" as it has instructions. This is the execution clock of lauralex's build
  (`emulator_settings::clock_profile`), which needs instruction precision.
- **The process has a life.** It was created at the moment its emulation began, and `GetProcessTimes`, the process
  list and the kernel's process object say the same time; the other processes of the list were created after the
  machine started, in their order, and a thread when it was. The processor time of the process and of each thread is
  the time its instructions took, in whole ticks of the clock interrupt as Windows accounts it.
- **The emulator's own things have no names of their own.** The bridges that carry the graphics and Steam calls of
  a guest's shim to the host are not `\\.\SogenGpu` and `\\.\SogenSteam` any more: each is found under a GUID that the
  shim and the emulator make from the `MachineGuid` of the installation (`bridge_device_name.hpp`), another one on
  every machine. The endpoint of the network store interface has a name of the kind the RPC runtime makes up
  (`LRPC-` and eighteen digits). The system volume answers with the features of an NTFS volume of Windows 11.
- **CPUID shows no hypervisor.** Without `--stealth` the analyzer announces Hyper-V, as a Windows 11 machine with
  virtualization-based security does.
- **The platform can have the security Windows 11 asks for** (`--secure-platform`): secure boot, a TPM 2.0, and
  virtualization-based security with memory integrity. The machine then runs under Microsoft's hypervisor, as such a
  machine does, also with `--stealth` - the three checks for bare metal fail on it as they do on most Windows 11
  machines. [kernel-drivers.md](kernel-drivers.md) says what answers and what does not.
- **The system is populated** (`emulator_settings::populated_system`): the process list has the usual system
  processes with `explorer.exe` as the parent of the program, and the kernel module list has about a hundred modules,
  each with the size, the time stamp and the checksum of its file on Windows. The program has a process id and
  thread ids such a system would give it: past those of the listed processes, never one of theirs, and never a
  multiple of 0x400, which the emulator's default process id is and no id of Windows. The threads the other
  processes are listed with have ids of that kind too, no two of them the same and none the id of a process.

From Python, pass `clock_profile=` for the clock. The Unicorn processor never announces a hypervisor on its own.

What a driver sees of the kernel - its structures, its lists, its registers, the routines it calls - is in
[kernel-drivers.md](kernel-drivers.md).

## What a program can still see

None of this is asked by the sample, or it is asked and the answer happens to hold. A program that looks for it finds
it.

In the processor and the system calls:

- **System calls do not check the protection of the memory they are handed.** A call writes its result into a
  read-only buffer where Windows fails with an access violation, and a call that fails after Windows has probed its
  output buffer has not touched the buffer here. Pointers into the kernel half and into unmapped memory are refused.
- A synchronous I/O request that fails still writes the I/O status block and signals the event.
- `FSIN`, `FPTAN`, `FYL2X` and the other functions of the x87 unit always give the nearest number. A real processor
  is one unit in the last place away from it now and then, and which model it is decides where: see "When an
  instruction faults" in [uefi-firmware.md](uefi-firmware.md).
- Only Unicorn has the privilege levels, the processor and the machine. The other backends keep their own model.

In time:

- Timing through anything but the clocks above, for example a second thread that counts while the first one works,
  still reflects how the emulator schedules threads.
- With `--stealth` a system call costs one instruction of time, while on hardware it costs a few hundred cycles.
  Code that expects a burst of system calls to take a measurable time sees none: the `MMIO` test of `test-sample`,
  which expects 1024 yields to take a millisecond, fails for this reason.
- All the processor time of the process is user time: its kernel time stays zero, however many system calls it
  makes. Without `--stealth` the clocks are the host's, and the emulated processor's time falls far behind them.

In the machine:

- The emulation root is the Windows installation the program sees. The root that Sogen publishes was made on a build
  machine: its user is `runneradmin`, and its computer name is that of the build machine. A root made on your own
  machine with `create-root.bat` has your names.
- The network adapters are served to 64-bit programs, and need `dhcpcsvc.dll` and `dhcpcsvc6.dll` in the emulation
  root (`create-root.bat` collects them). `GetAdaptersAddresses` lists no DNS servers.
- There is no monitor in the device tree (`Enum\DISPLAY`), and WMI and SetupAPI do not enumerate devices.
- The disk answers what is asked about it, not reads of its sectors, nor the performance and temperature requests.
  The ACPI namespace is a small one, and the firmware's vendor-specific tables are absent. `ntoskrnl.exe` on disk has
  no version resource and no signature.
- Keys the emulator adds to the registry enumerate after the keys of the hive instead of in order.
- The bridges for graphics and Steam are still there. They have no name a program could guess, but a program that
  knows how the name is made from the `MachineGuid` can open them, on any machine. The endpoint of the network store
  interface has the same name at every start of a machine, where Windows makes a new one at every boot.

In write watch:

- A page the program hands to a system call as input before ever touching it is not brought in by the emulator's
  read, so it does not count as accessed yet.

In the kernel, for a program that brings a driver: see the limitations in [kernel-drivers.md](kernel-drivers.md). The
short version is that the kernel is emulated function by function. The code of `ntoskrnl.exe` is stubs, so a driver
that reads or checksums the kernel's code, or that needs one of the functions that are missing, sees an emulator. A
driver that waits to be handed a device is handed one of the root bus, so a driver for hardware finds that its own bus
and its hardware are not there, as it would on a PC without them.
