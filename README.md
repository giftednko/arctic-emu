<p align="center">
  <img src="docs/logo.svg" alt="Arctic Emu" width="128" height="128">
</p>

<h1 align="center">Arctic Emu</h1>

<p align="center">
  <b>Run Windows programs, kernel drivers and UEFI boot programs in an emulator, and see everything they do.</b>
</p>

<p align="center">
  <a href="https://github.com/giftednko/arctic-emu/releases/latest">Download</a> &nbsp;·&nbsp;
  <a href="#try-it-in-a-minute">Try it in a minute</a> &nbsp;·&nbsp;
  <a href="docs/windows-11-boot-chain.md">How Windows 11 boots on it</a> &nbsp;·&nbsp;
  <a href="docs/uefi-firmware.md">UEFI</a> &nbsp;·&nbsp;
  <a href="docs/kernel-drivers.md">Drivers</a> &nbsp;·&nbsp;
  <a href="docs/stealth.md">Stealth</a>
</p>

<p align="center">
  <img src="docs/windows-11-boot.gif" alt="Windows 11 starting on Arctic's emulated PC: the logo, the services, the desktop with its taskbar, and the Start menu after the Windows key was pressed" width="768">
  <br>
  <em>Windows 11 starts on Arctic's emulated PC, up to the Start menu. No hardware virtualization: the boot manager, Windows' own hypervisor, the kernel and the desktop all run on a software CPU. The pictures are the machine's display, taken every billion instructions; stretches without a change are cut, and the account's name is covered.</em>
</p>

Arctic - Arctic Emu in full - is made for reverse engineering and malware analysis. Give it

- **a program** (`.exe`): it runs on the real system DLLs, without a real Windows under it, and every instruction, memory access, system call and API call can be hooked;
- **a kernel driver** (`.sys`): it runs in ring 0 next to the program that talks to it, and finds the kernel's structures where Windows has them;
- **a boot program** (`.efi`): a loader or a bootkit runs in an emulated UEFI firmware, which lists what it did to the firmware and to other images;
- **a whole disk** (`.iso`, `.vhdx`, `.vmdk`, `.qcow2` ...): the emulated PC starts from it.

It also runs Linux and, at an early stage, [macOS](#macos-programs-rudimentary) programs.

Arctic is based on [Sogen](https://github.com/momo5502/sogen) by momo5502 and the Sogen contributors, and carries the custom Sogen build of [lauralex](https://github.com/lauralex). See [Credits and License](#credits-and-license).

## Try it in a minute

This one needs no set-up and no Windows files. Take the zip from the [latest release](https://github.com/giftednko/arctic-emu/releases/latest) (Windows x64, with the Visual C++ Redistributable 2015-2022), unpack it, and run this in its folder:

```
arctic.exe -s samples\efi-hook-sample.efi
```

The sample does, harmlessly, what a bootkit does to take hold of the next stage of a boot, and Arctic lists it:

```
What it did to the firmware and to other images:
  efi-hook-sample.efi+0x1080 replaced BootServices.LoadImage: it leads to efi-hook-sample.efi+0x1010 now
  efi-hook-sample.efi+0x1112 loaded the image efi-test-child.efi at 0x1fe5e000
  efi-hook-sample.efi+0x11b9 wrote 16 bytes into efi-test-child.efi+0x100e (.text)
  efi-hook-sample.efi+0x127d allocated 0x40 bytes of RuntimeServicesCode at 0x1fe22000, which outlive the boot services
  ...
  efi-hook-sample.efi+0x12d8 replaced BootServices.ExitBootServices: it leads to efi-hook-sample.efi+0x1000 now
```

For Windows programs and drivers Arctic needs an emulation root, which a script makes from your own Windows: see [Quick Start](#quick-start-windows--visual-studio) and the `README.txt` in the zip.

<p align="center">
  <img src="docs/demo.gif" alt="Arctic running a boot program in its emulated UEFI firmware, then a kernel driver with the program that talks to it, then the detection checks under --stealth" width="838">
  <br>
  <em>A boot program, a kernel driver with the program that talks to it, and the detection checks under <code>--stealth</code>.</em>
</p>

## What Arctic adds to Sogen

Arctic follows Sogen's `main` branch (last merged at `764754d60`, 2 January 2027) and keeps everything Sogen does. On top of it:

- **Windows kernel drivers.** A `.sys` driver is loaded next to the program that talks to it and runs on the CPU in ring 0, in the kernel half of the address space. The exports of `ntoskrnl.exe` and `hal.dll` are implemented in C++, and the kernel's image, page tables, objects, handle tables, threads and file objects are where a driver looks for them. Requests reach the driver as IRPs. ([docs/kernel-drivers.md](docs/kernel-drivers.md))
- **An emulated UEFI firmware.** `arctic.exe boot.efi` runs EFI applications, drivers, boot loaders and bootkits, and lists what they did to the firmware - services replaced, images patched, sectors written -, whichever way they did it. ([docs/uefi-firmware.md](docs/uefi-firmware.md))
  - *A PC around it:* ACPI tables, interrupt controllers, timers, PCI, SATA disks, a CD drive, a display, a keyboard and a mouse, a serial port, and with `--tpm` a TPM 2.0 that the start is measured into. `--window` shows the display in a window, with the host's keyboard and mouse for the machine's.
  - *Windows 11* starts from a directory served as a disk, comes up to its desktop - in some six minutes on a fast PC - and is used there: the pointer follows the mouse, the Windows key opens the Start menu, a command prompt takes what is typed.
  - *Linux* starts from its ISO file (`arctic.exe linux.iso`) and comes up to its graphical installer. Virtual machines' disks work the same way: VHD, VHDX, VMDK, VDI and QCOW2.
  - *A network* that Arctic plays itself (`--network-card`): EFI programs open connections, look up names and fetch pages there, and the machine starts from it by PXE or HTTP.
  - *Secure boot* with keys of your own (`--secure-boot-keys`), restarts (`--restarts`), and saved machines (`--save-state-at`).
- **Processor virtualization.** The emulated processor has VMX (Intel) or SVM (AMD), so a hypervisor - Windows' own, or a driver that is one - runs its guest.
- **A processor that calculates and faults as a real one does.** The numbers and the exceptions of SSE and of the x87 unit, operands at the end of a page or at an unaligned address, bits that a register does not have, the breakpoints and the steps of a debugger: what the engine does with them was compared with a real processor, for the x87 unit in two million calculations. ([docs/uefi-firmware.md](docs/uefi-firmware.md#when-an-instruction-faults))
- **A kernel that leaves what Windows leaves.** The frame of an exception or an APC on the program's stack, and the registers behind a system call, in a callback and at the start of a thread: what Windows 11 does with them was read in its kernel and measured on a PC. ([docs/stealth.md](docs/stealth.md))
- **One machine, described the same everywhere.** Processor model, firmware tables, disk, volumes, network adapter and registry belong to one PC, and the program runs in ring 3 as it does on Windows. `--stealth` adds a clock that follows the executed instructions and the processes of a running desktop; `--secure-platform` adds secure boot, a TPM 2.0 and HVCI. ([docs/stealth.md](docs/stealth.md))
- **The fonts of the system.** A program lists the fonts that are there, gets for a name the one that Windows gives, and is told the same sizes, widths and character sets of it. The rules were measured on Windows 11: [docs/fonts.md](docs/fonts.md) has them, and what is still missing.
- **Recorded inputs**, from lauralex's build: registry, network, SSPI, CNG, activation contexts, file-system snapshots and tokens captured on a real machine and replayed.

Instead of reimplementing thousands of OS APIs, Arctic emulates binaries at CPU and syscall level and runs the **real system DLLs**, so behavior closely matches the real OS.

Instructions, memory accesses, syscalls and API calls can be hooked, inspected or rewritten (the available hooks depend on the backend), runs can be made reproducible, and emulator state can be snapshotted and restored. Arctic is written in C++ and runs on the [CPU backend](#backends) that fits your use case, from full software emulation to hardware virtualization.

Built in C++ and powered by the CPU backend of your choice:

- [Unicorn Engine](https://github.com/unicorn-engine/unicorn)
- [icicle-emu](https://github.com/icicle-emu/icicle-emu)
- [Hyper-V (WHP)](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/hypervisor-platform)
- [KVM](https://www.kernel.org/doc/html/latest/virt/kvm/api.html)
- [FEX](https://fex-emu.com)

## Key Features

- **Real system DLLs**: runs the actual ntdll, kernel32 and user32, not reimplemented stubs
- **Hook and rewrite**: intercept and change memory, instructions, syscalls and API calls
- **Faithful Windows internals**: PE loading (relocations, TLS), Windows memory types, SEH, threading, the registry, filesystem and networking
- **Kernel drivers**: load `.sys` drivers and talk to their devices through `CreateFile`, `DeviceIoControl`, `ReadFile` and `WriteFile`; they run in ring 0, in the kernel half of the address space, and find the kernel's structures where Windows has them ([docs/kernel-drivers.md](docs/kernel-drivers.md))
- **Hard to detect**: the program runs in ring 3 on a machine that exists - one processor model, one board, one disk, one network adapter, described the same everywhere it is asked; `--stealth` adds a virtual clock and a populated system ([docs/stealth.md](docs/stealth.md))
- **Snapshot & restore**: full state serialization, fast in-memory snapshots and minidump loading
- **Runs everywhere**: Windows, Linux, macOS, Android, iOS and the browser, on x86-64 and arm64
- **Reproducible**: `--reproducible` stubs clocks and other sources of nondeterminism where the backend supports it
- **Multiple backends**: choose between isolation, speed and analysis depth per use case, see [Backends](#backends)

## Debugging

Debug with the tools you already know, like IDA Pro or GDB, over the GDB protocol. The debugger is part of the emulator and is not attached to the program, so checks for an attached debugger do not find it.

## GUI Apps and Games

Native GUI apps run, with working windows, dialogs and controls. GPU paravirtualization enables 3D acceleration on your real GPU, while the Hyper-V backend runs the code natively on your CPU. Direct3D 8/9/10/11 titles run through [DXVK](https://github.com/doitsujin/dxvk), which translates Direct3D to Vulkan on top of the GPU bridge.

## Backends

Each backend trades off three properties:

- **Security**: whether guest memory is isolated from the Arctic host process.
- **Speed**: how guest code is executed.
- **Analysis**: suitability for fine-grained instrumentation that the guest cannot observe. Hook availability alone does not imply transparency: hypervisor backends rely on traps and page protection that the guest can notice.

| Backend | Description | Security | Speed | Analysis |
| --- | --- | --- | --- | --- |
| [Unicorn](https://github.com/unicorn-engine/unicorn) | CPU emulator built on QEMU's code translation. Available on all platforms except Windows ARM64. | 🟢 Software-isolated | 🔴 Emulated | 🟢 Fine-grained hooks |
| [icicle](https://github.com/icicle-emu/icicle-emu) | Rust CPU emulator with a JIT, designed for fuzzing. Available on all platforms in Rust-enabled builds. | 🟢 Software-isolated | 🔴 JIT-emulated | 🟢 Fine-grained hooks |
| [WHP](https://learn.microsoft.com/en-us/virtualization/api/hypervisor-platform/hypervisor-platform) (Hyper-V) | Windows Hypervisor Platform: runs guest code in a Hyper-V partition. Available on Windows. | 🟢 Hardware-isolated | 🟢 Native | 🔴 Selective hooks |
| [KVM](docs/kvm-backend.md) | Linux kernel hypervisor: runs guest code in a virtual machine. Available on x86-64 Linux. | 🟢 Hardware-isolated | 🟢 Native | 🔴 Syscall and CPU traps |
| [Hypervisor.framework](docs/hvf-backend.md) | Apple's hypervisor API: runs guest code in a virtual machine. Available on macOS. | 🟢 Hardware-isolated for native guests | 🟢 Native | 🔴 Selective execution hooks |
| [Umi](docs/umi-backend.md) | Same-ISA binary translator: runs guest code natively inside the Arctic process. Available on x86-64 Windows and Linux in Rust-enabled builds. | 🔴 Shared address space | 🟢 Translated native code | 🟡 Execution and CPU hooks; more planned |
| [FEX](docs/fex-backend.md) | Binary translator from x86 and x86-64 to ARM64, inside the Arctic process. Available on Apple Silicon and Android. | 🔴 Shared address space | 🟢 JIT-translated | 🟡 Execution and CPU hooks |
| [seccomp](docs/seccomp-backend.md) | Runs ARM64 guest code directly in the Arctic process and traps syscalls with seccomp. Available on ARM64 Linux and Android. | 🔴 Shared address space | 🟢 Native | 🟡 Execution hooks |

🟢 well suited · 🟡 limited · 🔴 not suited

In short: use Unicorn or icicle for detailed analysis, WHP, KVM or Hypervisor.framework for hardware-isolated execution at native speed, and Umi, FEX or seccomp when speed matters and sharing the host address space is acceptable. Heavy instrumentation, such as a hook on every instruction, slows down any backend.

Select a backend with `--backend <name>` in the analyzer or `backend=` in the Python bindings. Backends that share the host address space are not a sandbox: use an isolated backend for code you do not trust. The backend docs in [docs](docs) list the exact hook support and limitations of each one.  

## Python Bindings

The Python module is called `arctic`. Install the wheel that comes with an Arctic package:

```bash
pip install --no-deps arctic-<version>-cp313-cp313-win_amd64.whl
```

Or build it from a checkout with `pip install .`, which needs the same C++ toolchain as the emulator. In a CMake build, the `sogen` target writes the module next to the other artifacts.

Python bindings require an emulation root. The ready-made root that Sogen publishes works with Arctic: download it [here](https://sogen.dev/root.zip), or create your own by following Sogen's [wiki](https://github.com/momo5502/sogen/wiki/Run-The-Emulator#emulation-root-environment).

Example:

```python
import arctic

emu = arctic.windows.create_application("c:/test-sample.exe", emulation_root="./root")


def on_module_load(module):
    if module.name.lower() == "test-sample.exe":
        emu.hooks.memory_execution_at(module.entry_point, lambda address: print(f"hit entry point: 0x{address:x}"))

emu.callbacks.on_module_load = on_module_load
emu.start()
print(emu.process.exit_status)
```

See `docs/python/README.md` for the API and `examples/python/README.md` for setup details and larger examples.

## Quick Start (Windows + Visual Studio)

A packaged build for Windows x64, with the samples and the commands to try them, is on the [releases page](https://github.com/giftednko/arctic-emu/releases). To build it yourself:

1\. Check out the code:

```bash
git -c core.autocrlf=false clone -c core.autocrlf=false --recurse-submodules https://github.com/giftednko/arctic-emu.git
```

2\. Run the following command in an x64 Development Command Prompt in the cloned directory:

```bash
cmake --preset=vs2022
```

3\. Build the solution that was generated at `build/vs2022/arctic.sln`

4\. Get an emulation root: download Sogen's [ready-made root](https://sogen.dev/root.zip), or create a registry dump by running [grab-registry.bat](src/tools/emulation-root/grab-registry.bat) as administrator and place it in the artifacts folder next to `arctic.exe`

5\. Run a program:

```bash
arctic.exe -e C:\path\to\root C:\example.exe
```

By default, the guest has no access to the host network. Guest sockets use an in-process loopback, DNS queries resolve to no addresses, and the Steam bridge is disabled. To give the guest access to the host network, add `--network live`:

```bash
arctic.exe --network live C:\example.exe
```

The guest file system is read-only by default, and guest writes fail with `STATUS_ACCESS_DENIED`. Use
`--root-mode rw` to let the guest change the emulation root, or the host drives when no root is set. Use
`--mount HOST:GUEST[:MODE]` to add a host file or directory at a guest path, for example
`--mount .\out:C:\out:rw`. See [docs/filesystem.md](docs/filesystem.md) for the details of mounts and modes.

Kernel drivers can be loaded next to the program that uses them, with `--driver FILE.sys`, or by the program itself through
`NtLoadDriver`, and unloaded with `NtUnloadDriver`. The kernel is emulated at a high level, after the model of
Speakeasy. Drivers written for the Kernel-Mode Driver Framework run on the framework of the emulation root. See
[docs/kernel-drivers.md](docs/kernel-drivers.md) for what is supported.

`--elevated` runs the program with an elevated administrator token.

`--stealth` hides the emulation from the program: time follows the executed instructions, CPUID shows no hypervisor,
and the usual system processes and kernel modules are listed. See [docs/stealth.md](docs/stealth.md) for what a
program can and cannot tell, and for the detection sample that measures it.

Windows ARM64 executables run the same way, from an emulation root created with [create-root.bat](src/tools/emulation-root/create-root.bat) on a Windows ARM64 machine. They run on WHP on Windows ARM64, on Hypervisor.framework on Apple Silicon and on Unicorn elsewhere.

`--backend` overrides environment-based selection (see [Backends](#backends)). Outside Windows ARM64, where Unicorn's ARM64 backend is not built, `EMULATOR_UNICORN=1` runs ARM64 guests on Unicorn instead of the hypervisor.

## macOS Programs (Rudimentary)

macOS support is at an early stage. Arctic runs x86-64 macOS command-line programs through the real dyld and the system's dyld shared cache, which is enough for simple tools like `echo`. Most other programs still stop at an unimplemented syscall.

1\. Build an emulation root on a Mac whose system still ships x86-64 slices. The script copies dyld, `/bin/echo` and the x86-64 shared cache:

```bash
src/tools/emulation-root/create-macos-root.sh /tmp/macos-root
```

The macOS license does not allow redistributing the root or running it on non-Apple hardware, so it is not available for download and must stay on the Mac that built it.

2\. Run a program from the root by setting `EMULATOR_MACOS=1`:

```bash
EMULATOR_MACOS=1 build/release/artifacts/arctic --root /tmp/macos-root /tmp/macos-root/bin/echo hello
```

## Where Things Are

| Folder | What is in it |
| --- | --- |
| [src/emulators](src/emulators) | The emulated systems: Windows with its kernel drivers, the UEFI firmware and its machine, Linux, macOS |
| [src/backends](src/backends) | The processors they run on: Unicorn, icicle, WHP, KVM, Hypervisor.framework, Umi, FEX, seccomp |
| [src/core](src/core) | What all of them share: the interface of a processor, the structures of Windows, sockets, files, signatures |
| [src/analyzers](src/analyzers) | The command line, `arctic.exe`, with a part for each system |
| [src/debugging](src/debugging) | The GDB servers, the debugger's protocol, and the symbols of Windows |
| [src/bridges](src/bridges) | The ways out of the emulator to the host's GPU and to Steam |
| [src/bindings](src/bindings) | The Python module and the library of the Android app |
| [src/samples](src/samples) | Programs, drivers and EFI images that run inside the emulator, for the tests |
| [src/tests](src/tests), [src/fuzzing](src/fuzzing) | The tests, in folders by subject, and the fuzzers |
| [src/tools](src/tools) | The scripts that create an emulation root, the code generators, and the formatter of the code |
| [app](app), [page](page) | The Android app and the web page |
| [docs](docs), [examples](examples) | How the parts work, and small programs that use them |

`python src/tools/code-format/format_code.py` formats the code: clang-format, and a blank line between the steps of a
function.

## Credits and License

Arctic Emu is a modified version of Sogen and is distributed under the same license, the GNU General Public License
version 2 ([LICENSE](LICENSE)). [NOTICE.md](NOTICE.md) lists who wrote what and what changed.

- Sogen: copyright momo5502 (Maurice Heumann) and the Sogen contributors, https://github.com/momo5502/sogen.
- The custom Sogen build that Arctic started from: copyright 2026 lauralex, https://github.com/lauralex.
- Kernel driver emulation, the UEFI firmware, the port of that build to current Sogen, and Arctic Emu: copyright
  2026 giftednko.
- The kernel driver emulation follows the design of Mandiant's Speakeasy, under the MIT license
  ([src/emulators/windows-emulator/kernel/SPEAKEASY_LICENSE.txt](src/emulators/windows-emulator/kernel/SPEAKEASY_LICENSE.txt)).
- Unicorn and the other libraries in `deps/` keep their own licenses.

The code inside keeps Sogen's internal names (the C++ namespace `sogen`, the `SOGEN_*` CMake options, file names),
so that new Sogen versions can still be merged. `app/` and `page/` are Sogen's Android app and website, kept as they
are. They are not part of the Arctic build and still carry Sogen's name, links and ad units.
