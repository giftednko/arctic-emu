# Booting Windows 11 in an emulated PC, one bug check at a time

*[Arctic Emu](../README.md) is an emulator for Windows programs, Windows kernel drivers and UEFI boot programs, based on [Sogen](https://github.com/momo5502/sogen). This is about its UEFI firmware, and about the boot program that showed what a PC has to be before Windows believes in it: Windows 11's own boot chain.*

![Arctic running a boot program, a kernel driver and its detection checks](demo.gif)

## Why a firmware

A bootkit runs before Windows. It lives by changing the firmware or the boot program that comes after it: it puts a function of its own in the place of `LoadImage` or `ExitBootServices`, writes into the loader it has just loaded, and keeps a piece of memory that outlives the boot services.

Arctic runs such programs in an emulated UEFI firmware. `arctic.exe image.efi` loads the image the way firmware loads a boot option, logs the services it calls, and at the end lists what it did to the firmware and to other images, each with the image and the offset of the code that did it. One of the samples in the release does, harmlessly, what a bootkit does to take hold of the next stage:

```
R:\>arctic.exe -s samples\efi-hook-sample.efi
hook sample
child: patched
hook sample: leaving the boot services

--- The boot program is over ---
It ended with EFI_SUCCESS (0x0)
The display has 1024 by 768 pixels, all of them black
Images:
  efi-hook-sample.efi at 0x1fee9000, 0x9000 bytes
  efi-test-child.efi at 0x1fee5000, 0x4000 bytes
What it did to the firmware and to other images:
  efi-hook-sample.efi+0x1080 replaced BootServices.LoadImage: it leads to efi-hook-sample.efi+0x1010 now
  efi-hook-sample.efi+0x1112 loaded the image efi-test-child.efi at 0x1fee5000
  efi-hook-sample.efi+0x11b9 wrote 16 bytes into efi-test-child.efi+0x100e (.text)
  efi-hook-sample.efi+0x127d allocated 0x40 bytes of RuntimeServicesCode at 0x1fea5000, which outlive the boot services
  efi-hook-sample.efi+0x12ca wrote the variable ArcticHookSample (A7C1E5D3-1234-4B6F-9102-334455667788) (4 bytes)
  efi-hook-sample.efi+0x12d8 replaced BootServices.ExitBootServices: it leads to efi-hook-sample.efi+0x1000 now
  efi-hook-sample.efi+0x1374 called ExitBootServices
  efi-hook-sample.efi+0x1397 replaced RuntimeServices.GetTime: it leads to efi-hook-sample.efi+0x13d0 now
```

For a sample like this, a firmware can be a few tables of function pointers. A real boot chain does not stop there. A loader makes its own page tables, takes the interrupt table, calls `ExitBootServices` and is alone with the machine, and whatever a bootkit planted is still in there with it. To follow it past that point, what is under the firmware has to be a PC.

The most demanding program to hold "is this a PC" against is the Windows Boot Manager and what it starts. So that became the test: Windows 11 (build 26200), started from the emulated firmware. Nothing below uses hardware virtualization. The processor is Unicorn (QEMU's translator as a library, in the fork that is in the repository), and every instruction of the boot manager, the loader, the hypervisor and the kernel goes through it.

## The machine

What the firmware's machine has now, nearly all of it because some stage of Windows asked:

- memory laid out as a PC's, 512 MiB by default and up to 3 GiB;
- ACPI tables: RSDP, RSDT/XSDT, FACP with FACS, a DSDT with one PCI bus, the APIC table, HPET;
- a local APIC with its timer, an I/O APIC of 24 lines, an HPET, and the ACPI power management registers with their timer;
- a PCI bus behind ports `0xCF8`/`0xCFC` with a host bridge, an ISA bridge and an AHCI SATA controller;
- a disk on that controller, which is a directory of the host: it is laid out as a GPT disk with one FAT32 partition when the firmware starts, a file's sectors are read from the host when somebody reads them, and writes stay in memory;
- a display: the Graphics Output Protocol over a frame buffer, which `--dump-screen` writes to a bitmap when the run is over;
- a processor with VMX (Intel, the default) or SVM (`--processor amd`).

## The boot manager and the loader

`bootmgfw.efi` starts, sets up its interrupt handlers, finds the disk it was started from and reads the partition with its own FAT driver. Without a store of boot configuration data it shows its well-known screen: `File: \EFI\Microsoft\Boot\BCD`, `Status: 0xc000000f`. `bcdedit` wants elevation even to write a store into a file, so the repository has a small tool ([`src/tools/bcd_tool.py`](../src/tools/bcd_tool.py)) that writes one whose loader entry is on the boot device.

With a store, the boot manager maps `winload.efi` and starts it. The loader makes its own page tables and calls the firmware from behind them. It reads the `SYSTEM` hive and the code integrity policies, then the kernel, the HAL and every boot driver the registry names - some two hundred files, each with its signature checked. It has a different status for everything that can be missing: `0xc000000f` for the registry or for a module the kernel imports, `0xc0430001` for the policy that guards against an older Windows, `0xc0000225` for the ACPI tables, `0xc0000428` for a driver whose catalog is not there.

## Windows brings its own hypervisor

Before it hands over to the kernel, the loader has `hvloader.dll` look at the machine, and if the machine will do, it loads `hvix64.exe` and launches it - whether or not the boot configuration asks for a hypervisor.

"Will do" turned out to be precise. The loader wants VMX with NMI exiting, virtual NMIs, the TPR shadow and descriptor-table exiting, among the rest; the CPUID features every such processor has, down to the virtual-8086 mode extensions; MTRRs that are on; and the ACPI power management registers in the fixed table. `hvix64` then measures the APIC timer against the power management timer (the HPET alone is no clock it accepts) and looks at VMX again: a processor that has MPX has to be able to load and clear the bounds configuration register on VM entry and exit, and one with `RDRAND` has to offer it as an exit.

Then it enters VMX operation and returns into the loader, which is its guest from there on. The Windows kernel starts as a guest of Windows' hypervisor, on an emulated processor's VMX: EPT with 2 MiB and 1 GiB pages, MSR and I/O bitmaps, event injection, and the hypervisor's timer interrupt taking the processor out of the guest again and again.

It shows in the log later. When `pci.sys` scans the bus, the kernel does not reach the configuration ports: the hypervisor keeps them to itself and does the reading.

```
hvix64+0x25c6e0 read 0x29228086 from register 0x0 of the configuration of the SATA controller
```

## The kernel finds the machine

The HAL looks for the interrupt hardware in the ACPI tables. While the tables named no interrupt controller, the kernel stopped itself in `HalpInitializeInterrupts` with `HAL_INITIALIZATION_FAILED` (0x5C). With a local APIC, an I/O APIC and the timers there, the memory manager starts, the first system thread runs `Phase1Initialization`, and the boot drivers are started.

The firmware's Block I/O is gone by then, with the rest of the boot services. A machine without a disk controller ended, after a wait that was half an hour of the run, in `INACCESSIBLE_BOOT_DEVICE` (0x7B). So the machine got an AHCI controller. `storahci.sys` resets it, starts its ports, sends IDENTIFY DEVICE and reads with queued commands, each ended by the controller's interrupt on line 16 of the I/O APIC. The kernel's FAT driver mounts the partition and marks the volume as in use in its boot sector.

## Stopped by the partition, not by the machine

From there on, each stop was something missing on the partition, and Windows said which one in its own way:

| Stop | What was missing |
| --- | --- |
| `PROCESS1_INITIALIZATION_FAILED` (0x6B), `0xC0000034` | `ntdll.dll` |
| `CRITICAL_SERVICE_FAILED` (0x5A), `0xC0000428` | the catalogs under `CatRoot` that carry the drivers' signatures |
| `BAD_SYSTEM_CONFIG_INFO` (0x74), `0xC0000034` | the registry hives besides `SYSTEM` |
| `WIN32K_CRITICAL_FAILURE` (0x164) | `win32kbase_rs.sys` |
| `FATAL_UNHANDLED_HARD_ERROR` (0x4C), `0xC0000142` | fonts, sorting tables and language resources for `winsrv.dll` |
| no bug check: `dxgkrnl.sys` waits forever | `BasicDisplay.sys` and `BasicRender.sys` in the driver store |
| `CRITICAL_PROCESS_DIED` (0xEF) | the side-by-side manifests under `WinSxS` |

Between these, the session manager starts as the first process in user mode and makes system calls through the processor's own `SYSCALL`, runs `autochk.exe`, sets up the crash dump and has the kernel load the window manager; `csrss.exe`, `wininit.exe` and `winlogon.exe` follow.

The last row has a picture. `services.exe` could not be started without the manifests, `wininit.exe` ended itself with the error 14001, and since it is a critical process the kernel bug-checked. Windows drew its screen for that - `Your device ran into a problem and needs to restart`, `Stop Code: CRITICAL_PROCESS_DIED` - into the frame buffer its loader had taken over from the firmware, and `--dump-screen` has it. Then the hypervisor reset the machine, as it does on a PC:

```
The program reset the machine at hvix64+0x224178: a hard reset through the reset control register (port 0xCF9)
```

## Two stops that were not missing files

**An `IRETQ` in ring 3.** `ntdll.dll` continues in a saved context with an `IRETQ`, in user mode. Windows has supervisor mode access prevention on, and the engine read the frame that instruction takes from the stack as the supervisor would. That is a page fault with error code 1 on a page that is perfectly fine. The kernel looked at it, found nothing wrong, and returned to the same instruction - sixteen million times. It was an error of the emulator, and it is fixed; the firmware's test program now does an `IRETQ` of its own in ring 3 with SMAP on.

**A service that may not start.** With everything on the partition, `services.exe`, `lsass.exe` and the first service host ran, and then the system went idle with a black screen. No crash, no hang: every thread was waiting. `--dump-memory` writes the machine's memory to a file, and from that file (page tables, then the kernel's process and thread lists by its symbols) one can read what each thread waits for. `winlogon.exe` waited for `TermSrvReadyEvent`; nearly every service was stopped because `RpcEptMapper` had failed with error 5. That was `NtCreateUserProcess` returning `STATUS_ACCESS_DENIED` while opening the image file, found by ending the run at the first system call that returns that status (`--watch-if`, `--stop-at-watch`). The service runs as `NetworkService`, and its executable lay on an EFI system partition, which Windows keeps to the system and the administrators. The machine's one partition was both the boot partition and the Windows volume. `--data-partition` makes it a partition of basic data, and the services start.

## Where it stands

With a partition that has what Windows asks for (40,000 files, 3.9 GiB, on a machine of 3 GiB; the files and the registry came from two installations, so the side-by-side versions in a copy of the `SOFTWARE` hive had to be set to the ones the files have), a run to where the services are up is some sixty-five billion instructions and twenty-five minutes: about thirty-five processes, among them the service hosts for user profiles, group policy, the firewall and the network.

It does not reach a logon screen. `dwm.exe` starts and is gone again, `winlogon.exe` ends, `LogonUI.exe` is never started, and the display stays black. Why has not been looked into yet.

What is not there, so nobody has to find out: no TPM, no network, no SMBIOS, no keyboard, no real-time clock, one processor. Secure boot is a variable and images are not verified. The display is seen as a file when the run is over. Of VMX there is no unrestricted guest, no preemption timer, no posted interrupts and no shadow VMCS. And none of Windows' files are part of Arctic: the partition is a directory you fill from an installation of your own.

For the purpose the firmware has, that is already the useful range: a bootkit is seen while the boot manager and the loader run, through the hand-over, and while the hypervisor and the kernel start.

## Trying it

The [release](https://github.com/giftednko/arctic-emu/releases) has `arctic.exe` for Windows x64 and the samples; the EFI ones need nothing else.

```
arctic.exe -s samples\efi-test-app.efi
arctic.exe -s --processor amd samples\efi-test-app.efi
arctic.exe -s samples\efi-hook-sample.efi
```

The first asks the firmware and the machine for what a boot program gets and prints `PASS` or `FAIL` for each answer, 135 of them on the Intel processor and 123 on the AMD one; it is a small hypervisor as well. The whole account of the firmware, with every stage of Windows in more detail than here, is in [uefi-firmware.md](uefi-firmware.md).

Arctic is GPL-2.0. It is built on [Sogen](https://github.com/momo5502/sogen) by momo5502 and its contributors, and carries the custom Sogen build of [lauralex](https://github.com/lauralex).
