# Notice

Arctic Emu (Arctic for short) is a modified version of Sogen (https://github.com/momo5502/sogen), copyright momo5502
(Maurice Heumann) and the Sogen contributors, released under the GNU General Public License version 2. Arctic Emu is
released under the same license; see [LICENSE](LICENSE).

## Changes to Sogen

- Up to 1 November 2026: a custom build of Sogen, 94 patches on Sogen 4b43b2c, by lauralex
  (https://github.com/lauralex).
- 2 November 2026: that build ported to Sogen 5ee705a6, by giftednko.
- 4 November 2026: emulation of Windows kernel drivers (`src/emulators/windows-emulator/kernel/`, `docs/kernel-drivers.md`),
  by giftednko.
- 4 November 2026: Sogen f0b113017 merged in, by giftednko.
- 4 November 2026: renamed to Arctic, by giftednko. The emulator executable and the Python module are called
  `arctic`.
- 5 to 14 November 2026: more of the kernel for drivers, a host window, an emulated UEFI firmware with its machine
  (`src/emulators/uefi-emulator/`, `docs/uefi-firmware.md`) and processor virtualization (VMX and SVM), by giftednko.
- 15 December 2026: published as Arctic Emu, by giftednko.
- 15 December 2026: Sogen 08fe442e4 merged in, by giftednko.
- 21 December 2026: Sogen 7a481e4e2 merged in, by giftednko.
- 27 December 2026: Sogen a858f5b83 merged in, by giftednko.
- 27 December 2026: Sogen 25649d800 merged in, by giftednko.
- 28 December 2026: a new x87 unit in the engine, compared with a real processor, by giftednko.
- 28 December 2026: Sogen 477662a7f merged in, by giftednko.
- 28 December 2026: breakpoints of the debug registers on data, and the traps and faults of a program that debugs
  itself, compared with a real processor and with Windows, by giftednko.
- 28 December 2026: Sogen f326d8a2d merged in, by giftednko.
- 28 December 2026: fonts have the sizes, the weights and the names they have on Windows, by giftednko.
- 2 January 2027: what the kernel leaves on a program's stack and in its registers is what Windows leaves there, by
  giftednko.
- 2 January 2027: Sogen 764754d60 merged in, by giftednko.

This repository begins with the state of 15 December 2026; its Git history records the changes from then on. To list
the files that differ from the Sogen version merged last, 764754d60:

```bash
git remote add upstream https://github.com/momo5502/sogen.git
git fetch upstream
git diff --stat 764754d60c7335ad17e0e929b0d0c322621d71be HEAD
```

## Third-party code

- The kernel driver emulation follows the design of Speakeasy, copyright FireEye, Inc. (now Mandiant), under the MIT
  license: [src/emulators/windows-emulator/kernel/SPEAKEASY_LICENSE.txt](src/emulators/windows-emulator/kernel/SPEAKEASY_LICENSE.txt).
- `deps/unicorn` is the Unicorn Engine (GPL v2) as Sogen uses it (https://github.com/momo5502/unicorn), with changes
  of lauralex's build and of Arctic Emu on top, kept on branch `unicorn-custom` of this repository.
- The other libraries in `deps/` keep their own licenses.
