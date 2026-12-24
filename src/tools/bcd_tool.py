"""Reads a boot configuration data store (a registry hive) and can point its loader entries at the boot device.

  bcd_tool.py dump <store>
      prints every object with its elements.
  bcd_tool.py boot <store> <output>
      writes a copy in which the application device and the OS device of every object that has them are the device
      the boot manager was started from ("boot"), taken from an element of the store that already says so. The
      store of Windows' install media starts Windows Setup from a ramdisk; with this it starts the loader its path
      names from the system partition itself.
  bcd_tool.py set <store> <output> <element> <bytes>
      writes a copy in which the element (its number in hex, as dump prints it) has the given bytes (in hex) in
      every object that has it; the bytes must fit where the old ones were. "26000022 00" makes a loader entry of
      the install media start Windows as an installed one does, without the drivers Windows PE takes along.

bcdedit does the same and needs elevation, even for a file. No admin rights are needed here.
"""
import struct
import sys

BASE = 0x1000

NAMES = {
    0x11000001: "device", 0x12000002: "path", 0x12000004: "description", 0x12000005: "locale",
    0x14000006: "inherit", 0x15000007: "truncatememory", 0x14000008: "recoverysequence", 0x16000009: "recoveryenabled",
    0x1600000B: "isolatedcontext", 0x16000010: "bootdebug", 0x16000020: "bootems", 0x16000040: "nointegritychecks?",
    0x21000001: "osdevice", 0x22000002: "systemroot", 0x23000003: "default/resumeobject", 0x24000001: "displayorder",
    0x24000010: "toolsdisplayorder", 0x25000004: "timeout", 0x26000022: "winpe", 0x26000010: "detecthal",
    0x250000C2: "bootmenupolicy", 0x26000081: "ems", 0x31000003: "ramdisksdidevice", 0x32000004: "ramdisksdipath",
    0x12000030: "loadoptions", 0x16000060: "nx?", 0x25000020: "nx", 0x260000A0: "?",
}


class Hive:
    def __init__(self, data):
        self.data = bytearray(data)

        if self.data[:4] != b"regf":
            raise ValueError("not a registry hive")

        self.root = struct.unpack_from("<I", self.data, 0x24)[0]

    def cell(self, offset):
        start = BASE + offset
        size = -struct.unpack_from("<i", self.data, start)[0]

        return start + 4, size - 4

    def key(self, offset):
        start, _ = self.cell(offset)

        if self.data[start:start + 2] != b"nk":
            raise ValueError("not a key at 0x%X" % offset)

        flags, = struct.unpack_from("<H", self.data, start + 2)
        subkeys, = struct.unpack_from("<I", self.data, start + 0x14)
        subkey_list, = struct.unpack_from("<I", self.data, start + 0x1C)
        values, = struct.unpack_from("<I", self.data, start + 0x24)
        value_list, = struct.unpack_from("<I", self.data, start + 0x28)
        length, = struct.unpack_from("<H", self.data, start + 0x48)
        raw = bytes(self.data[start + 0x4C:start + 0x4C + length])
        name = raw.decode("latin-1") if flags & 0x20 else raw.decode("utf-16-le")

        return name, subkeys, subkey_list, values, value_list

    def subkeys(self, offset):
        _, count, at, _, _ = self.key(offset)

        if count == 0:
            return []

        return self.list_of(at)

    def list_of(self, at):
        start, _ = self.cell(at)
        kind = bytes(self.data[start:start + 2])
        count, = struct.unpack_from("<H", self.data, start + 2)

        if kind in (b"lf", b"lh"):
            return [struct.unpack_from("<I", self.data, start + 4 + i * 8)[0] for i in range(count)]

        if kind == b"li":
            return [struct.unpack_from("<I", self.data, start + 4 + i * 4)[0] for i in range(count)]

        if kind == b"ri":
            result = []

            for i in range(count):
                result += self.list_of(struct.unpack_from("<I", self.data, start + 4 + i * 4)[0])

            return result

        raise ValueError("unknown list %r" % kind)

    def find(self, offset, name):
        for child in self.subkeys(offset):
            if self.key(child)[0].lower() == name.lower():
                return child

        return None

    def values(self, offset):
        """(name, type, vk position, data position, data size, capacity) of each value of a key."""
        _, _, _, count, at = self.key(offset)
        result = []

        if count == 0:
            return result

        start, _ = self.cell(at)

        for i in range(count):
            vk_offset, = struct.unpack_from("<I", self.data, start + i * 4)
            vk, _ = self.cell(vk_offset)
            name_length, = struct.unpack_from("<H", self.data, vk + 2)
            size, data_offset, kind = struct.unpack_from("<III", self.data, vk + 4)
            name_flags, = struct.unpack_from("<H", self.data, vk + 0x10)
            raw = bytes(self.data[vk + 0x14:vk + 0x14 + name_length])
            name = raw.decode("latin-1") if name_flags & 1 else raw.decode("utf-16-le")

            if size & 0x80000000:
                result.append((name, kind, vk, vk + 8, size & 0x7FFFFFFF, 4))
            else:
                data, capacity = self.cell(data_offset)
                result.append((name, kind, vk, data, size, capacity))

        return result

    def element(self, obj, element_type):
        elements = self.find(obj, "Elements")
        key = self.find(elements, "%08x" % element_type) if elements is not None else None

        if key is None:
            return None

        for name, kind, vk, data, size, capacity in self.values(key):
            if name == "Element":
                return kind, vk, data, size, capacity

        return None

    def objects(self):
        objects = self.find(self.root, "Objects")
        return [(self.key(o)[0], o) for o in self.subkeys(objects)]

    def seal(self):
        checksum = 0

        for i in range(0, 0x1FC, 4):
            checksum ^= struct.unpack_from("<I", self.data, i)[0]

        if checksum == 0xFFFFFFFF:
            checksum = 0xFFFFFFFE
        elif checksum == 0:
            checksum = 1

        struct.pack_into("<I", self.data, 0x1FC, checksum)


def text_of(kind, raw):
    if kind in (1, 2):
        return repr(raw.decode("utf-16-le").rstrip("\0"))

    if kind == 7:
        return repr(raw.decode("utf-16-le").rstrip("\0").split("\0"))

    return raw.hex() if len(raw) <= 96 else raw[:96].hex() + "... (%d bytes)" % len(raw)


def dump(hive):
    for name, obj in hive.objects():
        description = hive.find(obj, "Description")
        kind = ""

        if description is not None:
            for value_name, value_kind, _, data, size, _ in hive.values(description):
                if value_name == "Type":
                    kind = " type 0x%08X" % struct.unpack_from("<I", hive.data, data)[0]

        print(name + kind)
        elements = hive.find(obj, "Elements")

        for element in hive.subkeys(elements) if elements is not None else []:
            element_name = hive.key(element)[0]

            for value_name, value_kind, _, data, size, _ in hive.values(element):
                number = int(element_name, 16)
                print("  %s %-22s %s" % (element_name, NAMES.get(number, ""), text_of(value_kind, bytes(hive.data[data:data + size]))))


def point_at_boot_device(hive):
    boot = None

    for _, obj in hive.objects():
        found = hive.element(obj, 0x31000003)

        if found:
            _, _, data, size, _ = found
            boot = bytes(hive.data[data:data + size])

    if boot is None:
        raise ValueError("the store has no element that names the boot device")

    changed = 0

    for name, obj in hive.objects():
        for element_type in (0x11000001, 0x21000001):
            found = hive.element(obj, element_type)

            if not found:
                continue

            _, vk, data, size, capacity = found

            if len(boot) > capacity:
                raise ValueError("no room for the boot device in %s" % name)

            hive.data[data:data + capacity] = boot + bytes(capacity - len(boot))
            struct.pack_into("<I", hive.data, vk + 4, len(boot))
            changed += 1
            print("%s: %08x is the boot device now" % (name, element_type))

    hive.seal()

    return changed


def set_element(hive, element_type, value):
    changed = 0

    for name, obj in hive.objects():
        found = hive.element(obj, element_type)

        if not found:
            continue

        _, vk, data, size, capacity = found

        if len(value) > capacity:
            raise ValueError("no room for %d bytes in %08x of %s" % (len(value), element_type, name))

        hive.data[data:data + capacity] = value + bytes(capacity - len(value))
        inline = struct.unpack_from("<I", hive.data, vk + 4)[0] & 0x80000000
        struct.pack_into("<I", hive.data, vk + 4, len(value) | inline)
        changed += 1
        print("%s: %08x is %s now" % (name, element_type, value.hex()))

    if changed == 0:
        raise ValueError("no object of the store has the element %08x" % element_type)

    hive.seal()

    return changed


def main():
    hive = Hive(open(sys.argv[2], "rb").read())

    if sys.argv[1] == "dump":
        dump(hive)
    elif sys.argv[1] == "boot":
        point_at_boot_device(hive)
        open(sys.argv[3], "wb").write(hive.data)
    elif sys.argv[1] == "set":
        set_element(hive, int(sys.argv[4], 16), bytes.fromhex(sys.argv[5]))
        open(sys.argv[3], "wb").write(hive.data)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
