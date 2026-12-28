#!/usr/bin/env python3
"""DT_NEEDED gate for the final APK (3.4.27).

Every native library shipped in the APK may only depend on Android
system libraries or on libraries packaged in the same APK.  PIE
executables (PT_INTERP, launched from nativeLibraryDir via
ProcessBuilder) are stricter: system libraries only, because the
system linker does not search the executable's own directory and
there is no RUNPATH/LD_LIBRARY_PATH guarantee.  This is the gate
that would have caught libaether.so -> libc++_shared.so in 3.4.26.

Usage: dt-needed-gate.py <apk-or-dir-with-.so>
Exit 0 = pass, 1 = missing/non-system dependency, 2 = usage/parse error.
"""
import os
import struct
import sys
import zipfile

# Public NDK system libraries available at minSdk 24.  Closed list:
# extend deliberately, never with a wildcard.
SYSTEM = {
    "libc.so", "libm.so", "libdl.so", "liblog.so", "libandroid.so",
    "libz.so", "libjnigraphics.so",
}


def elf_needed_and_interp(data):
    """Return (needed list, has_interp) for a 32/64-bit little-endian ELF."""
    if data[:4] != b"\x7fELF":
        raise ValueError("not ELF")
    is64 = data[4] == 2
    if data[5] != 1:
        raise ValueError("not little-endian")
    if is64:
        phoff = struct.unpack_from("<Q", data, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 54)
    else:
        phoff = struct.unpack_from("<I", data, 28)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 42)
    interp = False
    dynamic = None
    loads = []
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type = struct.unpack_from("<I", data, off)[0]
        if is64:
            p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<QQQQ", data, off + 8)
        else:
            p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIII", data, off + 4)
        if p_type == 3:  # PT_INTERP
            interp = True
        elif p_type == 2:  # PT_DYNAMIC
            dynamic = (p_offset, p_filesz)
        elif p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_offset, p_filesz))
    needed = []
    if dynamic is None:
        return needed, interp
    off, size = dynamic
    entsize = 16 if is64 else 8
    strtab_addr = None
    needed_offs = []
    for j in range(size // entsize):
        eoff = off + j * entsize
        if is64:
            tag, val = struct.unpack_from("<qQ", data, eoff)
        else:
            tag, val = struct.unpack_from("<iI", data, eoff)
        if tag == 0:
            break
        if tag == 1:  # DT_NEEDED
            needed_offs.append(val)
        elif tag == 5:  # DT_STRTAB
            strtab_addr = val
    if needed_offs:
        if strtab_addr is None:
            raise ValueError("DT_NEEDED without DT_STRTAB")
        strtab_off = None
        for vaddr, poffset, filesz in loads:
            if vaddr <= strtab_addr < vaddr + filesz:
                strtab_off = poffset + (strtab_addr - vaddr)
                break
        if strtab_off is None:
            # Some linkers store the file offset directly.
            strtab_off = strtab_addr
        for noff in needed_offs:
            start = strtab_off + noff
            end = data.index(b"\x00", start)
            needed.append(data[start:end].decode("utf-8", "replace"))
    return needed, interp


def collect(path):
    """Yield (name, bytes) for every .so in an APK or a directory."""
    if os.path.isdir(path):
        for dirpath, _, files in os.walk(path):
            for name in sorted(files):
                if name.endswith(".so"):
                    full = os.path.join(dirpath, name)
                    with open(full, "rb") as fh:
                        yield name, fh.read()
    else:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.filename.endswith(".so"):
                    yield os.path.basename(info.filename), zf.read(info.filename)


def main(argv):
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    entries = list(collect(argv[1]))
    if not entries:
        print(f"FAIL: no .so found in {argv[1]}", file=sys.stderr)
        return 1
    packaged = {name for name, _ in entries}
    failures = []
    for name, data in sorted(entries):
        try:
            needed, interp = elf_needed_and_interp(data)
        except Exception as exc:  # parse error is a gate failure
            failures.append(f"{name}: unparseable ELF ({exc})")
            continue
        for dep in needed:
            if "/" in dep:
                failures.append(f"{name} -> {dep} (path in DT_NEEDED)")
            elif interp and dep not in SYSTEM:
                failures.append(
                    f"{name} -> {dep} (PIE executable: system libraries only)")
            elif dep not in SYSTEM and dep not in packaged:
                failures.append(f"{name} -> {dep} (not system, not in APK)")
    if failures:
        for line in failures:
            print(f"FAIL: DT_NEEDED {line}", file=sys.stderr)
        return 1
    print(f"PASS: DT_NEEDED gate ({len(entries)} native libraries, "
          f"all dependencies system or packaged; PIEs system-only)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
