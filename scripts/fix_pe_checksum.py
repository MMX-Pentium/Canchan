#!/usr/bin/env python3
"""Clear TERMINAL_SERVER_AWARE and compute valid Windows PE CheckSum for ARMNT .sys driver."""
import struct
import sys

def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <driver.sys>", file=sys.stderr)
        return 1
    path = sys.argv[1]
    data = bytearray(open(path, "rb").read())
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]

    # Clear IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE (0x8000) for clean WDM driver
    dll_char_off = pe_off + 24 + 70
    dc = struct.unpack_from("<H", data, dll_char_off)[0] & ~0x8000
    struct.pack_into("<H", data, dll_char_off, dc)

    # Compute standard CheckSumMappedFile PE checksum
    csum_off = pe_off + 24 + 64
    struct.pack_into("<I", data, csum_off, 0)
    csum = 0
    n = len(data)
    for i in range(0, n - (n % 2), 2):
        csum += struct.unpack_from("<H", data, i)[0]
        csum = (csum & 0xFFFF) + (csum >> 16)
    if n % 2:
        csum += data[-1]
        csum = (csum & 0xFFFF) + (csum >> 16)
    csum = (csum & 0xFFFF) + (csum >> 16)
    csum = (csum + n) & 0xFFFFFFFF
    struct.pack_into("<I", data, csum_off, csum)

    open(path, "wb").write(data)
    print(f"PE patched: {path} DllChar=0x{dc:04X} CheckSum=0x{csum:08X} size={n}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
