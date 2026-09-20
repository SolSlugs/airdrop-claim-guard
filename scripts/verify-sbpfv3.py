#!/usr/bin/env python3
"""Reject stale/non-v3 SBF artifacts and print hashes for release verification."""
import hashlib
from pathlib import Path
import struct
import sys

if len(sys.argv) < 2:
    raise SystemExit("Usage: verify-sbpfv3.py PROGRAM.so [...]")
for name in sys.argv[1:]:
    path = Path(name)
    data = path.read_bytes()
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        raise SystemExit(f"{path}: expected a little-endian ELF64 program")
    version = struct.unpack_from("<I", data, 48)[0]
    if version != 3:
        raise SystemExit(f"{path}: expected SBPFv3, found ELF e_flags={version:#x}")
    print(f"{path}: SBPFv3, {len(data)} bytes, sha256={hashlib.sha256(data).hexdigest()}")
