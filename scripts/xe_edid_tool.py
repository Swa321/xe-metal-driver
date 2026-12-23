#!/usr/bin/env python3
"""xe_edid_tool.py — Transactional EDID 1.3/1.4 + CEA-861 RGB-only (0xe2/0x00) validator/patcher.
Gates byte 0x18 masking on digital inputs, validates every 128-byte block before mutation,
strips HDMI 1.4 VSDB & HF-VSDB 4:2:0 deep-color flags, preserves binary/XML plist format,
and writes atomically via temp file + os.replace().
"""
import argparse
import os
import plistlib
import sys
import tempfile
from pathlib import Path

EDID_HEADER = bytes([0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00])


def block_valid(blk: bytes) -> bool:
    return len(blk) == 128 and (sum(blk) & 0xFF) == 0


def fix_checksum(blk: bytearray) -> None:
    blk[127] = (256 - (sum(blk[:127]) & 0xFF)) & 0xFF


def patch_rgb_only(data: bytes) -> tuple[bytes, list[str]]:
    if len(data) < 128 or len(data) % 128 != 0:
        raise ValueError(f"Invalid EDID length: {len(data)}")
    if data[:8] != EDID_HEADER:
        raise ValueError("Invalid EDID magic header")

    ext_count = data[0x7E]
    expected_len = (1 + ext_count) * 128
    if len(data) != expected_len:
        raise ValueError(f"EDID length mismatch: got {len(data)} bytes, expected {expected_len} (extCount={ext_count})")

    # Validate ALL blocks before mutating anything.
    for bi in range(0, ext_count + 1):
        off = bi * 128
        if not block_valid(data[off:off + 128]):
            raise ValueError(f"EDID block {bi} checksum invalid")

    buf = bytearray(data)
    changes = []
    # Only mask 0x18 bits [4:3] on DIGITAL inputs (byte 0x14 bit 7).
    if (buf[0x14] & 0x80) and (buf[0x18] & 0x18):
        old = buf[0x18]
        buf[0x18] &= ~0x18
        fix_checksum(buf)
        changes.append(f"Base 0x18: 0x{old:02x} -> 0x{buf[0x18]:02x} (RGB 4:4:4 only)")

    for bi in range(1, ext_count + 1):
        off = bi * 128
        ext = bytearray(buf[off:off + 128])
        if ext[0] != 0x02:
            continue
        ext_changed = False
        if ext[3] & 0x30:
            old = ext[3]
            ext[3] &= ~0x30
            changes.append(f"CEA[{bi}]+0x03: 0x{old:02x} -> 0x{ext[3]:02x} (cleared YCbCr flags)")
            ext_changed = True
        dtd = ext[2]
        if dtd != 0:
            if not (4 <= dtd <= 127):
                raise ValueError(f"CEA[{bi}] invalid DTD offset: {dtd}")
            idx = 4
            while idx < dtd:
                hdr = ext[idx]
                tag = (hdr >> 5) & 0x7
                blen = hdr & 0x1F
                if idx + 1 + blen > dtd:
                    raise ValueError(f"CEA[{bi}] truncated data block at offset {idx}")
                if tag == 3 and blen >= 6 and bytes(ext[idx + 1:idx + 4]) == bytes([0x03, 0x0C, 0x00]):
                    if ext[idx + 6] & 0x78:
                        old = ext[idx + 6]
                        ext[idx + 6] &= ~0x78
                        changes.append(f"CEA[{bi}]+0x{idx + 6:02x} (HDMI VSDB DC): 0x{old:02x} -> 0x{ext[idx + 6]:02x}")
                        ext_changed = True
                if tag == 3 and blen >= 7 and bytes(ext[idx + 1:idx + 4]) == bytes([0xC4, 0x5D, 0xD8]):
                    if ext[idx + 7] & 0x07:
                        old = ext[idx + 7]
                        ext[idx + 7] &= ~0x07
                        changes.append(f"CEA[{bi}]+0x{idx + 7:02x} (HF-VSDB 4:2:0 DC): 0x{old:02x} -> 0x{ext[idx + 7]:02x}")
                        ext_changed = True
                idx += 1 + blen
        if ext_changed:
            fix_checksum(ext)
            buf[off:off + 128] = ext
    return bytes(buf), changes


def atomic_write(dst: Path, payload: bytes) -> None:
    if dst.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {dst}")
    fd, tmp_name = tempfile.mkstemp(dir=str(dst.parent), prefix=f".{dst.name}.")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, dst)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def main() -> int:
    ap = argparse.ArgumentParser(description="Inspect/patch macOS DisplayOverride EDID to RGB-only.")
    ap.add_argument("input", help="Path to DisplayProductID-* plist or raw .bin EDID")
    ap.add_argument("--out", help="Write patched plist/bin atomically to output path")
    ap.add_argument("--check", action="store_true", help="Exit non-zero if YCbCr/DeepColor bits are set")
    args = ap.parse_args()

    inp = Path(args.input)
    raw_bytes = inp.read_bytes()
    is_plist = False
    is_bplist = raw_bytes.startswith(b"bplist")
    if is_bplist or raw_bytes.lstrip().startswith(b"<?xml"):
        is_plist = True
        pl = plistlib.loads(raw_bytes)
        if not isinstance(pl, dict) or "IODisplayEDID" not in pl or not isinstance(pl["IODisplayEDID"], (bytes, bytearray)):
            raise ValueError("Plist does not contain a valid Data 'IODisplayEDID' key")
        edid = bytes(pl["IODisplayEDID"])
    else:
        pl = None
        edid = raw_bytes

    patched, changes = patch_rgb_only(edid)
    print(f"File: {inp} ({len(edid)} bytes, blocks={len(edid)//128})")
    if not changes:
        print("Status: OK (already RGB-only, all checksums valid)")
    else:
        print("Changes needed:")
        for c in changes:
            print(f"  - {c}")

    if args.out:
        out = Path(args.out)
        if is_plist:
            pl["IODisplayEDID"] = patched
            fmt = plistlib.FMT_BINARY if is_bplist else plistlib.FMT_XML
            atomic_write(out, plistlib.dumps(pl, fmt=fmt))
        else:
            atomic_write(out, patched)
        print(f"Wrote: {out}")

    return 1 if (args.check and changes) else 0


if __name__ == "__main__":
    sys.exit(main())
