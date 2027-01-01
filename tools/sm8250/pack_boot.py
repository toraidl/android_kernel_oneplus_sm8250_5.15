#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Assemble and offline-validate a 5.15 SM8250 Android Boot v2 image.

Preserves the target board's stock Boot v2 header and first-stage ramdisk
skeleton (init, fstab, avb keys), uses an explicit or target-pinned kernel,
and stages every boot module from a target-locked manifest at its original
lib/modules/5.15/ path.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import struct
import subprocess
import stat
import tempfile
import zlib
from pathlib import Path, PurePosixPath

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))
from target_identity import (  # noqa: E402
    archive_for,
    profile_for,
    validate_environment,
    validate_migration_report,
    validate_packaging_donor,
    validate_stock_summary,
)
from boot_v2 import (  # noqa: E402
    build_boot_v2,
    parse_boot_v2 as parse_strict_boot_v2,
    parse_pinned_legacy_donor,
    validate_arm64_image,
    verify_boot_v2_roundtrip,
)
from module_manifest import validate_manifest  # noqa: E402
from elf_abi import (  # noqa: E402
    check_cpio_modes,
    evaluate_abi_closure,
    load_vendor_module_dir,
    load_vmlinux_symvers,
    parse_elf64_ko,
    resolve_llvm_strip,
    strip_ko_debug,
)

PAGE = 4096
BOOT_CAP_BYTES = 100_663_296  # 96 MiB (SM8250 boot / boot_a / boot_b cap)
TRAILER = b"TRAILER!!!"


def align(val: int, page: int = PAGE) -> int:
    return (val + page - 1) & ~(page - 1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decompress_ramdisk(rd: bytes) -> tuple[bytes, bytes]:
    """Return (cpio_bytes, trailing_footer_bytes)."""
    if rd[:2] != b"\x1f\x8b":
        raise ValueError("Expected gzip-compressed ramdisk")
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    cpio = d.decompress(rd)
    return cpio, d.unused_data


def parse_cpio(blob: bytes) -> list[tuple[bytes, list[int], bytes]]:
    entries = []
    pos = 0
    n = len(blob)
    while pos + 110 <= n:
        magic = blob[pos : pos + 6]
        if magic not in (b"070701", b"070702"):
            raise ValueError(f"Bad CPIO magic {magic!r} at {pos}")
        fields = [int(blob[pos + 6 + i * 8 : pos + 14 + i * 8], 16) for i in range(13)]
        filesize, namesize = fields[6], fields[11]
        name_start = pos + 110
        name = blob[name_start : name_start + namesize - 1]
        data_start = align(name_start + namesize, 4)
        data = blob[data_start : data_start + filesize]
        pos = align(data_start + filesize, 4)
        if name == TRAILER:
            break
        entries.append((name, fields, data))
    return entries


def build_cpio_record(name: bytes, fields: list[int], data: bytes) -> bytes:
    f = list(fields)
    f[6] = len(data)
    f[11] = len(name) + 1
    hdr = b"070701" + "".join(f"{v:08x}" for v in f).encode()
    rec = hdr + name + b"\x00"
    rec += b"\x00" * (-len(rec) % 4)
    rec += data
    rec += b"\x00" * (-len(rec) % 4)
    return rec


def make_dir_entry(name: bytes, ino: int) -> tuple[bytes, list[int], bytes]:
    fields = [ino, 0o040755, 0, 0, 2, 0, 0, 0, 0, 0, 0, len(name) + 1, 0]
    return (name, fields, b"")




UNIFIED_CMDLINE_TOKENS_NO_BOOTCONFIG = (
    "androidboot.hardware=qcom",
    "androidboot.memcg=1",
    "androidboot.usbcontroller=a600000.dwc3",
    "androidboot.vbmeta.device_state=unlocked",
)

UNIFIED_CMDLINE_TOKENS = UNIFIED_CMDLINE_TOKENS_NO_BOOTCONFIG + (
    "bootconfig",
)


def build_unified_bootconfig_text(enforcing: str) -> str:
    """Build the unified SM8250 5.15 #BOOTCONFIG payload (zero hb_ms)."""
    lines = [
        'kernel.firmware_class.path = "/vendor/firmware,/vendor/firmware_mnt/image,/odm/firmware"',
        'kernel.log_buf_len = "4M"',
        'kernel.audit = "0"',
        'kernel.service_locator.enable = "1"',
        'kernel.swiotlb = "2048"',
        'kernel.loop.max_part = "7"',
        'kernel.cgroup.memory = "nokmem,nosocket"',
        'kernel.reboot = "panic_warm"',
        'kernel.kpti = "off"',
        'kernel.buildvariant = "user"',
        'kernel.sm8250.ufs_no_pm = "1"',
        'kernel.sm8250.odm_manifest_dsds = "1"',
        'kernel.sm8250.selinux_lazy_label = "1"',
        'kernel.printk.devkmsg = "on"',
        'kernel.panic = "5"',
    ]
    if enforcing != "yes":
        lines.append('androidboot.selinux = "permissive"')
    return "\n".join(lines) + "\n"


def apply_ksu_lkm_overlay(
    entries: list[tuple[bytes, list[int], bytes]],
    ksuinit_bytes: bytes,
    kernelsu_ko_bytes: bytes,
    first_ino: int,
) -> tuple[list[tuple[bytes, list[int], bytes]], int]:
    """Wrap stock /init as /init.real and stage /init (ksuinit) + /kernelsu.ko."""
    names = {name for name, _f, _d in entries}
    if b"init" not in names:
        raise ValueError("stock ramdisk missing /init required for --ksu-lkm")
    if b"init.real" in names or b"kernelsu.ko" in names:
        raise ValueError("ramdisk already contains init.real or kernelsu.ko")

    out: list[tuple[bytes, list[int], bytes]] = []
    for name, fields, data in entries:
        if name == b"init":
            real_fields = list(fields)
            real_fields[11] = len(b"init.real") + 1
            out.append((b"init.real", real_fields, data))
        else:
            out.append((name, fields, data))

    def make_exec(ename: bytes, payload: bytes, ino: int) -> tuple[bytes, list[int], bytes]:
        f = [ino, stat.S_IFREG | 0o755, 0, 0, 1, 0, len(payload), 0, 0, 0, 0, len(ename) + 1, 0]
        return (ename, f, payload)

    out.append(make_exec(b"init", ksuinit_bytes, first_ino))
    out.append(make_exec(b"kernelsu.ko", kernelsu_ko_bytes, first_ino + 1))
    return out, first_ino + 2


VENDOR_DLKM_FSTAB_NAME = b"fstab.qcom"
FORBIDDEN_VENDOR_DLKM_FLAGS = frozenset({"formattable", "nofail", "latemount"})
REQUIRED_VENDOR_DLKM_BASE_FLAGS = frozenset({"wait", "logical", "first_stage_mount"})
REQUIRED_VENDOR_DLKM_FLAGS = REQUIRED_VENDOR_DLKM_BASE_FLAGS


def _parse_fstab_active_lines(lines: list[str]) -> list[tuple[int, list[str]]]:
    active: list[tuple[int, list[str]]] = []
    for idx, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = stripped.split()
        if len(fields) >= 5:
            active.append((idx, fields))
    return active


def _extract_avb_flags(fs_mgr_flags: list[str]) -> list[str]:
    return [
        tok for tok in fs_mgr_flags
        if tok == "avb" or tok.startswith("avb=") or tok.startswith("avb_keys=")
    ]


def _infer_vendor_anchor_slotselect(active: list[tuple[int, list[str]]]) -> bool | None:
    vendor_rows = [
        fields for _idx, fields in active
        if fields[0] == "vendor" and fields[1] == "/vendor"
    ]
    if not vendor_rows:
        return None
    slot_flags = {
        "slotselect" in [tok for tok in fields[4].split(",") if tok]
        for fields in vendor_rows
    }
    if len(slot_flags) != 1:
        raise ValueError("ambiguous slotselect flag across /vendor fstab entries")
    return next(iter(slot_flags))


def has_valid_vendor_dlkm_fstab_entry(
    text: str,
    *,
    expected_slotselect: bool | None = None,
) -> tuple[bool, dict | None]:
    """Check whether an fstab contains one valid first-stage ext4 /vendor_dlkm entry."""
    lines = text.splitlines()
    active = _parse_fstab_active_lines(lines)
    matches = [
        (idx, fields)
        for idx, fields in active
        if fields[0] == "vendor_dlkm"
        or fields[0].startswith("vendor_dlkm_")
        or fields[1] == "/vendor_dlkm"
    ]
    if not matches:
        return False, None
    if len(matches) > 1:
        raise ValueError("fstab contains duplicate or conflicting /vendor_dlkm entries")

    idx, fields = matches[0]
    src, mnt, fstype, mnt_opts_raw, fs_flags_raw = fields[:5]
    if src != "vendor_dlkm":
        raise ValueError(f"vendor_dlkm fstab src must be 'vendor_dlkm' without slot suffix, got {src!r}")
    if mnt != "/vendor_dlkm":
        raise ValueError(f"vendor_dlkm fstab mount point must be '/vendor_dlkm', got {mnt!r}")
    if fstype != "ext4":
        raise ValueError(f"vendor_dlkm fstab filesystem must be 'ext4', got {fstype!r}")
    mnt_opts = [tok for tok in mnt_opts_raw.split(",") if tok]
    if "ro" not in mnt_opts:
        raise ValueError(f"vendor_dlkm fstab mount options must include 'ro', got {mnt_opts_raw!r}")
    fs_flags = [tok for tok in fs_flags_raw.split(",") if tok]
    fs_flag_set = set(fs_flags)
    missing = sorted(REQUIRED_VENDOR_DLKM_BASE_FLAGS - fs_flag_set)
    if missing:
        raise ValueError(f"vendor_dlkm fstab missing required fs_mgr flags: {missing}")
    forbidden = sorted(FORBIDDEN_VENDOR_DLKM_FLAGS & fs_flag_set)
    if forbidden:
        raise ValueError(f"vendor_dlkm fstab contains forbidden fs_mgr flags: {forbidden}")

    anchor_slotselect = _infer_vendor_anchor_slotselect(active)
    if expected_slotselect is not None:
        if anchor_slotselect is not None and anchor_slotselect != expected_slotselect:
            raise ValueError(
                f"fstab /vendor slotselect={anchor_slotselect} conflicts with expected slotselect={expected_slotselect}"
            )
        want_slotselect: bool | None = expected_slotselect
    else:
        want_slotselect = anchor_slotselect

    has_slotselect = "slotselect" in fs_flag_set
    if want_slotselect is True and not has_slotselect:
        raise ValueError("vendor_dlkm fstab missing required fs_mgr flag 'slotselect' for A/B layout")
    if want_slotselect is False and has_slotselect:
        raise ValueError("vendor_dlkm fstab must not include 'slotselect' for A-only layout")

    return True, {
        "line_number": idx + 1,
        "line": lines[idx].strip(),
        "fstype": fstype,
        "mnt_opts": mnt_opts,
        "fs_mgr_flags": fs_flags,
        "slotselect": has_slotselect,
        "avb_flags": _extract_avb_flags(fs_flags),
    }


def patch_first_stage_fstab_vendor_dlkm(
    text: str,
    *,
    avb_mode: str = "match-vendor",
    expected_slotselect: bool | None = None,
) -> tuple[str, dict]:
    """Insert a first-stage ext4 /vendor_dlkm entry after /vendor and before /odm."""
    if avb_mode not in ("match-vendor", "none", "avb"):
        raise ValueError(f"unsupported vendor_dlkm avb_mode: {avb_mode!r}")

    newline = "\r\n" if "\r\n" in text else "\n"
    trailing_nl = text.endswith("\n")
    lines = text.splitlines()
    active = _parse_fstab_active_lines(lines)

    vendor_indices = [
        idx for idx, fields in active
        if fields[0] == "vendor" and fields[1] == "/vendor"
    ]
    if not vendor_indices:
        raise ValueError("fstab is missing a /vendor anchor entry")
    active_pos = {idx: pos for pos, (idx, _f) in enumerate(active)}
    vendor_positions = [active_pos[idx] for idx in vendor_indices]
    if vendor_positions != list(range(vendor_positions[0], vendor_positions[-1] + 1)):
        raise ValueError("fstab /vendor entries are not contiguous; refusing ambiguous anchor")

    odm_indices = [
        idx for idx, fields in active
        if fields[0] == "odm" and fields[1] == "/odm"
    ]
    if odm_indices and max(vendor_indices) >= min(odm_indices):
        raise ValueError("fstab /vendor anchor does not precede /odm")

    vendor_slotselect = _infer_vendor_anchor_slotselect(active)
    assert vendor_slotselect is not None
    if expected_slotselect is not None and vendor_slotselect != expected_slotselect:
        raise ValueError(
            f"fstab /vendor slotselect={vendor_slotselect} conflicts with target slotselect={expected_slotselect}"
        )

    vendor_avb_sets = {
        tuple(_extract_avb_flags(lines[idx].split()[4].split(",")))
        for idx in vendor_indices
    }
    if avb_mode == "match-vendor":
        if len(vendor_avb_sets) != 1:
            raise ValueError("ambiguous avb flags across /vendor fstab entries")
        avb_flags = list(next(iter(vendor_avb_sets)))
    elif avb_mode == "avb":
        avb_flags = ["avb"]
    else:
        avb_flags = []

    present, existing = has_valid_vendor_dlkm_fstab_entry(
        text, expected_slotselect=vendor_slotselect
    )
    if present:
        assert existing is not None
        if existing["avb_flags"] != avb_flags:
            raise ValueError(
                "existing /vendor_dlkm fstab entry avb flags "
                f"{existing['avb_flags']!r} conflict with requested {avb_flags!r}"
            )
        existing_idx = existing["line_number"] - 1
        if existing_idx <= max(vendor_indices) or (odm_indices and existing_idx >= min(odm_indices)):
            raise ValueError("existing /vendor_dlkm fstab entry is not ordered after /vendor and before /odm")
        return text, {
            **existing,
            "changed": False,
            "already_present": True,
            "avb_mode": avb_mode,
        }

    fs_mgr_tokens = ["wait", "logical", "first_stage_mount"]
    if vendor_slotselect:
        fs_mgr_tokens.append("slotselect")
    fs_mgr_tokens.extend(avb_flags)
    new_line = (
        f"{'vendor_dlkm':<56}"
        f"{'/vendor_dlkm':<23}"
        f"{'ext4':<8}"
        f"{'noatime,ro,errors=panic':<53}"
        f"{','.join(fs_mgr_tokens)}"
    )
    insert_at = max(vendor_indices) + 1
    updated = list(lines)
    updated.insert(insert_at, new_line)
    out_text = newline.join(updated) + (newline if trailing_nl else "")
    ok, verified = has_valid_vendor_dlkm_fstab_entry(
        out_text, expected_slotselect=vendor_slotselect
    )
    if not ok or verified is None:
        raise ValueError("patched fstab failed /vendor_dlkm readback validation")
    return out_text, {
        **verified,
        "changed": True,
        "already_present": False,
        "avb_mode": avb_mode,
    }


def apply_vendor_dlkm_fstab_overlay(
    entries: list[tuple[bytes, list[int], bytes]],
    *,
    avb_mode: str = "match-vendor",
    expected_slotselect: bool | None = None,
) -> tuple[list[tuple[bytes, list[int], bytes]], dict]:
    """Update ramdisk fstab.qcom in-place to mount logical ext4 /vendor_dlkm."""
    matches = [idx for idx, (name, _f, _d) in enumerate(entries) if name == VENDOR_DLKM_FSTAB_NAME]
    if len(matches) != 1:
        raise ValueError(
            f"ramdisk must contain exactly one {VENDOR_DLKM_FSTAB_NAME.decode()} entry (found {len(matches)})"
        )
    idx = matches[0]
    name, fields, data = entries[idx]
    if not stat.S_ISREG(fields[1]):
        raise ValueError(f"ramdisk {name.decode()} is not a regular file")
    try:
        orig_text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"ramdisk {name.decode()} is not valid UTF-8: {exc}") from exc
    new_text, info = patch_first_stage_fstab_vendor_dlkm(
        orig_text, avb_mode=avb_mode, expected_slotselect=expected_slotselect
    )
    new_data = new_text.encode("utf-8")
    new_fields = list(fields)
    new_fields[6] = len(new_data)
    out = list(entries)
    out[idx] = (name, new_fields, new_data)
    info["orig_sha256"] = sha256_bytes(data)
    info["new_sha256"] = sha256_bytes(new_data)
    return out, info


def verify_ramdisk_cpio_diff(
    stock_entries: list[tuple[bytes, list[int], bytes]],
    readback_entries: list[tuple[bytes, list[int], bytes]],
    *,
    allow_fstab_qcom: bool = False,
    allow_ksu_lkm: bool = False,
    expected_slotselect: bool | None = None,
) -> None:
    """Ensure only explicitly authorized ramdisk CPIO entries changed from stock."""
    mod_prefix = b"lib/modules/5.15"

    def is_module_path(name: bytes) -> bool:
        return name in (b"lib", b"lib/modules", mod_prefix) or name.startswith(mod_prefix + b"/")

    def filter_map(items: list[tuple[bytes, list[int], bytes]]) -> dict[bytes, tuple[list[int], bytes]]:
        out: dict[bytes, tuple[list[int], bytes]] = {}
        for name, fields, data in items:
            if is_module_path(name):
                continue
            if name in out:
                raise ValueError(f"GATE FAIL: duplicate CPIO entry in ramdisk: {name.decode('utf-8', 'replace')}")
            out[name] = (fields, data)
        return out

    stock_map = filter_map(stock_entries)
    rb_map = filter_map(readback_entries)

    allowed_changed: set[bytes] = set()
    allowed_added: set[bytes] = set()
    if allow_fstab_qcom:
        allowed_changed.add(VENDOR_DLKM_FSTAB_NAME)
    if allow_ksu_lkm:
        allowed_changed.add(b"init")
        allowed_added.update((b"init.real", b"kernelsu.ko"))

    removed = sorted(set(stock_map) - set(rb_map))
    if removed:
        raise ValueError(
            "GATE FAIL: unexpected removed ramdisk CPIO entries: "
            f"{[n.decode('utf-8', 'replace') for n in removed[:5]]}"
        )

    added = sorted(set(rb_map) - set(stock_map) - allowed_added)
    if added:
        raise ValueError(
            "GATE FAIL: unexpected added ramdisk CPIO entries: "
            f"{[n.decode('utf-8', 'replace') for n in added[:5]]}"
        )

    for name, (s_fields, s_data) in sorted(stock_map.items()):
        r_fields, r_data = rb_map[name]
        if name in allowed_changed:
            if name == VENDOR_DLKM_FSTAB_NAME:
                if (s_fields[1], s_fields[2], s_fields[3]) != (r_fields[1], r_fields[2], r_fields[3]):
                    raise ValueError("GATE FAIL: fstab.qcom mode/owner changed during packing")
                ok, _info = has_valid_vendor_dlkm_fstab_entry(
                    r_data.decode("utf-8"),
                    expected_slotselect=expected_slotselect,
                )
                if not ok:
                    raise ValueError("GATE FAIL: readback fstab.qcom missing valid /vendor_dlkm entry")
            continue
        if (s_fields[1], s_fields[2], s_fields[3]) != (r_fields[1], r_fields[2], r_fields[3]) or s_data != r_data:
            raise ValueError(
                f"GATE FAIL: unauthorized ramdisk CPIO entry modification: {name.decode('utf-8', 'replace')}"
            )


def verify_bootconfig_footer(footer: bytes) -> tuple[str, int]:
    """Validate #BOOTCONFIG trailer magic and checksum; return (text, size)."""
    if not footer.endswith(b"#BOOTCONFIG\n") or len(footer) < 20:
        raise ValueError("missing or truncated #BOOTCONFIG footer")
    bc_size, bc_csum = struct.unpack_from("<II", footer, len(footer) - 20)
    if len(footer) != bc_size + 20:
        raise ValueError("malformed #BOOTCONFIG footer size")
    payload = footer[:bc_size]
    if (sum(payload) & 0xFFFFFFFF) != bc_csum:
        raise ValueError("#BOOTCONFIG checksum mismatch")
    return payload.rstrip(b"\x00").decode("ascii"), len(footer)


def build_bootconfig_footer(text: str) -> bytes:
    """Build a Linux 5.15 #BOOTCONFIG initrd trailer."""
    raw = text.encode("ascii")
    if not raw.endswith(b"\n"):
        raw += b"\n"
    pad = 4 - (len(raw) % 4)
    payload = raw + (b"\x00" * pad)
    return payload + struct.pack("<II", len(payload), sum(payload)) + b"#BOOTCONFIG\n"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_input_file(path: Path, label: str) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError("{} is missing or is a symlink: {}".format(label, path))


def validate_output_paths(
    out: Path | None,
    report: Path | None,
    inputs: tuple[Path, ...],
    input_directories: tuple[Path, ...] = (),
) -> None:
    """Refuse aliases and existing artifacts before any output is staged."""
    input_paths = {path.resolve(strict=False) for path in inputs}
    input_roots = tuple(path.resolve(strict=False) for path in input_directories if path.is_dir())
    outputs = [("image", out), ("report", report)]
    outputs = [(label, path) for label, path in outputs if path is not None]
    resolved_outputs = [path.resolve(strict=False) for _label, path in outputs]
    if len(resolved_outputs) != len(set(resolved_outputs)):
        raise ValueError("image output and validation report paths must be different")
    for (label, path), resolved in zip(outputs, resolved_outputs):
        if resolved in input_paths:
            raise ValueError("{} output path aliases an input artifact: {}".format(label, path))
        if any(resolved.is_relative_to(root) for root in input_roots):
            raise ValueError("{} output path is inside an input directory: {}".format(label, path))
        if path.is_symlink() or path.exists():
            raise ValueError("{} output already exists; refusing to overwrite: {}".format(label, path))


def write_new_file(path: Path, data: bytes, prefix: str) -> None:
    """Atomically publish a complete new file without replacing a path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(prefix=prefix, dir=path.parent, delete=False) as stream:
            temp_path = Path(stream.name)
            stream.write(data)
        os.chmod(temp_path, 0o644)
        os.link(temp_path, path)
    except FileExistsError as error:
        raise ValueError("output path appeared during packing; refusing to overwrite: {}".format(path)) from error
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def normalized_manifest_module_set(files: list[dict]) -> dict:
    """Hash the manifest's complete regular-file set using the profile format."""
    records = []
    for row in files:
        path = row.get("path")
        digest = row.get("sha256")
        mode = row.get("mode")
        if not isinstance(path, str) or not isinstance(digest, str) or not isinstance(mode, str):
            raise ValueError("module manifest has a malformed file row")
        path_bytes = path.encode("utf-8")
        if (not path_bytes or path_bytes.startswith(b"/")
                or b".." in path_bytes.split(b"/") or b"\x00" in path_bytes):
            raise ValueError("module manifest contains an unsafe path: {!r}".format(path))
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            raise ValueError("module manifest contains an invalid SHA-256: {!r}".format(path))
        if len(mode) != 4 or any(char not in "01234567" for char in mode):
            raise ValueError("module manifest contains an invalid mode: {!r}".format(path))
        record = path_bytes + b"\x00" + digest.encode("ascii") + b"\x00" + mode.encode("ascii") + b"\n"
        records.append((path_bytes, record))
    records.sort(key=lambda entry: entry[0])
    serialized = b"".join(record for _path, record in records)
    return {
        "regular_file_count": len(records),
        "sha256": hashlib.sha256(serialized).hexdigest(),
    }


def _expected_module_directories(files: list[dict]) -> set[str]:
    result = set()
    for row in files:
        parts = PurePosixPath(row["path"]).parts[:-1]
        for length in range(1, len(parts) + 1):
            result.add("/".join(parts[:length]))
    return result


def read_verified_module_tree(root: Path, files: list[dict]) -> dict[str, bytes]:
    """Read exactly the locked files; reject residuals and unsafe tree entries."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError("module root is missing or is a symlink: {}".format(root))
    expected_files = {row["path"] for row in files}
    expected_dirs = _expected_module_directories(files)
    actual_files: set[str] = set()
    actual_dirs: set[str] = set()

    def walk(directory: Path, relative: str = "") -> None:
        try:
            entries = list(os.scandir(directory))
        except OSError as error:
            raise ValueError("cannot scan module root directory {}: {}".format(directory, error)) from error
        for entry in entries:
            child_rel = "{}/{}".format(relative, entry.name) if relative else entry.name
            child = Path(entry.path)
            if entry.is_symlink():
                raise ValueError("module source contains a symlink: {}".format(child_rel))
            if entry.is_dir(follow_symlinks=False):
                actual_dirs.add(child_rel)
                walk(child, child_rel)
            elif entry.is_file(follow_symlinks=False):
                actual_files.add(child_rel)
            else:
                raise ValueError("module source contains a non-regular entry: {}".format(child_rel))

    walk(root)
    if actual_files != expected_files:
        missing = sorted(expected_files - actual_files)
        extra = sorted(actual_files - expected_files)
        raise ValueError("module tree file set differs from manifest (missing={!r}, extra={!r})".format(
            missing, extra
        ))
    if actual_dirs != expected_dirs:
        missing = sorted(expected_dirs - actual_dirs)
        extra = sorted(actual_dirs - expected_dirs)
        raise ValueError("module tree directories differ from manifest paths (missing={!r}, extra={!r})".format(
            missing, extra
        ))

    contents: dict[str, bytes] = {}
    for row in files:
        relative = row["path"]
        path = root.joinpath(*PurePosixPath(relative).parts)
        try:
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("module source is not a regular file: {}".format(relative))
            mode = format(stat.S_IMODE(before.st_mode), "04o")
            if mode != row["mode"]:
                raise ValueError("module source mode mismatch for {}: {} != {}".format(
                    relative, mode, row["mode"]
                ))
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(path, flags)
            with os.fdopen(descriptor, "rb") as stream:
                opened = os.fstat(stream.fileno())
                if not stat.S_ISREG(opened.st_mode):
                    raise ValueError("module source changed type while reading: {}".format(relative))
                if format(stat.S_IMODE(opened.st_mode), "04o") != row["mode"]:
                    raise ValueError("module source mode changed while reading: {}".format(relative))
                data = stream.read()
            if sha256_bytes(data) != row["sha256"]:
                raise ValueError("module source SHA-256 mismatch for {}".format(relative))
            contents[relative] = data
        except OSError as error:
            raise ValueError("cannot read module source {}: {}".format(relative, error)) from error
    return contents


def parse_feature_overrides(raw_pairs: list[str] | tuple[str, ...]) -> dict[str, str]:
    """Parse repeatable --feature NAME=VALUE arguments into OPLUS_FEATURE_* keys."""
    overrides: dict[str, str] = {}
    for pair in raw_pairs:
        if "=" not in pair:
            raise ValueError("--feature must use NAME=VALUE")
        key, value = pair.split("=", 1)
        if not key or not value:
            raise ValueError("--feature must use non-empty NAME=VALUE")
        if not key.startswith("OPLUS_FEATURE_"):
            key = "OPLUS_FEATURE_" + key.upper()
        overrides[key] = value
    return overrides


def resolve_module_source(root: Path, manifest_path: Path, target: str,
                          *, native_kernel: bytes | None = None,
                          feature_overrides: dict[str, str] | None = None) -> dict:
    """Bind modules to the pinned donor, or explicitly to a native kernel Image."""
    require_input_file(manifest_path, "module manifest")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError("cannot read module manifest: {}".format(error)) from error
    archive = archive_for(target) if native_kernel is None else None
    expected_id = archive["source_id"] if archive else f"native-{target}"
    expected_hash = archive["sha256"] if archive else sha256_bytes(native_kernel)
    validation = validate_manifest(
        root,
        manifest,
        expected_target=target,
        expected_partition="boot",
        expected_image_sha256=expected_hash,
    )
    if not validation["ok"]:
        raise ValueError("module manifest validation failed: {}".format(
            json.dumps(validation, sort_keys=True)
        ))
    source = manifest["source"]
    if source.get("id") != expected_id:
        raise ValueError("module manifest source ID does not match the selected module source")
    if manifest.get("module_root") != "lib/modules/5.15":
        raise ValueError("module manifest root must be lib/modules/5.15")
    files = manifest["files"]
    module_set = normalized_manifest_module_set(files)
    ko_count = sum(1 for row in files if row["path"].endswith(".ko"))
    load_count = len(manifest["load_order"]["items"])
    dep_count = len(manifest["dependencies"]["entries"])
    if archive is not None:
        if any(archive["module_set"][k] != v for k, v in module_set.items()):
            raise ValueError("manifest normalized module set does not match the target archive pin")
        if ko_count != archive["ko_count"]:
            raise ValueError("manifest .ko count does not match the target archive pin")
        if load_count != archive["modules_load_count"]:
            raise ValueError("manifest modules.load count does not match the target archive pin")
        if dep_count != archive["modules_dep_count"]:
            raise ValueError("manifest modules.dep count does not match the target archive pin")
    else:
        from native_modules import validate_native_tree

        release = re.search(rb"Linux version (5\.15\.\d+[^\s\x00]*) ", native_kernel)
        if not release:
            raise ValueError("native kernel Image has no Linux 5.15 release banner")
        result = validate_native_tree(
            root, target, release[1].decode("ascii"),
            feature_overrides=feature_overrides,
        )
        if not result["ok"]:
            raise ValueError("native board module validation failed: {}".format(result["issues"]))
        suffix = result["kernel_vermagic_suffix"]
        if not suffix or b"\0" + release[1] + suffix.encode("ascii") + b"\0" not in native_kernel:
            raise ValueError("native module vermagic does not match the kernel Image")
    contents = read_verified_module_tree(root, files)
    return {
        "manifest": manifest,
        "validation": validation,
        "archive": archive,
        "source_id": expected_id,
        "source_sha256": expected_hash,
        "module_set": module_set,
        "contents": contents,
        "ko_count": ko_count,
        "load_count": load_count,
        "dep_count": dep_count,
    }


def make_module_cpio_entries(files: list[dict], contents: dict[str, bytes], first_ino: int):
    """Stage every manifest file at its original path with source owner 0:0."""
    entries = []
    module_root = b"lib/modules/5.15"
    directories = _expected_module_directories(files)
    directory_paths = {module_root.decode("ascii")}
    directory_paths.update("{}/{}".format(module_root.decode("ascii"), path) for path in directories)
    for path in sorted(directory_paths, key=lambda value: (value.count("/"), value.encode("utf-8"))):
        encoded = path.encode("utf-8")
        entries.append(make_dir_entry(encoded, first_ino))
        first_ino += 1
    for row in sorted(files, key=lambda item: item["path"].encode("utf-8")):
        relative = row["path"]
        name = module_root + b"/" + relative.encode("utf-8")
        data = contents[relative]
        fields = [
            first_ino,
            stat.S_IFREG | int(row["mode"], 8),
            0,
            0,
            1,
            0,
            len(data),
            0,
            0,
            0,
            0,
            len(name) + 1,
            0,
        ]
        entries.append((name, fields, data))
        first_ino += 1
    return entries


def verify_module_cpio_entries(
    entries: list[tuple[bytes, list[int], bytes]], files: list[dict], contents: dict[str, bytes]
):
    """Check path, content, mode, ownership, and control-file bytes after staging."""
    prefix = b"lib/modules/5.15"
    expected = {row["path"]: row for row in files}
    seen: dict[str, tuple[list[int], bytes]] = {}
    directories = set()
    root_seen = False
    for name, fields, data in entries:
        if name == prefix or name.startswith(prefix + b"/"):
            if name == prefix:
                if root_seen:
                    raise ValueError("staged module CPIO contains a duplicate root directory")
                root_seen = True
                if not stat.S_ISDIR(fields[1]) or fields[2] != 0 or fields[3] != 0:
                    raise ValueError("staged module CPIO root directory metadata is invalid")
                continue
            if stat.S_ISDIR(fields[1]):
                if fields[2] != 0 or fields[3] != 0:
                    raise ValueError("staged module CPIO directory owner is invalid")
                relative_directory = name[len(prefix) + 1 :].decode("utf-8")
                if relative_directory in directories:
                    raise ValueError("staged module CPIO contains a duplicate directory: {}".format(
                        relative_directory
                    ))
                directories.add(relative_directory)
                continue
            relative = name[len(prefix) + 1 :].decode("utf-8")
            if relative in seen:
                raise ValueError("staged module CPIO contains a duplicate path: {}".format(relative))
            seen[relative] = (fields, data)
    if not root_seen or set(seen) != set(expected):
        raise ValueError("staged module CPIO file set differs from manifest")
    if directories != _expected_module_directories(files):
        raise ValueError("staged module CPIO directory set differs from manifest paths")
    for relative, row in expected.items():
        fields, data = seen[relative]
        if not stat.S_ISREG(fields[1]):
            raise ValueError("staged module CPIO entry is not regular: {}".format(relative))
        if format(stat.S_IMODE(fields[1]), "04o") != row["mode"]:
            raise ValueError("staged module CPIO mode mismatch: {}".format(relative))
        if fields[2] != 0 or fields[3] != 0:
            raise ValueError("staged module CPIO owner mismatch: {}".format(relative))
        expected_sha = sha256_bytes(contents[relative])
        if sha256_bytes(data) != expected_sha:
            raise ValueError("staged module CPIO hash mismatch: {}".format(relative))
    for path in ("modules.load", "modules.dep"):
        if path in expected:
            data = seen[path][1]
            if data != contents[path]:
                raise ValueError("staged module control file changed: {}".format(path))


def verify_module_ramdisk(
    ramdisk: bytes,
    expected_footer: bytes,
    files: list[dict],
    contents: dict[str, bytes],
    allow_gz_pad: bool = False,
):
    cpio, footer = decompress_ramdisk(ramdisk)
    if allow_gz_pad and footer != expected_footer:
        trimmed = footer.lstrip(b"\x00")
        pad_len = len(footer) - len(trimmed)
        if pad_len >= 4 or trimmed != expected_footer:
            raise ValueError("ramdisk bootconfig/footer changed during packing")
    elif footer != expected_footer:
        raise ValueError("ramdisk bootconfig/footer changed during packing")
    entries = parse_cpio(cpio)
    verify_module_cpio_entries(entries, files, contents)
    return entries


def write_cmdline(header: bytearray, cmdline: str) -> None:
    raw = cmdline.encode("ascii")
    if len(raw) >= 512 + 1024:
        raise ValueError(f"Cmdline too long ({len(raw)} bytes)")
    part1 = raw[:511]
    part2 = raw[511:]
    header[64:576] = part1 + b"\x00" * (512 - len(part1))
    header[608:1632] = part2 + b"\x00" * (1024 - len(part2))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--board", required=True, choices=("findx3", "kebab"))
    ap.add_argument("--stock-summary", required=True, type=Path)
    ap.add_argument("--migration-report", "--dtb-report", dest="migration_report",
                    required=True, type=Path,
                    help="DTB validation report (dtb-report.json from build_dtb.py or legacy migration-report.json)")
    boot_base_group = ap.add_mutually_exclusive_group(required=True)
    boot_base_group.add_argument("--stock-boot", type=Path)
    boot_base_group.add_argument(
        "--base-boot",
        type=Path,
        help="verified Boot v2 container whose non-module ramdisk matches sibling ramdisk.stock",
    )
    ap.add_argument(
        "--stock-ramdisk",
        type=Path,
        help="pinned ramdisk.stock for --base-boot verification (default: sibling of --stock-summary)",
    )
    kernel_source_group = ap.add_mutually_exclusive_group(required=True)
    kernel_source_group.add_argument("--kernel-image", type=Path)
    kernel_source_group.add_argument("--donor-boot", type=Path)
    ap.add_argument("--module-root", type=Path,
                    help="extracted lib/modules/5.15 root validated by --module-manifest")
    ap.add_argument("--module-manifest", type=Path,
                    help="target-locked boot module manifest")
    ap.add_argument("--native-modules", action="store_true",
                    help="use a staged board module tree bound to --kernel-image and --vmlinux-symvers")
    ap.add_argument("--zero-boot-modules", action="store_true",
                    help="pack an empty lib/modules/5.15 ramdisk tree for a built-in (0-boot-KO) kernel Image")
    ap.add_argument("--feature", action="append", default=[], metavar="NAME=VALUE",
                    help="override board feature toggle for --native-modules (e.g. hybridswap=yes)")
    ap.add_argument("--dtb", required=True, type=Path)
    ap.add_argument("--dtc", type=str, help="dtc executable; defaults to PATH lookup")
    ap.add_argument("--enforcing", choices=("yes", "no"), default="yes")
    ap.add_argument("--strip-debug", action="store_true",
                    help="strip .debug* sections from staged .ko modules via llvm-strip")
    ap.add_argument("--llvm-strip", type=str,
                    help="llvm-strip executable (used with --strip-debug; defaults to PATH)")
    ap.add_argument("--bootconfig-profile", choices=("default", "unified", "preserve", "none"), default="default",
                    help="default preserves legacy cmdline/136B bootconfig; unified emits #BOOTCONFIG; preserve keeps --base-boot #BOOTCONFIG and cmdline; none emits pure Boot v2 without #BOOTCONFIG (relies on CONFIG_CMDLINE_EXTEND=y)")
    ap.add_argument("--cmdline-extra", action="append", default=[],
                    help="append an extra kernel cmdline token (repeatable)")
    ap.add_argument("--ksu-lkm", action="store_true",
                    help="stage KSU LKM ramdisk wrapper (requires --ksuinit and --kernelsu-ko)")
    ap.add_argument("--ksuinit", type=Path, help="ksuinit binary for --ksu-lkm")
    ap.add_argument("--kernelsu-ko", type=Path, help="kernelsu.ko module for --ksu-lkm")
    ap.add_argument("--vendor-dlkm-fstab", action="store_true",
                    help="insert first-stage ext4 /vendor_dlkm entry into ramdisk fstab.qcom")
    ap.add_argument("--vendor-dlkm-avb", choices=("match-vendor", "none", "avb"), default=None,
                    help="AVB flag policy for --vendor-dlkm-fstab (default: match-vendor)")
    ap.add_argument("--vmlinux-symvers", type=Path,
                    help="enable offline Boot (+ optional Vendor) modversions ABI CRC closure gate")
    ap.add_argument("--vendor-modules-dir", type=Path,
                    help="vendor lib/modules/5.15 directory for combined ABI gate (requires --vmlinux-symvers)")
    ap.add_argument("--allow-crc-mismatch", action="append", default=[],
                    help="pinned legacy CRC mismatch spec allowed in ABI gate (repeatable)")
    ap.add_argument("--out", type=Path)
    ap.add_argument("--report", type=Path)
    ap.add_argument("--validate-only", action="store_true",
                    help="run identity and packing gates without writing an image")
    args = ap.parse_args()
    if args.zero_boot_modules:
        if args.native_modules:
            ap.error("--zero-boot-modules cannot be combined with --native-modules")
        if args.module_root is not None or args.module_manifest is not None:
            ap.error("--zero-boot-modules cannot be combined with --module-root or --module-manifest")
        if args.kernel_image is None:
            ap.error("--zero-boot-modules requires --kernel-image")
        if args.allow_crc_mismatch:
            ap.error("--zero-boot-modules cannot use legacy CRC exceptions")
        if args.feature:
            ap.error("--feature cannot be combined with --zero-boot-modules")
    else:
        if args.module_root is None or args.module_manifest is None:
            ap.error("--module-root and --module-manifest are required unless --zero-boot-modules is set")
    if args.native_modules and (args.kernel_image is None or args.vmlinux_symvers is None):
        ap.error("--native-modules requires --kernel-image and --vmlinux-symvers")
    if args.native_modules and args.allow_crc_mismatch:
        ap.error("--native-modules cannot use legacy CRC exceptions")
    if args.feature and not args.native_modules:
        ap.error("--feature requires --native-modules")
    feature_overrides = parse_feature_overrides(args.feature)
    if args.ksu_lkm and (args.ksuinit is None or args.kernelsu_ko is None):
        ap.error("--ksu-lkm requires both --ksuinit and --kernelsu-ko")
    if not args.ksu_lkm and (args.ksuinit is not None or args.kernelsu_ko is not None):
        ap.error("--ksuinit and --kernelsu-ko require --ksu-lkm")
    if args.vendor_dlkm_avb is not None and not args.vendor_dlkm_fstab:
        ap.error("--vendor-dlkm-avb requires --vendor-dlkm-fstab")
    if args.stock_ramdisk is not None and args.base_boot is None:
        ap.error("--stock-ramdisk requires --base-boot")
    if args.bootconfig_profile == "preserve" and args.base_boot is None:
        ap.error("--bootconfig-profile preserve requires --base-boot")
    vendor_dlkm_avb_mode = args.vendor_dlkm_avb or "match-vendor"
    if args.vendor_modules_dir is not None and args.vmlinux_symvers is None:
        ap.error("--vendor-modules-dir requires --vmlinux-symvers")

    if args.validate_only and (args.out is not None or args.report is not None):
        ap.error("--validate-only cannot be combined with --out or --report")
    if not args.validate_only and args.out is None:
        ap.error("--out is required unless --validate-only is set")
    profile = profile_for(args.board)
    validate_environment(args.board, profile)
    stock_summary, _ = validate_stock_summary(args.stock_summary, args.board)
    base_boot_path = args.stock_boot if args.stock_boot is not None else args.base_boot
    base_boot_label = "stock boot image" if args.stock_boot is not None else "base boot image"
    require_input_file(base_boot_path, base_boot_label)
    stock_ramdisk_path = None
    if args.base_boot is not None:
        stock_ramdisk_path = args.stock_ramdisk or (args.stock_summary.parent / "ramdisk.stock")
        require_input_file(stock_ramdisk_path, "pinned ramdisk.stock")
    require_input_file(args.dtb, "migrated DTB")
    if args.kernel_image is not None:
        require_input_file(args.kernel_image, "explicit kernel Image")
    else:
        require_input_file(args.donor_boot, "pinned kernel donor boot image")
    stock_digest = sha256_file(base_boot_path)
    input_paths = [
        base_boot_path,
        args.dtb,
        args.stock_summary,
        args.migration_report,
    ]
    if stock_ramdisk_path is not None:
        input_paths.append(stock_ramdisk_path)
    if args.module_manifest is not None:
        input_paths.append(args.module_manifest)
    if args.kernel_image is not None:
        input_paths.append(args.kernel_image)
    else:
        input_paths.append(args.donor_boot)
    if args.ksu_lkm:
        require_input_file(args.ksuinit, "ksuinit binary")
        require_input_file(args.kernelsu_ko, "kernelsu.ko module")
        input_paths.extend([args.ksuinit, args.kernelsu_ko])
    if args.vmlinux_symvers is not None:
        require_input_file(args.vmlinux_symvers, "vmlinux.symvers")
        input_paths.append(args.vmlinux_symvers)
    input_dirs_list = []
    if args.module_root is not None:
        input_dirs_list.append(args.module_root)
    if args.vendor_modules_dir is not None:
        input_dirs_list.append(args.vendor_modules_dir)
    validate_output_paths(args.out, args.report, tuple(input_paths), tuple(input_dirs_list))

    if args.kernel_image is not None:
        kernel = args.kernel_image.read_bytes()
        validate_arm64_image(kernel)
    if args.zero_boot_modules:
        release = re.search(rb"Linux version (5\.15\.\d+[^\s\x00]*) ", kernel)
        if not release:
            raise ValueError("zero-boot-modules kernel Image has no Linux 5.15 release banner")
        empty_sha = sha256_bytes(b"")
        module_manifest = {
            "source": {"id": f"zero-boot-{args.board}", "image_sha256": sha256_bytes(kernel)},
            "module_root": "lib/modules/5.15",
            "files": [],
            "fx3_override": [],
            "load_order": {"items": [], "sha256": empty_sha, "content": ""},
            "dependencies": {"entries": [], "sha256": empty_sha, "content": ""},
        }
        module_source = {
            "manifest": module_manifest,
            "validation": {"ok": True, "status": "ZERO_BOOT_MODULES", "baseline_findings": []},
            "archive": None,
            "source_id": f"zero-boot-{args.board}",
            "source_sha256": sha256_bytes(kernel),
            "module_set": normalized_manifest_module_set([]),
            "contents": {},
            "ko_count": 0,
            "load_count": 0,
            "dep_count": 0,
        }
    else:
        module_source = resolve_module_source(
            args.module_root, args.module_manifest, args.board,
            native_kernel=kernel if args.native_modules else None,
            feature_overrides=feature_overrides or None,
        )
    module_manifest = module_source["manifest"]
    module_archive = module_source["archive"]
    module_files = module_manifest["files"]
    module_contents = module_source["contents"]
    donor = None
    donor_footer = b""
    if args.donor_boot is not None:
        donor_identity = validate_packaging_donor(args.donor_boot, args.board)
        if (donor_identity["source_id"] != module_archive["source_id"]
                or donor_identity["sha256"] != module_archive["sha256"]):
            raise ValueError("kernel donor and module manifest identify different target archives")
        donor = parse_pinned_legacy_donor(
            args.donor_boot.read_bytes(),
            expected_sha256=donor_identity["sha256"],
            expected_size=donor_identity["size"],
        )
        donor_kernel_digest = sha256_bytes(donor.kernel)
        if donor_kernel_digest != donor_identity["kernel_sha256"]:
            raise ValueError("donor kernel segment does not match the target archive identity")
        if donor_identity["kernel_release"].encode("ascii") not in donor.kernel:
            raise ValueError("donor kernel release string does not match the pinned 5.15 archive")
        donor_cpio, donor_footer = decompress_ramdisk(donor.ramdisk)
        if not donor_cpio:
            raise ValueError("pinned kernel donor contains an empty ramdisk")
        kernel = donor.kernel
        kernel_source_mode = "pinned-donor"
        kernel_input_sha256 = donor_kernel_digest
    else:
        kernel_source_mode = "explicit-image"
        kernel_input_sha256 = sha256_bytes(kernel)

    stock_identity = stock_summary["boot_container"]
    if args.stock_boot is not None:
        if args.stock_boot.stat().st_size != stock_identity["size"] or stock_digest != stock_identity["sha256"]:
            raise ValueError("stock boot input does not match the boot pinned in stock-summary.json")
    migration = validate_migration_report(
        args.migration_report,
        args.board,
        stock_summary,
        args.dtb,
        args.dtc,
    )
    stock_blob = base_boot_path.read_bytes()
    stock = parse_strict_boot_v2(stock_blob)
    if args.base_boot is not None:
        os_ver = struct.unpack_from("<I", stock_blob, 44)[0]
        expected_os_ver = int(str(stock_identity["os_version"]), 0)
        if stock.page_size != stock_identity["page_size"] or os_ver != expected_os_ver:
            raise ValueError(
                f"base boot container header mismatch (page_size={stock.page_size}, os_version={os_ver:#x})"
            )
    new_dtb = args.dtb.read_bytes()
    if sha256_bytes(new_dtb) != migration["out_dtb_sha256"]:
        raise ValueError("DTB changed after verification")
    stock_cpio, stock_footer = decompress_ramdisk(stock.ramdisk)
    stock_entries = parse_cpio(stock_cpio)
    if stock_ramdisk_path is not None:
        pinned_cpio, _pinned_footer = decompress_ramdisk(stock_ramdisk_path.read_bytes())
        pinned_entries = parse_cpio(pinned_cpio)
        verify_ramdisk_cpio_diff(
            pinned_entries,
            stock_entries,
            allow_fstab_qcom=False,
            allow_ksu_lkm=False,
        )
    # Preserve stock init/fstab/AVB entries and replace only the exact module subtree.
    module_prefix = b"lib/modules/5.15"
    merged: list[tuple[bytes, list[int], bytes]] = [
        entry for entry in stock_entries
        if entry[0] != module_prefix and not entry[0].startswith(module_prefix + b"/")
    ]
    existing_names = {e[0] for e in merged}
    if len(existing_names) != len(merged):
        raise ValueError("stock ramdisk contains duplicate CPIO paths")
    max_ino = max((e[1][0] for e in merged), default=1000) + 1

    for d in (b"lib", b"lib/modules"):
        if d not in existing_names:
            merged.append(make_dir_entry(d, max_ino))
            existing_names.add(d)
            max_ino += 1
    for path, fields, _data in merged:
        if path in (b"lib", b"lib/modules") and not stat.S_ISDIR(fields[1]):
            raise ValueError("stock ramdisk module parent is not a directory: {}".format(path.decode()))
    staged_contents = dict(module_contents)
    pre_strip_ko_bytes = sum(len(d) for p, d in staged_contents.items() if p.endswith(".ko"))
    strip_cache: dict[str, bytes] = {}
    llvm_strip_bin = resolve_llvm_strip(args.llvm_strip) if args.strip_debug else None
    if args.strip_debug:
        for rel, data in list(staged_contents.items()):
            if rel.endswith(".ko"):
                staged_contents[rel] = strip_ko_debug(llvm_strip_bin, data, rel, strip_cache)
    post_strip_ko_bytes = sum(len(d) for p, d in staged_contents.items() if p.endswith(".ko"))

    expected_slotselect = bool(int(stock_summary["ab_slots"]) > 0)
    vendor_dlkm_fstab_info = None
    if args.vendor_dlkm_fstab:
        merged, vendor_dlkm_fstab_info = apply_vendor_dlkm_fstab_overlay(
            merged,
            avb_mode=vendor_dlkm_avb_mode,
            expected_slotselect=expected_slotselect,
        )

    if args.ksu_lkm:
        ksuinit_bytes = args.ksuinit.read_bytes()
        kernelsu_bytes = args.kernelsu_ko.read_bytes()
        parse_elf64_ko(kernelsu_bytes)
        if args.strip_debug:
            kernelsu_bytes = strip_ko_debug(llvm_strip_bin, kernelsu_bytes, "kernelsu.ko", strip_cache)
        merged, max_ino = apply_ksu_lkm_overlay(merged, ksuinit_bytes, kernelsu_bytes, max_ino)

    module_entries = make_module_cpio_entries(module_files, staged_contents, max_ino)
    verify_module_cpio_entries(module_entries, module_files, staged_contents)
    merged.extend(module_entries)
    staged_module_set = normalized_manifest_module_set(module_files)
    if staged_module_set != module_source["module_set"]:
        raise ValueError("staged module set does not match its target archive lock")
    load_mods = module_manifest["load_order"]["items"]

    # Rebuild cpio + gzip
    trailer_fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(TRAILER) + 1, 0]
    new_cpio = b"".join(build_cpio_record(n, f, d) for n, f, d in merged) + build_cpio_record(
        TRAILER, trailer_fields, b""
    )
    new_rd_gz = subprocess.run(
        ["gzip", "-9", "-n", "-c"],
        input=new_cpio,
        stdout=subprocess.PIPE,
        check=True,
    ).stdout
    if args.bootconfig_profile == "none":
        bc_footer = b""
        bc_footer_source = "none"
        new_ramdisk = new_rd_gz
    elif args.bootconfig_profile == "unified":
        bc_footer = build_bootconfig_footer(build_unified_bootconfig_text(args.enforcing))
        bc_footer_source = "generated-unified"
        gz_pad = b"\x00" * (-len(new_rd_gz) % 4)
        new_ramdisk = new_rd_gz + gz_pad + bc_footer
    elif args.bootconfig_profile == "preserve":
        trimmed_footer = stock_footer.lstrip(b"\x00")
        verify_bootconfig_footer(trimmed_footer)
        bc_footer = trimmed_footer
        bc_footer_source = "preserved-base-boot"
        gz_pad = b"\x00" * (-len(new_rd_gz) % 4)
        new_ramdisk = new_rd_gz + gz_pad + bc_footer
    elif stock_footer:
        bc_footer = stock_footer
        bc_footer_source = "stock-ramdisk"
        new_ramdisk = new_rd_gz + bc_footer
    else:
        bc_text = (
            'kernel.firmware_class.path = "/vendor/firmware,/vendor/firmware_mnt/image,/odm/firmware"\n'
            'kernel.log_buf_len = "4M"\n'
        )
        bc_footer = build_bootconfig_footer(bc_text)
        bc_footer_source = "generated-default"
        new_ramdisk = new_rd_gz + bc_footer
    verify_module_ramdisk(
        new_ramdisk,
        bc_footer,
        module_files,
        staged_contents,
        allow_gz_pad=(args.bootconfig_profile in ("unified", "preserve")),
    )

    if args.bootconfig_profile == "none":
        cmdline_tokens = list(UNIFIED_CMDLINE_TOKENS_NO_BOOTCONFIG)
        if args.enforcing != "yes":
            cmdline_tokens.append("androidboot.selinux=permissive")
        for tok in args.cmdline_extra:
            if tok == "bootconfig":
                raise ValueError("--bootconfig-profile none forbids 'bootconfig' in --cmdline-extra")
            if tok not in cmdline_tokens:
                cmdline_tokens.append(tok)
        cmdline = " ".join(cmdline_tokens)
    elif args.bootconfig_profile == "unified":
        cmdline_tokens = list(UNIFIED_CMDLINE_TOKENS) + list(args.cmdline_extra)
        cmdline = " ".join(cmdline_tokens)
    elif args.bootconfig_profile == "preserve":
        cmdline_tokens = list(stock.cmdline.split())
        if "bootconfig" not in cmdline_tokens:
            raise ValueError("preserved base-boot cmdline is missing 'bootconfig' token")
        for tok in args.cmdline_extra:
            if tok not in cmdline_tokens:
                cmdline_tokens.append(tok)
        cmdline = " ".join(cmdline_tokens)
    else:
        # Build cmdline: strip 4.19-only earlycon/console/vfb/rtb tokens that can
        # fault on unclocked UART MMIO in 5.15, then append required 5.15 flags.
        drop_prefixes = (
            "console=ttyMSM0",
            "earlycon=msm_geni_serial",
            "androidboot.console=ttyMSM0",
            "video=vfb:",
            "msm_rtb.filter=",
        )
        tokens = [
            tok for tok in stock.cmdline.split()
            if not any(tok.startswith(p) for p in drop_prefixes)
        ]
        cmdline = " ".join(tokens)
        add_flags = [
            "sm8250.ufs_no_pm=1",
            "sm8250.selinux_lazy_label=1",
            "androidboot.boot_devices=soc/1d84000.ufshc",
            "androidboot.vbmeta.device_state=unlocked",
            "sm8250.odm_manifest_dsds=1",
            "printk.devkmsg=on",
            "log_buf_len=1M",
            "panic=5",
            "bootconfig",
        ]
        if args.enforcing != "yes":
            add_flags.append("androidboot.selinux=permissive")
        add_flags.extend(args.cmdline_extra)
        for flag in add_flags:
            if "=" in flag:
                key = flag.split("=", 1)[0]
                if f"{key}=" not in cmdline:
                    cmdline = f"{cmdline} {flag}"
            else:
                if flag not in cmdline.split():
                    cmdline = f"{cmdline} {flag}"

    packed = build_boot_v2(
        stock_blob,
        kernel=kernel,
        ramdisk=new_ramdisk,
        second=stock.second,
        recovery_dtbo=stock.recovery_dtbo,
        dtb=new_dtb,
        cmdline=cmdline,
    )
    readback = verify_boot_v2_roundtrip(
        packed,
        kernel=kernel,
        ramdisk=new_ramdisk,
        second=stock.second,
        recovery_dtbo=stock.recovery_dtbo,
        dtb=new_dtb,
        cmdline=cmdline,
    )

    if len(packed) > BOOT_CAP_BYTES:
        raise SystemExit(
            f"GATE FAIL: image size {len(packed)} exceeds 96 MiB cap ({BOOT_CAP_BYTES})"
        )

    rb_cpio, _rb_footer = decompress_ramdisk(readback.ramdisk)
    rb_entries = parse_cpio(rb_cpio)
    bad_modes = check_cpio_modes(rb_entries)
    if bad_modes:
        raise ValueError(f"GATE FAIL: invalid CPIO modes detected: {bad_modes[:5]}")
    verify_ramdisk_cpio_diff(
        stock_entries,
        rb_entries,
        allow_fstab_qcom=args.vendor_dlkm_fstab,
        allow_ksu_lkm=args.ksu_lkm,
        expected_slotselect=expected_slotselect if args.vendor_dlkm_fstab else None,
    )

    if args.bootconfig_profile == "none":
        if _rb_footer:
            raise ValueError(f"GATE FAIL: unexpected ramdisk trailer under --bootconfig-profile none ({len(_rb_footer)} B)")
        if "bootconfig" in cmdline.split():
            raise ValueError("GATE FAIL: cmdline must not contain 'bootconfig' under --bootconfig-profile none")
        if len(cmdline.encode("ascii")) > 511:
            raise ValueError(f"GATE FAIL: cmdline exceeds 511 bytes ({len(cmdline)} B)")
        if "hb_ms" in cmdline:
            raise ValueError("GATE FAIL: cmdline must not contain hb_ms")
    else:
        bc_text_verified, _bc_len = verify_bootconfig_footer(bc_footer)
        if args.bootconfig_profile in ("unified", "preserve"):
            if len(readback.ramdisk) % 4 != 0:
                raise ValueError("GATE FAIL: ramdisk size is not 4-byte aligned for #BOOTCONFIG")
            if len(cmdline.encode("ascii")) > 511:
                raise ValueError(f"GATE FAIL: cmdline exceeds 511 bytes ({len(cmdline)} B)")
            if "hb_ms" in bc_text_verified or "hb_ms" in cmdline:
                raise ValueError("GATE FAIL: bootconfig/cmdline must not contain hb_ms")

    boot_ko_elfs: dict[str, dict] = {}
    debug_offenders: list[str] = []
    if args.strip_debug or args.vmlinux_symvers is not None:
        mod_prefix_b = b"lib/modules/5.15/"
        for ename, _efields, edata in rb_entries:
            if not ename.endswith(b".ko"):
                continue
            info = parse_elf64_ko(edata)
            if args.strip_debug and (info["debug_sections"] or not info["has_symtab"]):
                debug_offenders.append(ename.decode("utf-8", errors="replace"))
            if ename.startswith(mod_prefix_b):
                rel_mod = ename[len(mod_prefix_b) :].decode("utf-8")
                if "/" not in rel_mod:
                    boot_ko_elfs[rel_mod] = info
        if debug_offenders:
            raise ValueError(f"GATE FAIL: .ko debug sections or missing symtab: {debug_offenders[:5]}")

    abi_report = None
    if args.vmlinux_symvers is not None:
        vmlinux_crcs = load_vmlinux_symvers(args.vmlinux_symvers)
        if args.native_modules:
            # First stage cannot use providers loaded later from vendor.
            if len(boot_ko_elfs) != module_source["ko_count"] or any(
                not info["versions"] or not info["has_symtab"] for info in boot_ko_elfs.values()
            ):
                raise ValueError("native boot requires flat modules with modversions and symbol tables")
            boot_abi = evaluate_abi_closure(vmlinux_crcs, boot_ko_elfs)
            if not boot_abi["ok"]:
                raise ValueError("native boot ABI closure failed: {}".format(boot_abi))
        vendor_ko_elfs: dict[str, dict] = {}
        if args.vendor_modules_dir is not None:
            vendor_raw = load_vendor_module_dir(args.vendor_modules_dir)
            vendor_ko_elfs = {k: parse_elf64_ko(v) for k, v in vendor_raw.items()}
        abi_report = evaluate_abi_closure(
            vmlinux_crcs,
            boot_ko_elfs,
            vendor_ko_elfs=vendor_ko_elfs,
            allowed_mismatches=set(args.allow_crc_mismatch),
        )
        if not abi_report["ok"]:
            raise ValueError(
                "GATE FAIL: ABI CRC closure failed (missing={}, unexpected_crc={})".format(
                    abi_report["missing"][:5], abi_report["unexpected_crc_mismatches"][:5]
                )
            )

    report = {
        "board": args.board,
        "device_model": profile["device_model"],
        "project_id": stock_summary["project_id"],
        "ab_slots": stock_summary["ab_slots"],
        "partition": stock_summary["partition"],
        "stock_identity_sha256": stock_summary["stock_identity_sha256"],
        "stock_boot_sha256": stock_digest,
        "module_source_mode": (
            "zero-boot-modules"
            if args.zero_boot_modules
            else ("native" if args.native_modules else "pinned-donor")
        ),
        "feature_overrides": feature_overrides,
        "module_source_id": module_source["source_id"],
        "module_source_image_sha256": module_source["source_sha256"],
        "module_manifest_status": module_source["validation"]["status"],
        "module_manifest_baseline_findings": module_source["validation"]["baseline_findings"],
        "module_source_file_count": module_source["module_set"]["regular_file_count"],
        "module_source_set_sha256": module_source["module_set"]["sha256"],
        "module_ko_count": module_source["ko_count"],
        "module_override_paths": [row["path"] for row in module_manifest["fx3_override"]],
        "modules_load_count": module_source["load_count"],
        "modules_load_sha256": module_manifest["load_order"]["sha256"],
        "modules_load_order": load_mods,
        "modules_dep_count": module_source["dep_count"],
        "modules_dep_sha256": module_manifest["dependencies"]["sha256"],
        "kernel_donor_boot_sha256": donor_identity["sha256"] if donor is not None else None,
        "kernel_donor_header_id": donor.boot_id.hex() if donor is not None else None,
        "kernel_donor_computed_header_id": donor.expected_boot_id.hex() if donor is not None else None,
        "kernel_donor_header_id_valid": donor.boot_id_valid if donor is not None else None,
        "migration_report_target": migration["target"],
        "dtb_source_mode": migration.get("source_mode", "legacy-dt-migrate"),
        "migrated_dtb_sha256": migration["out_dtb_sha256"],
        "out_image": args.out.name if args.out is not None else None,
        "out_sha256": sha256_bytes(packed),
        "out_readback_sha256": None,
        "out_size": len(packed),
        "image_written": not args.validate_only,
        "headroom_bytes": BOOT_CAP_BYTES - len(packed),
        "kernel_size": len(kernel),
        "kernel_source": kernel_source_mode,
        "kernel_input_sha256": kernel_input_sha256,
        "kernel_sha256": sha256_bytes(kernel),
        "kernel_roundtrip_sha256": sha256_bytes(readback.kernel),
        "kernel_readback_sha256": None,
        "kernel_sha256_matches_input": sha256_bytes(readback.kernel) == kernel_input_sha256,
        "ramdisk_size": len(new_ramdisk),
        "ramdisk_sha256": sha256_bytes(new_ramdisk),
        "dtb_size": len(new_dtb),
        "dtb_sha256": sha256_bytes(new_dtb),
        "second_size": len(stock.second),
        "second_sha256": sha256_bytes(stock.second),
        "recovery_dtbo_size": len(stock.recovery_dtbo),
        "recovery_dtbo_sha256": sha256_bytes(stock.recovery_dtbo),
        "boot_id": readback.boot_id.hex(),
        "boot_id_valid": readback.boot_id_valid,
        "header_size": readback.header_size,
        "bootconfig": {
            "source": bc_footer_source,
            "stock_footer_size": len(stock_footer),
            "kernel_donor_footer_size": len(donor_footer),
            "kernel_donor_footer_sha256": sha256_bytes(donor_footer) if donor is not None else None,
            "kernel_donor_footer_disables_audit": b"kernel.audit = 0" in donor_footer,
            "output_footer_size": len(bc_footer),
            "output_footer_sha256": sha256_bytes(bc_footer),
            "output_disables_kernel_audit": b"kernel.audit = 0" in bc_footer,
        },
        "module_tree_roundtrip_matches": True,
        "enforcing": args.enforcing,
        "strip_debug": args.strip_debug,
        "pre_strip_ko_bytes": pre_strip_ko_bytes,
        "post_strip_ko_bytes": post_strip_ko_bytes,
        "bootconfig_profile": args.bootconfig_profile,
        "ksu_lkm": args.ksu_lkm,
        "vendor_dlkm_fstab": vendor_dlkm_fstab_info,
        "abi_closure": abi_report,
        "cmdline": cmdline,
        "gates": {
            "target_identity_match": migration["target"] == args.board,
            "stock_boot_matches_summary": (
                stock_digest == stock_identity["sha256"]
                if args.stock_boot is not None
                else None
            ),
            "base_boot_ramdisk_matches_stock": True if args.base_boot is not None else None,
            "migration_identity_matches_stock": (
                migration["stock_identity_sha256"] == stock_summary["stock_identity_sha256"]
                if migration.get("schema_version") == 1
                else (
                    migration.get("source_mode") == "in-tree-dts"
                    and migration["project_id"] == stock_summary["project_id"]
                    and migration["fdtoverlay_check"] == "PASS"
                    and migration["stock_dtbo_sha256"] == stock_summary["dtbo"]["sha256"]
                )
            ),
            "kernel_donor_matches_archive": donor is None or (
                donor_identity["source_id"] == module_archive["source_id"]
                and donor_identity["sha256"] == module_archive["sha256"]
                and donor_kernel_digest == donor_identity["kernel_sha256"]
            ),
            "module_manifest_source_matches_target": (
                module_manifest["source"]["id"] == module_source["source_id"]
                and module_manifest["source"]["image_sha256"] == module_source["source_sha256"]
            ),
            "module_manifest_module_set_matches_archive": (
                all(module_archive["module_set"][k] == v for k, v in module_source["module_set"].items())
                if module_archive else None
            ),
            "native_board_modules_verified": True if args.native_modules else None,
            "zero_boot_modules_verified": True if args.zero_boot_modules else None,
            "module_manifest_validation_ok": module_source["validation"]["ok"],
            "module_tree_roundtrip_matches": True,
            "modules_load_dep_exact": (
                True
                if args.zero_boot_modules
                else (
                    module_contents["modules.load"] == module_manifest["load_order"]["content"].encode("utf-8")
                    and module_contents["modules.dep"] == module_manifest["dependencies"]["content"].encode("utf-8")
                )
            ),
            "size_under_96mib": len(packed) <= BOOT_CAP_BYTES,
            "module_paths_unique": len({row["path"] for row in module_files}) == len(module_files),
            "bootconfig_present": bc_footer.endswith(b"#BOOTCONFIG\n") and "bootconfig" in cmdline.split(),
            "bootconfig_absent_clean": (
                (_rb_footer == b"" and "bootconfig" not in cmdline.split())
                if args.bootconfig_profile == "none"
                else None
            ),
            "cmdline_under_512b": len(cmdline.encode("ascii")) <= 511,
            "zero_bad_cpio_modes": len(bad_modes) == 0,
            "ramdisk_non_module_diff_clean": True,
            "vendor_dlkm_fstab_valid": True if args.vendor_dlkm_fstab else None,
            "zero_debug_sections": (len(debug_offenders) == 0) if args.strip_debug else None,
            "abi_closure_ok": abi_report["ok"] if abi_report is not None else None,
            "boot_v2_roundtrip_matches": True,
            "kernel_sha256_matches_input": sha256_bytes(readback.kernel) == kernel_input_sha256,
        },
    }
    if args.validate_only:
        report["gates"]["image_not_written"] = True
    else:
        write_new_file(args.out, packed, ".boot-pack-")
        try:
            file_readback = args.out.read_bytes()
            disk_readback = verify_boot_v2_roundtrip(
                file_readback,
                kernel=kernel,
                ramdisk=new_ramdisk,
                second=stock.second,
                recovery_dtbo=stock.recovery_dtbo,
                dtb=new_dtb,
                cmdline=cmdline,
            )
            report["out_readback_sha256"] = sha256_bytes(file_readback)
            report["kernel_readback_sha256"] = sha256_bytes(disk_readback.kernel)
            report["kernel_sha256_matches_input"] = (
                report["kernel_readback_sha256"] == kernel_input_sha256
            )
            disk_rb_entries = verify_module_ramdisk(
                disk_readback.ramdisk,
                bc_footer,
                module_files,
                staged_contents,
                allow_gz_pad=(args.bootconfig_profile in ("unified", "preserve")),
            )
            verify_ramdisk_cpio_diff(
                stock_entries,
                disk_rb_entries,
                allow_fstab_qcom=args.vendor_dlkm_fstab,
                allow_ksu_lkm=args.ksu_lkm,
                expected_slotselect=expected_slotselect if args.vendor_dlkm_fstab else None,
            )
            report["gates"]["boot_v2_roundtrip_matches"] = True
            report["gates"]["module_tree_roundtrip_matches"] = True
            report["gates"]["kernel_sha256_matches_input"] = report["kernel_sha256_matches_input"]
            report["image_written"] = True
            if args.report is not None:
                write_new_file(
                    args.report,
                    (json.dumps(report, indent=2) + "\n").encode("utf-8"),
                    ".boot-report-",
                )
        except Exception:
            args.out.unlink(missing_ok=True)
            raise
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, struct.error, subprocess.SubprocessError) as error:
        print("error: {}".format(error), file=sys.stderr)
        sys.exit(2)
