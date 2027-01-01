#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Export and self-check an SM8250 Linux 5.15 kernel-bundle (Schema v1).

Produces a versioned directory (and optional .tar.zst + .sha256 archive)
compatible with ~/coloros_port/portkit/lib/vendor_kernel_gate.py:

  <bundle_id>/
  ├── manifest.json
  ├── boot_noksu.img      (optional; at least one boot variant required)
  ├── boot_ksu.img        (optional)
  ├── dtbo.img            (only when --dtbo is supplied; default dtbo.mode=stock)
  ├── vmlinux.symvers
  └── vendor/
      ├── bin/init.{qcom.post_boot,sm8250-post-boot,kernel.post_boot-kona*}.sh
      ├── etc/{cgroups.json,task_profiles.json,init/init.sm8250-sched.rc}
      ├── etc/perf/targetresourceconfigs.xml
      ├── bin/{vendor_modprobe.sh,init.class_main.sh}
      ├── etc/init/init.sm8250-5.15.rc
      ├── etc/selinux/vendor_service_contexts        (if present)
      ├── etc/wifi/qca{6390,6490}/WCNSS_qcom_cfg.ini (if present)
      ├── firmware/wlan/qca_cld/.../WCNSS_qcom_cfg.ini (if present)
      └── lib/modules/5.15/{*.ko,modules.*}

Reuses boot_v2.py, elf_abi.py, and pack_boot.py from tools/sm8250/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parents[1]
sys.path.insert(0, str(SCRIPT_DIR))

from merge_perf_target_configs import (  # noqa: E402
    merge_perf_boost_configs,
    merge_target_resource_configs,
)
from patch_qcom_post_boot import GUARD_BLOCK, patch_post_boot_text  # noqa: E402
from boot_v2 import parse_boot_v2  # noqa: E402
from elf_abi import (  # noqa: E402
    evaluate_abi_closure,
    load_vmlinux_symvers,
    parse_elf64_ko,
    resolve_llvm_strip,
    strip_ko_debug,
)
from pack_boot import (  # noqa: E402
    BOOT_CAP_BYTES,
    VENDOR_DLKM_FSTAB_NAME,
    decompress_ramdisk,
    has_valid_vendor_dlkm_fstab_entry,
    parse_cpio,
)

SCHEMA_VERSION = 1
SERIES = "5.15"
MODULE_SUBDIR = f"lib/modules/{SERIES}"

BOARD_TO_DEVICE = {
    "kebab": {"device": "OnePlus8T", "project_id": 19805, "soc": "SM8250", "ab_slots": 1},
    "findx3": {"device": "OP4E5D", "project_id": 20061, "soc": "SM8250", "ab_slots": 0},
}


def _expected_slotselect_for_device(device: str) -> bool | None:
    for meta in BOARD_TO_DEVICE.values():
        if meta["device"] == device:
            return bool(meta["ab_slots"] > 0)
    return None

# Stock vendor/etc/data/netmgr_config.xml is preserved untouched because
# qrtr_mhi clears SDX55M WDA TLV 0x1d (coalescing_info) by default.
DEFAULT_NETMGR_ALLOWLIST: frozenset[str] = frozenset()
FORBIDDEN_SHA256_MAP = {
    f"{MODULE_SUBDIR}/mhi_pci_generic.ko": [
        "5fb69df35d3e204913e460dad76f08059c54e65c215348636455660b91bfec34",
    ],
}

# Shared across kernel series. Use the same labels as the native vendor
# installation, including on older images which lack the dispatcher.
_SHELL = (0, 2000, "0755", "vendor_qti_init_shell_exec")
_CONFIG = (0, 0, "0644", "vendor_configs_file")
QCOM_POST_BOOT = "bin/init.qcom.post_boot.sh"
PERF_TARGET = "etc/perf/targetresourceconfigs.xml"
PERF_BOOST = "etc/perf/perfboostsconfig.xml"
SCHEDULER_PATHS = {
    QCOM_POST_BOOT: _SHELL,
    "bin/init.sm8250-post-boot.sh": _SHELL,
    "bin/init.kernel.post_boot-kona.sh": _SHELL,
    "bin/init.kernel.post_boot-kona-6.18.sh": _SHELL,
    "etc/init/init.sm8250-sched.rc": _CONFIG,
    PERF_TARGET: _CONFIG,
    PERF_BOOST: _CONFIG,
    "etc/cgroups.json": (0, 0, "0644", "vendor_cgroup_desc_file"),
    "etc/task_profiles.json": (0, 0, "0644", "vendor_task_profiles_file"),
}

REQUIRED_VENDOR_PATHS = (
    MODULE_SUBDIR,
    "etc/init/init.sm8250-5.15.rc",
    "bin/vendor_modprobe.sh",
    "bin/init.class_main.sh",
)
OPTIONAL_VENDOR_PATHS = (
    "etc/selinux/vendor_service_contexts",
    "etc/wifi/qca6390/WCNSS_qcom_cfg.ini",
    "etc/wifi/qca6490/WCNSS_qcom_cfg.ini",
    "firmware/wlan/qca_cld/WCNSS_qcom_cfg.ini",
    "firmware/wlan/qca_cld/qca6390/WCNSS_qcom_cfg.ini",
    "firmware/wlan/qca_cld/qca6490/WCNSS_qcom_cfg.ini",
    "firmware/wlan/qca_cld/qca_cld3_wlan/WCNSS_qcom_cfg.ini",
)

SIBLING_EXTRACT_EROFS = REPO_ROOT.parent / "coloros_port/bin/Linux/x86_64/extract.erofs"

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
_MODE_RE = re.compile(r"^0[0-7]{3}$")
_SELINUX_RE = re.compile(r"^u:object_r:[a-zA-Z0-9_-]+:s0(?::[a-zA-Z0-9.,]+)?$")
_FORBIDDEN_KEY_SUBSTR = ("serial", "imei", "keybox", "token", "cookie", "fingerprint")


class BundleError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def scheduler_payload(vroot: Path) -> dict[str, bytes]:
    """Preserve the board's stock 4.19 inputs, even on a re-export."""
    common = REPO_ROOT / "boards/common/vendor"

    def regular(base: Path, rel: str) -> Path:
        path = base
        for part in PurePosixPath(rel).parts:
            path = path / part
            if path.is_symlink():
                raise BundleError(f"symlink in scheduler input: {path}")
        if not path.is_file():
            raise BundleError(f"missing scheduler input: {path}")
        return path

    try:
        files = {rel: regular(common, rel).read_bytes() for rel in SCHEDULER_PATHS
                 if rel not in (QCOM_POST_BOOT, PERF_TARGET, PERF_BOOST)}
        script, _ = patch_post_boot_text(regular(vroot, QCOM_POST_BOOT).read_text(encoding="utf-8"))
        if GUARD_BLOCK not in script:
            raise BundleError("incomplete stock post-boot guard")
        files[QCOM_POST_BOOT] = script.encode()
        perf = merge_target_resource_configs(
            regular(vroot, PERF_TARGET).read_text(encoding="utf-8"),
            [regular(common, f"etc/perf/{series}/targetresourceconfigs.xml")
             for series in ("5.15", "6.18")],
        )
        kernels = {entry.get("Kernel") for entry in ET.fromstring(perf).findall("PerfResources/Config")}
        if not {"4.19", "5.15", "6.18"} <= kernels:
            raise BundleError("missing kernel-specific Perf HAL resources")
        files[PERF_TARGET] = perf.encode()
        boost = merge_perf_boost_configs(
            regular(vroot, PERF_BOOST).read_text(encoding="utf-8"),
            [regular(common, f"etc/perf/{series}/perfboostsconfig.xml")
             for series in ("5.15", "6.18")],
        )
        boost_kernels = {entry.get("Kernel") for entry in ET.fromstring(boost).findall("PerfBoost/Config")}
        if not {"4.19", "5.15", "6.18"} <= boost_kernels:
            raise BundleError("missing kernel-specific Perf HAL boost configs")
        files[PERF_BOOST] = boost.encode()
        return files
    except (OSError, ValueError, ET.ParseError) as exc:
        raise BundleError(f"invalid scheduler input: {exc}") from exc


def _safe_rel(raw: str, label: str) -> str:
    if not isinstance(raw, str) or not raw or raw.startswith("/") or "\\" in raw:
        raise BundleError(f"{label}: invalid POSIX relative path {raw!r}")
    parts = PurePosixPath(raw).parts
    if not parts or any(p in (".", "..") for p in parts):
        raise BundleError(f"{label}: unsafe traversal in path {raw!r}")
    return "/".join(parts)


def _check_no_forbidden_keys(obj: Any, prefix: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            low = str(k).lower()
            if any(bad in low for bad in _FORBIDDEN_KEY_SUBSTR):
                raise BundleError(f"manifest contains forbidden key {prefix}{k!r}")
            _check_no_forbidden_keys(v, f"{prefix}{k}.")
    elif isinstance(obj, list):
        for item in obj:
            _check_no_forbidden_keys(item, prefix)


def _resolve_extract_erofs(explicit: str | None) -> Path:
    candidates: list[str] = []
    if explicit:
        candidates.append(explicit)
    env_bin = os.environ.get("EXTRACT_EROFS", "").strip()
    if env_bin:
        candidates.append(env_bin)
    which_bin = shutil.which("extract.erofs")
    if which_bin:
        candidates.append(which_bin)
    port_dir = os.environ.get("COLOROS_PORT_DIR", "").strip()
    if port_dir:
        candidates.append(str(Path(port_dir) / "bin/Linux/x86_64/extract.erofs"))
    if SIBLING_EXTRACT_EROFS.is_file():
        candidates.append(str(SIBLING_EXTRACT_EROFS))

    for cand in candidates:
        p = Path(cand)
        if p.is_file() and os.access(p, os.X_OK):
            return p
        if explicit and cand == explicit:
            raise BundleError(f"extract.erofs is not executable: {p}")
    raise BundleError("extract.erofs not found; pass --extract-erofs or set EXTRACT_EROFS / PATH")


def _find_llvm_strip(explicit: str | None) -> str | None:
    if explicit:
        return resolve_llvm_strip(explicit)
    env_strip = os.environ.get("LLVM_STRIP", "").strip()
    if env_strip:
        return resolve_llvm_strip(env_strip)
    which_strip = shutil.which("llvm-strip")
    if which_strip:
        return which_strip
    llvm_bin = os.environ.get("LLVM_BIN", "").strip()
    if llvm_bin:
        cand = Path(llvm_bin) / "llvm-strip"
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def _parse_build_metadata(kdir: Path | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not kdir:
        return out
    meta = kdir / "build-metadata.txt"
    if meta.is_file():
        for ln in meta.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in ln and not ln.startswith("#"):
                k, v = ln.split("=", 1)
                out[k.strip()] = v.strip()
    return out


def _git_info(repo: Path) -> tuple[str, bool]:
    commit = subprocess.check_output(
        ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True
    ).strip()
    status = subprocess.check_output(
        ["git", "-C", str(repo), "status", "--porcelain"], text=True
    ).strip()
    return commit, bool(status)


def _unescape_fc_pattern(pattern: str) -> str:
    return re.sub(r"\\(.)", r"\1", pattern)


def _parse_erofs_metadata(cfg_dir: Path, root_name: str) -> tuple[dict[str, tuple[int, int, str]], dict[str, str]]:
    fs_files = sorted(cfg_dir.glob("*_fs_config"))
    fc_files = sorted(cfg_dir.glob("*_file_contexts"))
    if not fs_files or not fc_files:
        raise BundleError(f"extract.erofs metadata missing under {cfg_dir}")

    fs_prefix = f"{root_name}/"
    fc_prefix = f"/{root_name}/"

    fs_map: dict[str, tuple[int, int, str]] = {}
    for ln in fs_files[0].read_text(encoding="utf-8").splitlines():
        parts = ln.split()
        if len(parts) < 4:
            continue
        key = parts[0]
        if key.startswith(fs_prefix):
            rel = key[len(fs_prefix):]
        elif key == root_name:
            continue
        else:
            continue
        mode_raw = parts[3]
        if len(mode_raw) == 3:
            mode_raw = "0" + mode_raw
        if not _MODE_RE.match(mode_raw):
            continue
        fs_map[rel] = (int(parts[1]), int(parts[2]), mode_raw)

    fc_map: dict[str, str] = {}
    for ln in fc_files[0].read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 2:
            continue
        lit = _unescape_fc_pattern(parts[0])
        if lit.startswith(fc_prefix):
            rel = lit[len(fc_prefix):]
            fc_map[rel] = parts[-1]
    return fs_map, fc_map


def _verify_bootconfig_footer(footer: bytes) -> tuple[str, int]:
    """Validate #BOOTCONFIG trailer allowing 0..3 leading NUL alignment bytes."""
    if not footer.endswith(b"#BOOTCONFIG\n") or len(footer) < 20:
        raise BundleError("Boot v2 ramdisk missing #BOOTCONFIG trailer")
    idx = len(footer) - 12
    bc_size, bc_csum = struct.unpack_from("<II", footer, idx - 8)
    start = idx - 8 - bc_size
    if start < 0 or start > 3 or footer[:start] != (b"\x00" * start):
        raise BundleError(
            f"malformed #BOOTCONFIG trailer layout (len={len(footer)}, bc_size={bc_size}, start={start})"
        )
    payload = footer[start : idx - 8]
    if (sum(payload) & 0xFFFFFFFF) != bc_csum:
        raise BundleError("#BOOTCONFIG trailer checksum mismatch")
    return payload.rstrip(b"\x00").decode("ascii"), bc_size + 20


def _inspect_boot_image(
    path: Path,
    expected_variant: str,
    *,
    allow_zero_boot_ko: bool = False,
    expected_slotselect: bool | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]], list[str]]:
    if path.is_symlink() or not path.is_file():
        raise BundleError(f"boot_{expected_variant} missing or symlink: {path}")
    blob = path.read_bytes()
    if len(blob) > BOOT_CAP_BYTES:
        raise BundleError(f"boot_{expected_variant} exceeds 96 MiB cap: {len(blob)}")
    b = parse_boot_v2(blob)
    cpio_blob, footer = decompress_ramdisk(b.ramdisk)
    has_bc_token = "bootconfig" in b.cmdline.split()
    has_bc_footer = len(footer) > 0
    if has_bc_token != has_bc_footer:
        raise BundleError(
            f"boot_{expected_variant} inconsistent bootconfig state "
            f"(cmdline_token={has_bc_token}, footer_bytes={len(footer)})"
        )
    if has_bc_token:
        _verify_bootconfig_footer(footer)
    bootconfig_required = has_bc_token
    entries = parse_cpio(cpio_blob)
    names = {n.decode("utf-8", errors="replace") for n, _, _ in entries}

    has_ksu = "kernelsu.ko" in names
    has_init_real = "init.real" in names
    if expected_variant == "noksu":
        if has_ksu or has_init_real:
            raise BundleError(
                f"boot_noksu must not contain kernelsu.ko/init.real "
                f"(kernelsu={has_ksu}, init.real={has_init_real})"
            )
        ksu_mode = "none"
    elif expected_variant == "ksu":
        if not (has_ksu and has_init_real):
            raise BundleError(
                f"boot_ksu must contain both kernelsu.ko and init.real "
                f"(kernelsu={has_ksu}, init.real={has_init_real})"
            )
        ksu_mode = "lkm"
    else:
        ksu_mode = "lkm" if (has_ksu and has_init_real) else "none"

    prefix = f"{MODULE_SUBDIR}/"
    boot_elfs: dict[str, dict[str, Any]] = {}
    ksu_elf: dict[str, Any] | None = None
    vendor_dlkm_fstab = False
    for ename, _ef, edata in entries:
        nm = ename.decode("utf-8", errors="replace")
        if ename == VENDOR_DLKM_FSTAB_NAME:
            try:
                vendor_dlkm_fstab, _vinfo = has_valid_vendor_dlkm_fstab_entry(
                    edata.decode("utf-8", errors="replace"),
                    expected_slotselect=expected_slotselect,
                )
            except ValueError as exc:
                raise BundleError(f"boot_{expected_variant} invalid fstab.qcom /vendor_dlkm entry: {exc}") from exc
        if nm == "kernelsu.ko":
            ksu_elf = parse_elf64_ko(edata)
        elif nm.startswith(prefix) and nm.endswith(".ko"):
            boot_elfs[nm[len(prefix):]] = parse_elf64_ko(edata)
    if not boot_elfs and not allow_zero_boot_ko:
        raise BundleError(f"boot_{expected_variant} ramdisk contains no .ko under {prefix}")
    if ksu_elf is not None and not boot_elfs:
        boot_elfs["kernelsu.ko"] = ksu_elf

    warnings: list[str] = []
    if expected_variant == "noksu" and "androidboot.vbmeta.device_state=unlocked" not in b.cmdline:
        warnings.append(
            f"boot_{expected_variant} cmdline lacks androidboot.vbmeta.device_state=unlocked "
            "(needed on unlocked devices if Goodix HAL requires unlocked calibration without KSU)"
        )

    has_ramdisk_ko = any(k != "kernelsu.ko" for k in boot_elfs)
    info = {
        "path": f"boot_{expected_variant}.img",
        "sha256": sha256_file(path),
        "size": len(blob),
        "header_version": 2,
        "bootconfig_required": bootconfig_required,
        "ramdisk_modules_dir": MODULE_SUBDIR if has_ramdisk_ko else "",
        "ksu_mode": ksu_mode,
        "vendor_dlkm_fstab": vendor_dlkm_fstab,
    }
    return info, boot_elfs, warnings


def verify_bundle(
    bundle_dir: Path,
    *,
    expected_device: str = "",
    netmgr_allowlist: frozenset[str] = DEFAULT_NETMGR_ALLOWLIST,
) -> dict[str, Any]:
    """Read-back self-check matching portkit/lib/vendor_kernel_gate.py."""
    mpath = bundle_dir / "manifest.json"
    if mpath.is_symlink() or not mpath.is_file():
        raise BundleError(f"missing manifest.json in {bundle_dir}")
    doc = json.loads(mpath.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise BundleError("manifest.json root must be a JSON object")
    _check_no_forbidden_keys(doc)

    if doc.get("schema") != SCHEMA_VERSION:
        raise BundleError(f"unsupported schema: {doc.get('schema')!r}")
    bid = str(doc.get("bundle_id", ""))
    if not _ID_RE.match(bid):
        raise BundleError(f"invalid bundle_id: {bid!r}")
    device = str(doc.get("device", ""))
    if expected_device and device != expected_device:
        raise BundleError(f"device mismatch: manifest={device!r}, expected={expected_device!r}")
    if doc.get("series") != SERIES:
        raise BundleError(f"expected series {SERIES!r}, got {doc.get('series')!r}")
    krel = str(doc.get("kernel_release", ""))
    if not krel.startswith(f"{SERIES}."):
        raise BundleError(f"kernel_release {krel!r} must start with '{SERIES}.'")
    src = doc.get("source") or {}
    if not _COMMIT_RE.match(str(src.get("commit", ""))):
        raise BundleError(f"invalid source.commit: {src.get('commit')!r}")

    dtbo = doc.get("dtbo") or {}
    if dtbo.get("mode") == "custom":
        drel = _safe_rel(dtbo.get("path", ""), "dtbo.path")
        dpath = bundle_dir / drel
        if not dpath.is_file() or dpath.is_symlink() or sha256_file(dpath) != dtbo.get("sha256"):
            raise BundleError("custom dtbo file missing or SHA-256 mismatch")
    elif dtbo.get("mode") != "stock":
        raise BundleError(f"invalid dtbo.mode: {dtbo.get('mode')!r}")

    abi = doc.get("abi") or {}
    if abi.get("mode") != "modversions":
        raise BundleError(f"expected abi.mode='modversions', got {abi.get('mode')!r}")
    srel = _safe_rel(abi.get("symvers_path", ""), "abi.symvers_path")
    spath = bundle_dir / srel
    if not spath.is_file() or spath.is_symlink() or sha256_file(spath) != abi.get("symvers_sha256"):
        raise BundleError("vmlinux.symvers missing or SHA-256 mismatch")
    vmlinux_crcs = load_vmlinux_symvers(spath)
    allowed_mm = frozenset(abi.get("allowed_crc_mismatches") or ())
    require_stripped = bool(abi.get("require_stripped_debug", True))

    vinj = doc.get("vendor_inject") or {}
    files = vinj.get("files")
    if not isinstance(files, list) or not files:
        raise BundleError("vendor_inject.files must be a non-empty list")

    vendor_root = bundle_dir / "vendor"
    if not vendor_root.is_dir() or vendor_root.is_symlink():
        raise BundleError("vendor/ directory missing or symlink")

    declared_rels: set[str] = set()
    vendor_elfs: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(files):
        rel = _safe_rel(entry.get("path", ""), f"vendor_inject.files[{idx}].path")
        if rel in declared_rels:
            raise BundleError(f"duplicate vendor_inject path: {rel}")
        declared_rels.add(rel)
        if rel.startswith("lib/modules/") and not rel.startswith(f"{MODULE_SUBDIR}/"):
            raise BundleError(f"module path escapes {MODULE_SUBDIR}/: {rel}")
        if not _SHA256_RE.match(str(entry.get("sha256", ""))):
            raise BundleError(f"invalid sha256 for vendor/{rel}")
        if not isinstance(entry.get("uid"), int) or not isinstance(entry.get("gid"), int):
            raise BundleError(f"invalid uid/gid for vendor/{rel}")
        if not _MODE_RE.match(str(entry.get("mode", ""))):
            raise BundleError(f"invalid mode for vendor/{rel}: {entry.get('mode')!r}")
        if not _SELINUX_RE.match(str(entry.get("selinux_context", ""))):
            raise BundleError(f"invalid selinux_context for vendor/{rel}")

        fpath = vendor_root / rel
        if fpath.is_symlink() or not fpath.is_file():
            raise BundleError(f"missing or symlink vendor file: {fpath}")
        actual_sha = sha256_file(fpath)
        if actual_sha != entry["sha256"]:
            raise BundleError(f"SHA-256 mismatch for vendor/{rel}")

        bad_prefixes = (vinj.get("forbidden_sha256") or {}).get(rel) or []
        if any(actual_sha.startswith(p) for p in bad_prefixes):
            raise BundleError(f"forbidden SHA-256 detected at vendor/{rel}: {actual_sha}")

        if rel == "etc/data/netmgr_config.xml" and netmgr_allowlist and actual_sha not in netmgr_allowlist:
            raise BundleError(f"netmgr_config.xml SHA-256 {actual_sha} not in allowlist")

        if rel.startswith(f"{MODULE_SUBDIR}/") and rel.endswith(".ko"):
            info = parse_elf64_ko(fpath.read_bytes())
            if not info["has_symtab"]:
                raise BundleError(f"vendor module missing symtab: {rel}")
            if require_stripped and info["debug_sections"]:
                raise BundleError(f"vendor module contains debug sections: {rel}")
            vendor_elfs[PurePosixPath(rel).name] = info

    compat = doc.get("kernel_compat", {})
    if not isinstance(compat, dict):
        raise BundleError("invalid kernel_compat")
    if compat.get("sm8250_scheduler"):
        missing = SCHEDULER_PATHS.keys() - declared_rels
        if missing:
            raise BundleError(f"incomplete scheduler payload: {sorted(missing)}")

    on_disk: set[str] = set()
    for p in vendor_root.rglob("*"):
        if p.is_symlink():
            raise BundleError(f"symlink not allowed inside bundle vendor/: {p}")
        if p.is_file():
            on_disk.add(p.relative_to(vendor_root).as_posix())
    if on_disk != declared_rels:
        extra = sorted(on_disk - declared_rels)[:5]
        missing = sorted(declared_rels - on_disk)[:5]
        raise BundleError(f"vendor/ tree mismatch vs manifest: extra={extra}, missing={missing}")

    boots = doc.get("boots") or {}
    if not boots:
        raise BundleError("boots must define at least one variant")
    warnings: list[str] = []
    abi_reports: dict[str, Any] = {}
    for variant, binfo in sorted(boots.items()):
        if variant not in ("noksu", "ksu", "custom"):
            raise BundleError(f"invalid boot variant: {variant!r}")
        brel = _safe_rel(binfo.get("path", ""), f"boots.{variant}.path")
        bpath = bundle_dir / brel
        allow_zero = binfo.get("ramdisk_modules_dir") == ""
        checked, boot_elfs, bwarns = _inspect_boot_image(
            bpath,
            variant,
            allow_zero_boot_ko=allow_zero,
            expected_slotselect=_expected_slotselect_for_device(device),
        )
        warnings.extend(bwarns)
        if checked["sha256"] != binfo.get("sha256") or checked["size"] != binfo.get("size"):
            raise BundleError(f"boot_{variant} size or SHA-256 mismatch vs manifest")
        manifest_bc_req = bool(binfo.get("bootconfig_required", True))
        if checked["bootconfig_required"] != manifest_bc_req:
            raise BundleError(
                f"boot_{variant} bootconfig_required mismatch: "
                f"actual={checked['bootconfig_required']!r}, manifest={manifest_bc_req!r}"
            )
        if checked["ramdisk_modules_dir"] != binfo.get("ramdisk_modules_dir"):
            raise BundleError(
                f"boot_{variant} ramdisk_modules_dir mismatch: "
                f"actual={checked['ramdisk_modules_dir']!r}, manifest={binfo.get('ramdisk_modules_dir')!r}"
            )
        if "vendor_dlkm_fstab" in binfo and bool(binfo["vendor_dlkm_fstab"]) != checked["vendor_dlkm_fstab"]:
            raise BundleError(
                f"boot_{variant} vendor_dlkm_fstab mismatch: "
                f"actual={checked['vendor_dlkm_fstab']!r}, manifest={binfo.get('vendor_dlkm_fstab')!r}"
            )
        if require_stripped:
            unstripped = [
                k for k, info in sorted(boot_elfs.items())
                if k != "kernelsu.ko" and info["debug_sections"]
            ]
            if unstripped:
                raise BundleError(f"boot_{variant} has unstripped modules: {unstripped[:5]}")
        closure = evaluate_abi_closure(vmlinux_crcs, boot_elfs, vendor_elfs, allowed_mm)
        if not closure["ok"]:
            raise BundleError(
                f"boot_{variant} ABI closure failed: "
                f"missing={closure['missing'][:5]}, "
                f"unexpected_crc={closure['unexpected_crc_mismatches'][:5]}"
            )
        ramdisk_ko_count = sum(1 for k in boot_elfs if k != "kernelsu.ko")
        abi_reports[variant] = {
            "boot_ko_count": ramdisk_ko_count,
            "vendor_ko_count": closure["vendor_ko_count"],
            "missing": 0,
            "crc_mismatches": len(closure["crc_mismatches"]),
        }

    return {
        "ok": True,
        "bundle_id": bid,
        "device": device,
        "kernel_release": krel,
        "vendor_files": len(declared_rels),
        "abi": abi_reports,
        "warnings": warnings,
    }


def _create_archive(bundle_dir: Path, out_dir: Path, bundle_id: str) -> tuple[Path, Path]:
    zstd_bin = shutil.which("zstd")
    if not zstd_bin:
        raise BundleError("zstd not found in PATH; cannot create .tar.zst archive")
    archive = out_dir / f"{bundle_id}.tar.zst"
    sha_file = out_dir / f"{bundle_id}.tar.zst.sha256"
    tmp_archive = out_dir / f".{bundle_id}.tar.zst.tmp"
    tmp_archive.unlink(missing_ok=True)
    tar_cmd = [
        "tar", "--sort=name", "--owner=0", "--group=0", "--numeric-owner",
        "-C", str(out_dir), "-cf", "-", bundle_id,
    ]
    zstd_cmd = [zstd_bin, "-T0", "-19", "-q", "-o", str(tmp_archive)]
    p_tar = subprocess.Popen(tar_cmd, stdout=subprocess.PIPE)
    assert p_tar.stdout is not None
    p_zstd = subprocess.Popen(zstd_cmd, stdin=p_tar.stdout)
    p_tar.stdout.close()
    rc_zstd = p_zstd.wait()
    rc_tar = p_tar.wait()
    if rc_tar != 0 or rc_zstd != 0:
        tmp_archive.unlink(missing_ok=True)
        raise BundleError(f"archive creation failed (tar={rc_tar}, zstd={rc_zstd})")
    os.replace(tmp_archive, archive)
    digest = sha256_file(archive)
    sha_file.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")
    return archive, sha_file


def build_bundle(args: argparse.Namespace) -> int:
    board_info = BOARD_TO_DEVICE[args.board]
    device = board_info["device"]
    soc = board_info["soc"]

    boot_inputs: list[tuple[str, Path]] = []
    for variant, val in (("noksu", args.boot_noksu), ("ksu", args.boot_ksu), ("custom", args.boot_custom)):
        if val:
            boot_inputs.append((variant, Path(val).resolve()))
    if not boot_inputs:
        raise BundleError("at least one of --boot-noksu, --boot-ksu, or --boot-custom is required")

    vendor_img = Path(args.vendor_img).resolve()
    if not vendor_img.is_file():
        raise BundleError(f"vendor image not found: {vendor_img}")

    symvers_path = Path(args.symvers).resolve()
    if not symvers_path.is_file():
        raise BundleError(f"vmlinux.symvers not found: {symvers_path}")

    kdir = Path(args.kdir).resolve() if args.kdir else None
    kmeta = _parse_build_metadata(kdir)
    kernel_release = args.kernel_release or ""
    if not kernel_release and kdir and (kdir / "include/config/kernel.release").is_file():
        kernel_release = (kdir / "include/config/kernel.release").read_text(encoding="utf-8").strip()
    if not kernel_release:
        kernel_release = kmeta.get("kernel_release", "")
    if not kernel_release or not kernel_release.startswith(f"{SERIES}."):
        raise BundleError(
            f"cannot determine valid 5.15 kernel_release (got {kernel_release!r}); "
            "pass --kdir or --kernel-release"
        )

    head_commit, is_dirty = _git_info(REPO_ROOT)
    commit = args.commit or head_commit
    if not _COMMIT_RE.match(commit):
        raise BundleError(f"invalid commit hash: {commit!r}")
    if args.require_clean and is_dirty:
        raise BundleError("source worktree is dirty (--require-clean)")

    bundle_id = args.bundle_id or f"sm8250-{args.board}-{SERIES}-{commit[:9]}"
    if not _ID_RE.match(bundle_id):
        raise BundleError(f"invalid bundle_id: {bundle_id!r}")

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    final_dir = out_dir / bundle_id
    if final_dir.exists() and not args.force:
        raise BundleError(f"destination already exists: {final_dir} (pass --force to replace)")

    extractor = _resolve_extract_erofs(args.extract_erofs)
    llvm_strip = _find_llvm_strip(args.llvm_strip) if args.strip_debug else None

    netmgr_allowlist = DEFAULT_NETMGR_ALLOWLIST | frozenset(args.allow_netmgr_sha or ())
    strip_cache: dict[str, bytes] = {}

    with tempfile.TemporaryDirectory(prefix=f".bundle-{bundle_id}-", dir=out_dir) as td:
        tmp_root = Path(td)
        extract_dir = tmp_root / "extract"
        stage_dir = tmp_root / bundle_id
        stage_vendor = stage_dir / "vendor"
        extract_dir.mkdir(parents=True)
        stage_vendor.mkdir(parents=True)

        # Copy vendor image with a predictable stem so extract.erofs root name is deterministic
        vin = tmp_root / "vendor_in.img"
        shutil.copyfile(vendor_img, vin)
        subprocess.run(
            [str(extractor), "-i", str(vin), "-x", "-o", str(extract_dir), "-T0"],
            check=True,
            stdout=subprocess.DEVNULL,
        )
        vroot = extract_dir / "vendor_in"
        if not vroot.is_dir():
            raise BundleError(f"unexpected extract.erofs output layout under {extract_dir}")
        fs_map, fc_map = _parse_erofs_metadata(extract_dir / "config", "vendor_in")

        include_list = list(REQUIRED_VENDOR_PATHS) + list(OPTIONAL_VENDOR_PATHS) + list(args.include_path or ())
        exclude_set = {_safe_rel(rel, "exclude_path") for rel in args.exclude_path or ()}
        if exclude_set.intersection(SCHEDULER_PATHS):
            raise BundleError("cannot exclude individual scheduler files")
        scheduler = scheduler_payload(vroot)
        required_set = set(REQUIRED_VENDOR_PATHS)

        vendor_entries: list[dict[str, Any]] = []
        seen_rels: set[str] = set()

        def stage_rel(rel: str) -> None:
            rel = _safe_rel(rel, "vendor path")
            if rel in exclude_set or rel in seen_rels:
                return
            if rel in scheduler:
                uid, gid, mode, label = SCHEDULER_PATHS[rel]
                selinux_ctx = f"u:object_r:{label}:s0"
                data = scheduler[rel]
            else:
                src = vroot / rel
                if src.is_symlink() or not src.is_file():
                    raise BundleError(f"refusing non-regular file or symlink in vendor image: {rel}")
                if rel not in fs_map or rel not in fc_map:
                    raise BundleError(f"missing EROFS fs_config/file_contexts metadata for vendor/{rel}")
                uid, gid, mode = fs_map[rel]
                selinux_ctx = fc_map[rel]
                data = src.read_bytes()
            if rel.startswith(f"{MODULE_SUBDIR}/") and rel.endswith(".ko"):
                ko_info = parse_elf64_ko(data)
                if ko_info["debug_sections"] and args.strip_debug:
                    if not llvm_strip:
                        raise BundleError(f"llvm-strip required to strip {rel}")
                    data = strip_ko_debug(llvm_strip, data, rel, strip_cache)
            dst = stage_vendor / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
            os.chmod(dst, int(mode, 8))
            rt_fc = rel.startswith("bin/") and selinux_ctx != "u:object_r:vendor_file:s0"
            vendor_entries.append({
                "path": rel,
                "sha256": hashlib.sha256(data).hexdigest(),
                "uid": uid,
                "gid": gid,
                "mode": mode,
                "selinux_context": selinux_ctx,
                "runtime_file_context": rt_fc,
            })
            seen_rels.add(rel)

        for rel in scheduler:
            stage_rel(rel)

        for item in include_list:
            norm = _safe_rel(item, "include_path")
            src = vroot / norm
            if src.is_dir():
                for child in sorted(src.rglob("*")):
                    if child.is_file() or child.is_symlink():
                        stage_rel(child.relative_to(vroot).as_posix())
            elif src.is_file():
                stage_rel(norm)
            elif norm in required_set:
                raise BundleError(f"required vendor path missing from {vendor_img.name}: vendor/{norm}")

        vendor_entries.sort(key=lambda e: e["path"])

        boots_doc: dict[str, dict[str, Any]] = {}
        warnings: list[str] = []
        if is_dirty:
            warnings.append("kernel_sm8250_5.15 worktree has uncommitted changes (source.dirty=true)")
        if "noksu" not in {v for v, _ in boot_inputs}:
            warnings.append("no --boot-noksu provided; bundle only includes KSU/custom boot variant(s)")

        board_slotselect = bool(BOARD_TO_DEVICE[args.board]["ab_slots"] > 0)
        for variant, bsrc in boot_inputs:
            binfo, _boot_elfs, bwarns = _inspect_boot_image(
                bsrc,
                variant,
                allow_zero_boot_ko=args.allow_zero_boot_ko,
                expected_slotselect=board_slotselect,
            )
            warnings.extend(bwarns)
            shutil.copy2(bsrc, stage_dir / binfo["path"])
            boots_doc[variant] = binfo

        dtbo_doc: dict[str, Any] = {"mode": "stock", "path": None, "sha256": None}
        if args.dtbo:
            dsrc = Path(args.dtbo).resolve()
            if not dsrc.is_file() or dsrc.is_symlink():
                raise BundleError(f"custom dtbo missing or symlink: {dsrc}")
            shutil.copy2(dsrc, stage_dir / "dtbo.img")
            dtbo_doc = {"mode": "custom", "path": "dtbo.img", "sha256": sha256_file(dsrc)}

        shutil.copy2(symvers_path, stage_dir / "vmlinux.symvers")

        source_doc: dict[str, Any] = {
            "repo": "kernel_sm8250_5.15",
            "commit": commit,
            "dirty": is_dirty,
        }
        if kmeta.get("source_commit") and _COMMIT_RE.match(kmeta["source_commit"]):
            source_doc["core_commit"] = kmeta["source_commit"]
        if args.core_identity:
            if not _SHA256_RE.match(args.core_identity):
                raise BundleError("--core-identity must be 64-char lowercase hex")
            source_doc["core_identity"] = args.core_identity

        manifest = {
            "schema": SCHEMA_VERSION,
            "bundle_id": bundle_id,
            "device": device,
            "board": args.board,
            "soc": soc,
            "series": SERIES,
            "kernel_release": kernel_release,
            "source": source_doc,
            "dtbo": dtbo_doc,
            "boots": boots_doc,
            "abi": {
                "mode": "modversions",
                "symvers_path": "vmlinux.symvers",
                "symvers_sha256": sha256_file(stage_dir / "vmlinux.symvers"),
                "require_stripped_debug": True,
                "allowed_crc_mismatches": sorted(set(args.allow_crc_mismatch or ())),
            },
            "vendor_inject": {
                "init_rc_imports": list(args.init_rc_import or ()),
                "files": vendor_entries,
                "forbidden_sha256": FORBIDDEN_SHA256_MAP,
            },
            "kernel_compat": {
                "sm8250_scheduler": True,
                "keep_uclamp": True,
                "allow_mglru": True,
            },
        }
        (stage_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )

        # Full self-check inside staging directory before publishing
        report = verify_bundle(stage_dir, expected_device=device, netmgr_allowlist=netmgr_allowlist)
        report["warnings"] = list(dict.fromkeys(warnings + report["warnings"]))

        if final_dir.exists():
            shutil.rmtree(final_dir)
        os.rename(stage_dir, final_dir)

    report["bundle_dir"] = str(final_dir)
    if args.archive:
        archive_path, sha_path = _create_archive(final_dir, out_dir, bundle_id)
        report["archive"] = str(archive_path)
        report["archive_sha256_file"] = str(sha_path)

    for w in report["warnings"]:
        print(f"WARN: {w}", file=sys.stderr)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--verify-only", type=Path, help="Only self-check an existing bundle directory")
    p.add_argument("--board", choices=sorted(BOARD_TO_DEVICE), help="Target SM8250 board")
    p.add_argument("--bundle-id", help="Bundle ID (default: sm8250-<board>-5.15-<commit9>)")
    p.add_argument("--vendor-img", help="Verified 5.15 vendor.img to extract modules/configs/metadata from")
    p.add_argument("--boot-noksu", help="Prebuilt non-KSU Boot v2 image")
    p.add_argument("--boot-ksu", help="Prebuilt KSU LKM Boot v2 image")
    p.add_argument("--boot-custom", help="Prebuilt custom Boot v2 image")
    p.add_argument("--dtbo", help="Optional custom dtbo.img (default: dtbo.mode=stock)")
    p.add_argument("--symvers", help="Path to core vmlinux.symvers")
    p.add_argument("--kdir", help="Optional core O= directory (reads kernel.release & build-metadata.txt)")
    p.add_argument("--kernel-release", help="Explicit kernel.release override")
    p.add_argument("--commit", help="Explicit 40-char git commit hash override")
    p.add_argument("--core-identity", help="Optional 64-char core identity SHA-256")
    p.add_argument("--extract-erofs", help="Path to extract.erofs binary")
    p.add_argument("--llvm-strip", help="Path to llvm-strip binary")
    p.add_argument("--strip-debug", action="store_true", help="Strip .debug* sections on staged .ko files")
    p.add_argument("--include-path", action="append", default=[], help="Extra vendor-relative path to include")
    p.add_argument("--exclude-path", action="append", default=[], help="Vendor-relative path to exclude")
    p.add_argument("--init-rc-import", action="append", default=[], help="Optional init.qcom.rc import entry")
    p.add_argument("--allow-netmgr-sha", action="append", default=[], help="Extra allowed netmgr_config.xml SHA-256")
    p.add_argument("--allow-crc-mismatch", action="append", default=[], help="Explicitly allowed CRC mismatch entry")
    p.add_argument("--allow-zero-boot-ko", action="store_true", help="Allow 0 first-stage .ko under lib/modules/5.15/ (built-in Image)")
    p.add_argument("--require-clean", action="store_true", help="Fail if kernel git worktree is dirty")
    p.add_argument("--out-dir", help="Parent output directory for <bundle_id>/")
    p.add_argument("--archive", action="store_true", help="Also write <bundle_id>.tar.zst and .sha256")
    p.add_argument("--force", action="store_true", help="Replace existing output <bundle_id>/")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.verify_only:
            expected_dev = BOARD_TO_DEVICE[args.board]["device"] if args.board else ""
            netmgr_allow = DEFAULT_NETMGR_ALLOWLIST | frozenset(args.allow_netmgr_sha or ())
            report = verify_bundle(
                args.verify_only.resolve(),
                expected_device=expected_dev,
                netmgr_allowlist=netmgr_allow,
            )
            for w in report["warnings"]:
                print(f"WARN: {w}", file=sys.stderr)
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0

        for req in ("board", "vendor_img", "symvers", "out_dir"):
            if not getattr(args, req):
                raise BundleError(f"--{req.replace('_', '-')} is required")
        return build_bundle(args)
    except BundleError as exc:
        print(f"FAIL: export_kernel_bundle(5.15): {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
