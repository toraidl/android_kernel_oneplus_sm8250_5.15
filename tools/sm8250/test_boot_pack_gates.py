#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host-only tests for ELF64 ABI gates, unified #BOOTCONFIG, and KSU LKM staging."""

import gzip
import hashlib
import io
import json
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

from boot_v2 import build_boot_v2, compute_boot_id, parse_boot_v2
import elf_abi
import pack_boot


def make_synthetic_ko(
    *,
    versions: list[tuple[str, int]] = (),
    exports: list[tuple[str, int]] = (),
    include_debug: bool = False,
    include_symtab: bool = True,
) -> bytes:
    """Build a minimal valid ELF64 LE .ko with __versions, .symtab, and optional .debug_info."""
    shstr_chunks = [b"\x00"]
    def add_shstr(name: str) -> int:
        off = sum(len(c) for c in shstr_chunks)
        shstr_chunks.append(name.encode("ascii") + b"\x00")
        return off

    sections: list[tuple[int, int, int, bytes, int, int]] = []
    # 0: SHT_NULL
    sections.append((0, 0, 0, b"", 0, 0))

    if versions:
        vblob = b"".join(
            struct.pack("<Q56s", crc, sym.encode("ascii")) for sym, crc in versions
        )
        sections.append((add_shstr("__versions"), 1, 0, vblob, 0, 0))

    if include_debug:
        sections.append((add_shstr(".debug_info"), 1, 0, b"DWARF", 0, 0))

    if include_symtab:
        str_chunks = [b"\x00"]
        sym_entries = [struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)]
        for sym, crc in exports:
            nm_off = sum(len(c) for c in str_chunks)
            str_chunks.append(f"__crc_{sym}".encode("ascii") + b"\x00")
            sym_entries.append(struct.pack("<IBBHQQ", nm_off, 0, 0, elf_abi.SHN_ABS, crc, 0))
        strtab_idx = len(sections) + 1
        sections.append((add_shstr(".symtab"), elf_abi.SHT_SYMTAB, 0, b"".join(sym_entries), strtab_idx, 24))
        sections.append((add_shstr(".strtab"), 3, 0, b"".join(str_chunks), 0, 0))

    shstrtab_idx = len(sections)
    shstr_name = add_shstr(".shstrtab")
    shstr_blob = b"".join(shstr_chunks)
    sections.append((shstr_name, 3, 0, shstr_blob, 0, 0))

    body = bytearray(64)
    shdr_bytes = bytearray()
    for sname, stype, sflags, sdata, slink, sentsize in sections:
        off = len(body) if sdata else 0
        body.extend(sdata)
        shdr_bytes.extend(
            struct.pack("<IIQQQQIIQQ", sname, stype, sflags, 0, off, len(sdata), slink, 0, 8, sentsize)
        )
    shoff = len(body)
    body.extend(shdr_bytes)

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 1, 183, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(sections), shstrtab_idx
    )
    body[:64] = ehdr
    return bytes(body)


class BootPackGatesTests(unittest.TestCase):
    def test_parse_elf64_ko_and_abi_closure(self) -> None:
        prov = make_synthetic_ko(exports=[("foo_sym", 0x11223344)], include_debug=False)
        cons = make_synthetic_ko(
            versions=[("printk", 0xAABBCCDD), ("foo_sym", 0x11223344)],
            include_debug=True,
        )
        p_info = elf_abi.parse_elf64_ko(prov)
        c_info = elf_abi.parse_elf64_ko(cons)
        self.assertEqual(p_info["debug_sections"], [])
        self.assertEqual(c_info["debug_sections"], [".debug_info"])
        self.assertTrue(p_info["has_symtab"])

        res = elf_abi.evaluate_abi_closure(
            {"printk": 0xAABBCCDD},
            {"prov.ko": p_info},
            vendor_ko_elfs={"cons.ko": c_info},
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["missing"], [])
        self.assertEqual(res["crc_mismatches"], [])

        bad = elf_abi.evaluate_abi_closure(
            {"printk": 0xDEADBEEF},
            {"prov.ko": p_info},
            vendor_ko_elfs={"cons.ko": c_info},
        )
        self.assertFalse(bad["ok"])
        self.assertEqual(len(bad["unexpected_crc_mismatches"]), 1)

        allowed = elf_abi.evaluate_abi_closure(
            {"printk": 0xDEADBEEF},
            {"prov.ko": p_info},
            vendor_ko_elfs={"cons.ko": c_info},
            allowed_mismatches=set(bad["crc_mismatches"]),
        )
        self.assertTrue(allowed["ok"])

    def test_unified_bootconfig_roundtrip_and_no_hb_ms(self) -> None:
        text = pack_boot.build_unified_bootconfig_text("yes")
        footer = pack_boot.build_bootconfig_footer(text)
        decoded, flen = pack_boot.verify_bootconfig_footer(footer)
        self.assertEqual(flen, len(footer))
        self.assertIn('kernel.sm8250.ufs_no_pm = "1"', decoded)
        self.assertIn('kernel.sm8250.odm_manifest_dsds = "1"', decoded)
        self.assertIn('kernel.sm8250.selinux_lazy_label = "1"', decoded)
        self.assertNotIn("fx3", decoded)
        self.assertNotIn("hb_ms", decoded)
        self.assertEqual(len(footer) % 4, 0)
        self.assertIn(
            "androidboot.vbmeta.device_state=unlocked",
            pack_boot.UNIFIED_CMDLINE_TOKENS_NO_BOOTCONFIG,
        )
        self.assertNotIn("bootconfig", pack_boot.UNIFIED_CMDLINE_TOKENS_NO_BOOTCONFIG)
        self.assertLessEqual(
            len(" ".join(pack_boot.UNIFIED_CMDLINE_TOKENS_NO_BOOTCONFIG).encode("ascii")),
            511,
        )
        self.assertIn(
            "androidboot.vbmeta.device_state=unlocked",
            pack_boot.UNIFIED_CMDLINE_TOKENS,
        )
        self.assertLessEqual(
            len(" ".join(pack_boot.UNIFIED_CMDLINE_TOKENS).encode("ascii")),
            511,
        )

        tampered = bytearray(footer)
        tampered[0] ^= 0xFF
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            pack_boot.verify_bootconfig_footer(bytes(tampered))

    def test_pack_boot_profile_none_strips_bootconfig_end_to_end(self) -> None:
        page = 4096
        kernel = b"\x00" * 56 + b"ARM\x64" + b"\x00" * 64 + b"Linux version 5.15.197-test "
        init_fields = [1, stat.S_IFREG | 0o750, 0, 0, 1, 0, 5, 0, 0, 0, 0, 5, 0]
        cpio_entries = [
            (b"init", init_fields, b"stock"),
            pack_boot.make_dir_entry(b"lib", 2),
            pack_boot.make_dir_entry(b"lib/modules", 3),
            pack_boot.make_dir_entry(b"lib/modules/5.15", 4),
        ]
        trailer = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(pack_boot.TRAILER) + 1, 0]
        cpio = (
            b"".join(pack_boot.build_cpio_record(n, f, d) for n, f, d in cpio_entries)
            + pack_boot.build_cpio_record(pack_boot.TRAILER, trailer, b"")
        )
        gz = gzip.compress(cpio, compresslevel=9, mtime=0)
        old_footer = pack_boot.build_bootconfig_footer('kernel.audit = "0"\n')
        stock_ramdisk = gz + b"\x00" * (-len(gz) % 4) + old_footer
        dtb = b"\xd0\x0d\xfe\xed" + b"\x00" * 60
        hdr = bytearray(page)
        struct.pack_into(
            "<8s10I",
            hdr,
            0,
            b"ANDROID!",
            len(kernel),
            0,
            len(stock_ramdisk),
            0,
            0,
            0,
            0,
            page,
            2,
            0,
        )
        struct.pack_into("<I", hdr, 1644, 1660)
        struct.pack_into("<I", hdr, 1648, len(dtb))
        hdr[576:608] = compute_boot_id(
            kernel=kernel, ramdisk=stock_ramdisk, second=b"", recovery_dtbo=b"", dtb=dtb
        )
        template = (
            bytes(hdr)
            + kernel
            + b"\x00" * (-len(kernel) % page)
            + stock_ramdisk
            + b"\x00" * (-len(stock_ramdisk) % page)
            + dtb
        )
        stock_boot = build_boot_v2(
            template,
            kernel=kernel,
            ramdisk=stock_ramdisk,
            second=b"",
            recovery_dtbo=b"",
            dtb=dtb,
            cmdline="androidboot.hardware=qcom bootconfig",
        )
        with tempfile.TemporaryDirectory(prefix="sm8250-none-bc-") as td:
            root = Path(td)
            stock_boot_p = root / "stock-boot.img"
            kernel_p = root / "Image"
            dtb_p = root / "kona-v2.1-19805.dtb"
            summary_p = root / "stock-summary.json"
            mig_p = root / "dtb-report.json"
            out_p = root / "out-none.img"
            rep_p = root / "out-none.json"
            stock_boot_p.write_bytes(stock_boot)
            kernel_p.write_bytes(kernel)
            dtb_p.write_bytes(dtb)
            summary_p.write_text("{}", encoding="utf-8")
            mig_p.write_text("{}", encoding="utf-8")

            stock_summary = {
                "project_id": 19805,
                "ab_slots": 1,
                "partition": "kernel_log",
                "stock_identity_sha256": "1" * 64,
                "boot_container": {
                    "size": len(stock_boot),
                    "sha256": hashlib.sha256(stock_boot).hexdigest(),
                    "page_size": page,
                    "os_version": "0x0",
                },
                "dtbo": {"sha256": "2" * 64},
            }
            migration = {
                "schema_version": 2,
                "source_mode": "in-tree-dts",
                "target": "kebab",
                "project_id": 19805,
                "fdtoverlay_check": "PASS",
                "stock_dtbo_sha256": "2" * 64,
                "out_dtb_sha256": hashlib.sha256(dtb).hexdigest(),
            }

            def run_pack(extra_args: list[str]) -> dict:
                argv = [
                    "pack_boot.py",
                    "--board", "kebab",
                    "--stock-boot", str(stock_boot_p),
                    "--stock-summary", str(summary_p),
                    "--dtb", str(dtb_p),
                    "--dtb-report", str(mig_p),
                    "--kernel-image", str(kernel_p),
                    "--zero-boot-modules",
                    "--bootconfig-profile", "none",
                    *extra_args,
                ]
                buf = io.StringIO()
                with (
                    patch.object(sys, "argv", argv),
                    patch.object(pack_boot, "validate_stock_summary", return_value=(stock_summary, {})),
                    patch.object(pack_boot, "validate_migration_report", return_value=migration),
                    patch.object(sys, "stdout", buf),
                ):
                    pack_boot.main()
                return json.loads(buf.getvalue())

            rep = run_pack([
                "--enforcing", "yes",
                "--cmdline-extra", "module_blacklist=mhi_pci_generic",
                "--out", str(out_p),
                "--report", str(rep_p),
            ])
            self.assertEqual(rep["bootconfig_profile"], "none")
            self.assertEqual(rep["bootconfig"]["source"], "none")
            self.assertEqual(rep["bootconfig"]["output_footer_size"], 0)
            self.assertFalse(rep["gates"]["bootconfig_present"])
            self.assertTrue(rep["gates"]["bootconfig_absent_clean"])
            self.assertNotIn("bootconfig", rep["cmdline"].split())
            self.assertIn("module_blacklist=mhi_pci_generic", rep["cmdline"].split())
            self.assertNotIn("androidboot.selinux=permissive", rep["cmdline"].split())

            parsed = parse_boot_v2(out_p.read_bytes())
            self.assertTrue(parsed.boot_id_valid)
            _cpio_out, footer_out = pack_boot.decompress_ramdisk(parsed.ramdisk)
            self.assertEqual(footer_out, b"")
            self.assertNotIn("bootconfig", parsed.cmdline.split())

            # Permissive adds androidboot.selinux=permissive directly to cmdline.
            rep_perm = run_pack(["--enforcing", "no", "--validate-only"])
            self.assertIn("androidboot.selinux=permissive", rep_perm["cmdline"].split())
            self.assertNotIn("bootconfig", rep_perm["cmdline"].split())
            self.assertTrue(rep_perm["gates"]["bootconfig_absent_clean"])

            # Passing 'bootconfig' in --cmdline-extra under profile none is rejected.
            with self.assertRaisesRegex(ValueError, "forbids 'bootconfig'"):
                run_pack(["--enforcing", "yes", "--cmdline-extra", "bootconfig", "--validate-only"])

    def test_ksu_lkm_overlay_and_cpio_mode_gate(self) -> None:
        init_fields = [1, stat.S_IFREG | 0o750, 0, 0, 1, 0, 5, 0, 0, 0, 0, 5, 0]
        entries = [(b"init", init_fields, b"stock")]
        out, next_ino = pack_boot.apply_ksu_lkm_overlay(entries, b"ksuinit", b"kko", 10)
        self.assertEqual(next_ino, 12)
        by_name = {n: (f, d) for n, f, d in out}
        self.assertEqual(by_name[b"init.real"][1], b"stock")
        self.assertEqual(by_name[b"init"][1], b"ksuinit")
        self.assertEqual(by_name[b"kernelsu.ko"][1], b"kko")
        self.assertEqual(elf_abi.check_cpio_modes(out), [])

        with self.assertRaisesRegex(ValueError, "already contains"):
            pack_boot.apply_ksu_lkm_overlay(out, b"x", b"y", 20)

        bad_entries = [(b"broken", [1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 0], b"")]
        self.assertEqual(len(elf_abi.check_cpio_modes(bad_entries)), 1)

    def test_zero_boot_modules_empty_cpio_and_ramdisk_roundtrip(self) -> None:
        entries = pack_boot.make_module_cpio_entries([], {}, 500)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0][0], b"lib/modules/5.15")
        self.assertTrue(stat.S_ISDIR(entries[0][1][1]))
        pack_boot.verify_module_cpio_entries(entries, [], {})

        # Verify normalized_manifest_module_set on empty list
        mset = pack_boot.normalized_manifest_module_set([])
        self.assertEqual(mset["regular_file_count"], 0)
        self.assertEqual(mset["sha256"], pack_boot.sha256_bytes(b""))

        # Verify ABI closure with 0 boot KOs and vendor KOs only
        vmlinux = {"printk": 0xAABBCCDD, "qcom_scm_is_available": 0x12345678}
        vendor_ko = make_synthetic_ko(
            versions=[("printk", 0xAABBCCDD), ("qcom_scm_is_available", 0x12345678)],
            exports=[("vendor_sym", 0x99887766)],
        )
        res = elf_abi.evaluate_abi_closure(
            vmlinux,
            {},
            vendor_ko_elfs={"vendor_test.ko": elf_abi.parse_elf64_ko(vendor_ko)},
        )
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["boot_ko_count"], 0)
        self.assertEqual(res["vendor_ko_count"], 1)

    def test_vendor_dlkm_fstab_patch_and_readback_gates(self) -> None:
        sample = (
            "# header\n"
            "vendor /vendor ext4 ro,barrier=1,discard wait,slotselect,logical,first_stage_mount\n"
            "vendor /vendor erofs ro wait,slotselect,logical,first_stage_mount\n"
            "odm /odm ext4 ro,barrier=1 wait,slotselect,logical,first_stage_mount\n"
        )
        patched, info = pack_boot.patch_first_stage_fstab_vendor_dlkm(sample)
        self.assertTrue(info["changed"])
        self.assertEqual(info["avb_flags"], [])
        lines = patched.splitlines()
        self.assertIn("/vendor_dlkm", lines[3])
        self.assertIn("ext4", lines[3])
        self.assertIn("noatime,ro,errors=panic", lines[3])
        self.assertIn("wait,logical,first_stage_mount,slotselect", lines[3])
        self.assertNotIn("avb", lines[3])
        self.assertIn("/odm", lines[4])

        # Idempotent when matching entry already exists.
        patched2, info2 = pack_boot.patch_first_stage_fstab_vendor_dlkm(patched)
        self.assertFalse(info2["changed"])
        self.assertTrue(info2["already_present"])
        self.assertEqual(patched2, patched)

        # Conflict on AVB mismatch fails closed.
        with self.assertRaisesRegex(ValueError, "conflict"):
            pack_boot.patch_first_stage_fstab_vendor_dlkm(patched, avb_mode="avb")

        # Inherits avb when vendor lines carry avb.
        avb_sample = (
            "vendor /vendor ext4 ro,barrier=1 wait,slotselect,avb,logical,first_stage_mount\n"
            "vendor /vendor erofs ro wait,slotselect,avb,logical,first_stage_mount\n"
            "odm /odm erofs ro wait,slotselect,logical,first_stage_mount\n"
        )
        patched_avb, info_avb = pack_boot.patch_first_stage_fstab_vendor_dlkm(avb_sample)
        self.assertEqual(info_avb["avb_flags"], ["avb"])
        self.assertIn(",avb", patched_avb.splitlines()[2])

        # Rejects duplicate, slot-suffixed, forbidden flags, or missing anchor.
        for bad_text in (
            "odm /odm erofs ro wait,slotselect,logical,first_stage_mount\n",
            sample + "vendor_dlkm_b /vendor_dlkm ext4 ro wait,logical,first_stage_mount,slotselect\n",
            sample + "vendor_dlkm /vendor_dlkm ext4 ro wait,logical,first_stage_mount,slotselect,nofail\n",
            patched + "vendor_dlkm /vendor_dlkm ext4 ro wait,logical,first_stage_mount,slotselect\n",
        ):
            with self.assertRaises(ValueError):
                pack_boot.patch_first_stage_fstab_vendor_dlkm(bad_text)

        # CPIO diff gate: allows fstab.qcom only when enabled; rejects unauthorized edits.
        fstab_fields = [1, stat.S_IFREG | 0o640, 0, 0, 1, 0, len(sample), 0, 0, 0, 0, 11, 0]
        oplus_fields = [2, stat.S_IFREG | 0o644, 0, 0, 1, 0, 4, 0, 0, 0, 0, 12, 0]
        stock_entries = [
            (b"fstab.qcom", fstab_fields, sample.encode("utf-8")),
            (b"oplus.fstab", oplus_fields, b"orig"),
        ]
        updated, _ov = pack_boot.apply_vendor_dlkm_fstab_overlay(stock_entries)
        pack_boot.verify_ramdisk_cpio_diff(stock_entries, updated, allow_fstab_qcom=True)
        with self.assertRaisesRegex(ValueError, "unauthorized"):
            pack_boot.verify_ramdisk_cpio_diff(stock_entries, updated, allow_fstab_qcom=False)
        tampered = list(updated)
        tampered[1] = (b"oplus.fstab", list(oplus_fields), b"hack")
        with self.assertRaisesRegex(ValueError, "unauthorized"):
            pack_boot.verify_ramdisk_cpio_diff(stock_entries, tampered, allow_fstab_qcom=True)

    def test_vendor_dlkm_fstab_a_only_findx3_adaptive_slotselect(self) -> None:
        fx3_sample = (
            "vendor /vendor ext4 ro,barrier=1,discard wait,avb=vbmeta_vendor,logical,first_stage_mount\n"
            "vendor /vendor erofs ro wait,avb=vbmeta_vendor,logical,first_stage_mount\n"
            "odm /odm ext4 ro,barrier=1 wait,logical,first_stage_mount\n"
        )
        patched_match, info_match = pack_boot.patch_first_stage_fstab_vendor_dlkm(
            fx3_sample, expected_slotselect=False
        )
        self.assertTrue(info_match["changed"])
        self.assertFalse(info_match["slotselect"])
        self.assertEqual(info_match["avb_flags"], ["avb=vbmeta_vendor"])
        vdlkm_line = patched_match.splitlines()[2]
        self.assertIn("wait,logical,first_stage_mount,avb=vbmeta_vendor", vdlkm_line)
        self.assertNotIn("slotselect", vdlkm_line)

        patched_none, info_none = pack_boot.patch_first_stage_fstab_vendor_dlkm(
            fx3_sample, avb_mode="none", expected_slotselect=False
        )
        self.assertFalse(info_none["slotselect"])
        self.assertEqual(info_none["avb_flags"], [])
        self.assertTrue(patched_none.splitlines()[2].endswith("wait,logical,first_stage_mount"))

        patched_none2, info_none2 = pack_boot.patch_first_stage_fstab_vendor_dlkm(
            patched_none, avb_mode="none", expected_slotselect=False
        )
        self.assertFalse(info_none2["changed"])
        self.assertEqual(patched_none2, patched_none)

        with self.assertRaisesRegex(ValueError, "slotselect"):
            pack_boot.patch_first_stage_fstab_vendor_dlkm(fx3_sample, expected_slotselect=True)
        bad_aonly = (
            fx3_sample
            + "vendor_dlkm /vendor_dlkm ext4 noatime,ro,errors=panic wait,logical,first_stage_mount,slotselect\n"
        )
        with self.assertRaisesRegex(ValueError, "must not include 'slotselect'"):
            pack_boot.has_valid_vendor_dlkm_fstab_entry(bad_aonly)
        bad_ab = (
            "vendor /vendor erofs ro wait,slotselect,logical,first_stage_mount\n"
            "vendor_dlkm /vendor_dlkm ext4 noatime,ro,errors=panic wait,logical,first_stage_mount\n"
        )
        with self.assertRaisesRegex(ValueError, "missing required fs_mgr flag 'slotselect'"):
            pack_boot.has_valid_vendor_dlkm_fstab_entry(bad_ab)


if __name__ == "__main__":
    unittest.main()
