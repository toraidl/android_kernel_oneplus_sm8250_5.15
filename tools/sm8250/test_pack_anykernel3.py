#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host-only unit tests for tools/sm8250/pack_anykernel3.py."""

from __future__ import annotations

import io
import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import pack_anykernel3 as ak3  # noqa: E402
from test_boot_pack_gates import make_synthetic_ko  # noqa: E402


def make_synthetic_kernel(release: str = "5.15.197-o-g123456789abc") -> bytes:
    return b"\x00" * 56 + b"ARM\x64" + b"\x00" * 64 + f"Linux version {release} (builder) ".encode("ascii")


def make_synthetic_ksuinit(e_machine: int = ak3.EM_AARCH64) -> bytes:
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    return struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, e_machine, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0
    )


def make_synthetic_ksu_lkm(
    root: Path,
    *,
    versions: list[tuple[str, int]] = (("printk", 0xAABBCCDD),),
    name: str = "ksu-lkm",
) -> tuple[Path, str]:
    ksu_dir = root / name
    ksu_dir.mkdir(parents=True, exist_ok=True)
    (ksu_dir / "ksuinit").write_bytes(make_synthetic_ksuinit())
    (ksu_dir / "ksuinit").chmod(0o755)
    (ksu_dir / "kernelsu.ko").write_bytes(make_synthetic_ko(versions=list(versions)))
    symvers_text = "".join(
        f"0x{crc:08x}\t{sym}\tvmlinux\tEXPORT_SYMBOL\n" for sym, crc in versions
    )
    return ksu_dir, symvers_text


def make_synthetic_dtb(tag: bytes) -> bytes:
    return ak3.FDT_MAGIC + tag + b"\x00" * 64


def make_synthetic_ext4(tag: bytes, size: int = 4096) -> bytes:
    buf = bytearray(size)
    struct.pack_into("<H", buf, ak3.EXT4_MAGIC_OFFSET, ak3.EXT4_SUPER_MAGIC)
    buf[2048 : 2048 + len(tag)] = tag
    return bytes(buf)


def make_synthetic_template(root: Path) -> Path:
    tpl = root / "ak3-template"
    for rel in ak3.REQUIRED_TEMPLATE_FILES:
        dst = tpl / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(f"#!/bin/sh\n# stub {rel}\n".encode("ascii"))
        dst.chmod(0o755)
    (tpl / "LICENSE").write_text("GPL-3.0\n", encoding="utf-8")
    return tpl


class PackAnyKernel3Tests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="sm8250-ak3-test-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tpl = make_synthetic_template(self.root)
        self.core_dir = self.root / "core-123456789"
        img_path = self.core_dir / "arch/arm64/boot/Image"
        img_path.parent.mkdir(parents=True)
        img_path.write_bytes(make_synthetic_kernel())
        self.ksu_dir, symvers_text = make_synthetic_ksu_lkm(self.root)
        self.symvers_path = self.core_dir / "vmlinux.symvers"
        self.symvers_path.write_text(symvers_text, encoding="utf-8")

        self.rel_dir = self.root / "release-test"
        kebab_dtb = self.rel_dir / "dtb/kebab/kona-v2.1-19805.dtb"
        findx3_dtb = self.rel_dir / "dtb/findx3/kona-v2.1-20061.dtb"
        kebab_dtb.parent.mkdir(parents=True)
        findx3_dtb.parent.mkdir(parents=True)
        kebab_dtb.write_bytes(make_synthetic_dtb(b"kebab-19805"))
        findx3_dtb.write_bytes(make_synthetic_dtb(b"findx3-20061"))

        kebab_vdlkm = self.rel_dir / "vendor_dlkm-kebab-5.15.197-123456789.img"
        findx3_vdlkm = self.rel_dir / "vendor_dlkm-findx3-5.15.197-123456789.img"
        kebab_vdlkm.write_bytes(make_synthetic_ext4(b"kebab-vdlkm"))
        findx3_vdlkm.write_bytes(make_synthetic_ext4(b"findx3-vdlkm"))

        manifest = {
            "head_commit": "123456789" + "0" * 31,
            "core_commit": "123456789" + "0" * 31,
            "kernel_release": "5.15.197-o-g123456789abc",
            "core_dir": str(self.core_dir),
            "boards": {
                "kebab": {
                    "dtb": {"out_dtb": str(kebab_dtb)},
                    "vendor_dlkm": {"path": str(kebab_vdlkm)},
                },
                "findx3": {
                    "dtb": {"out_dtb": str(findx3_dtb)},
                    "vendor_dlkm": {"path": str(findx3_vdlkm)},
                },
            },
        }
        (self.rel_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    def test_cli_release_dir_pack_verify_and_determinism(self) -> None:
        buf1 = io.StringIO()
        with patch.object(sys, "stdout", buf1):
            rc = ak3.main([
                "--ak3-template", str(self.tpl),
                "--release-dir", str(self.rel_dir),
                "--ksu-lkm-dir", str(self.ksu_dir),
                "--update-sha256sums",
            ])
        self.assertEqual(rc, 0)
        rep1 = json.loads(buf1.getvalue())
        self.assertTrue(rep1["verify"]["ok"])
        self.assertTrue(rep1["verify"]["ksu_lkm_bundled"])
        self.assertTrue(rep1["pack"]["ksu_lkm"]["enabled"])
        self.assertTrue(rep1["pack"]["ksu_lkm"]["abi_verified"])
        self.assertIn("sh", rep1["verify"]["shells_checked"])
        zip_path = Path(rep1["pack"]["zip_path"])
        self.assertEqual(zip_path.name, "AnyKernel3-sm8250-5.15.197-123456789-kebab-findx3.zip")
        self.assertTrue(zip_path.is_file())

        with zipfile.ZipFile(zip_path, "r") as zf:
            names = set(zf.namelist())
            self.assertIn(ak3.KSUINIT_ZIP_PATH, names)
            self.assertIn(ak3.KSU_KO_ZIP_PATH, names)
            ak_sh = zf.read("anykernel.sh").decode("utf-8")
            self.assertIn("KSUINIT_SHA=", ak_sh)
            self.assertIn("KSU_KO_SHA=", ak_sh)
            self.assertIn("mv init init.real", ak_sh)

        sha_lines = (self.rel_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        self.assertEqual(sha_lines, [f"{rep1['pack']['zip_sha256']}  {zip_path.name}"])

        # Re-packing to a second path produces byte-identical zip (deterministic metadata/gzip).
        zip2 = self.root / "second.zip"
        buf2 = io.StringIO()
        with patch.object(sys, "stdout", buf2):
            rc2 = ak3.main([
                "--ak3-template", str(self.tpl),
                "--release-dir", str(self.rel_dir),
                "--ksu-lkm-dir", str(self.ksu_dir),
                "--out", str(zip2),
            ])
        self.assertEqual(rc2, 0)
        rep2 = json.loads(buf2.getvalue())
        self.assertEqual(rep1["pack"]["zip_sha256"], rep2["pack"]["zip_sha256"])

        # Re-running --update-sha256sums replaces existing entry without duplicating lines.
        ak3.update_sha256sums(self.rel_dir / "SHA256SUMS", zip_path.name, rep1["pack"]["zip_sha256"])
        sha_lines2 = (self.rel_dir / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(sha_lines2), 1)

    def test_default_ksu_lkm_autodiscovery_and_opt_out(self) -> None:
        # Auto-discovers DEFAULT_KSU_LKM_DIR when neither --ksu-lkm-dir nor --no-ksu-lkm is passed.
        auto_zip = self.root / "auto-ksu.zip"
        buf_auto = io.StringIO()
        with patch.object(ak3, "DEFAULT_KSU_LKM_DIR", self.ksu_dir), patch.object(sys, "stdout", buf_auto):
            rc = ak3.main([
                "--ak3-template", str(self.tpl),
                "--release-dir", str(self.rel_dir),
                "--out", str(auto_zip),
            ])
        self.assertEqual(rc, 0)
        rep_auto = json.loads(buf_auto.getvalue())
        self.assertTrue(rep_auto["pack"]["ksu_lkm"]["enabled"])
        self.assertTrue(rep_auto["verify"]["ksu_lkm_bundled"])

        # Fails cleanly when DEFAULT_KSU_LKM_DIR is missing and --no-ksu-lkm is not set.
        with patch.object(ak3, "DEFAULT_KSU_LKM_DIR", self.root / "missing-ksu"), \
                patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                ak3.main([
                    "--ak3-template", str(self.tpl),
                    "--release-dir", str(self.rel_dir),
                    "--out", str(self.root / "fail.zip"),
                ])
            self.assertEqual(cm.exception.code, 2)

        # --no-ksu-lkm opts out cleanly and omits KSU assets & injection script blocks.
        noksu_zip = self.root / "noksu.zip"
        buf_noksu = io.StringIO()
        with patch.object(sys, "stdout", buf_noksu):
            rc_noksu = ak3.main([
                "--ak3-template", str(self.tpl),
                "--release-dir", str(self.rel_dir),
                "--no-ksu-lkm",
                "--out", str(noksu_zip),
            ])
        self.assertEqual(rc_noksu, 0)
        rep_noksu = json.loads(buf_noksu.getvalue())
        self.assertFalse(rep_noksu["pack"]["ksu_lkm"]["enabled"])
        self.assertFalse(rep_noksu["verify"]["ksu_lkm_bundled"])
        with zipfile.ZipFile(noksu_zip, "r") as zf:
            names = set(zf.namelist())
            self.assertNotIn(ak3.KSUINIT_ZIP_PATH, names)
            self.assertNotIn(ak3.KSU_KO_ZIP_PATH, names)
            ak_sh = zf.read("anykernel.sh").decode("utf-8")
            self.assertNotIn("KSUINIT_SHA=", ak_sh)
            self.assertNotIn("mv init init.real", ak_sh)

        # Combining --no-ksu-lkm with --ksu-lkm-dir is rejected.
        with patch.object(sys, "stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as cm2:
                ak3.main([
                    "--ak3-template", str(self.tpl),
                    "--release-dir", str(self.rel_dir),
                    "--no-ksu-lkm",
                    "--ksu-lkm-dir", str(self.ksu_dir),
                ])
            self.assertEqual(cm2.exception.code, 2)

    def test_input_validation_gates(self) -> None:
        bad_img = self.root / "bad-Image"
        bad_img.write_bytes(b"\x00" * 56 + b"ARM\x64" + b"\x00" * 64 + b"Linux version 6.18.0 ")
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "5.15 release banner"):
            ak3.validate_kernel_image(bad_img)

        bad_dtb = self.root / "bad.dtb"
        bad_dtb.write_bytes(b"NOT_A_DTB" + b"\x00" * 64)
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "invalid FDT magic"):
            ak3.validate_dtb(bad_dtb, "kebab")

        bad_vdlkm = self.root / "bad.img"
        bad_vdlkm.write_bytes(b"\x00" * 4096)
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "ext4 superblock magic"):
            ak3.validate_ext4_image(bad_vdlkm, "findx3")

        bad_tpl = self.root / "bad-tpl"
        bad_tpl.mkdir()
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "missing required file"):
            ak3.validate_ak3_template(bad_tpl)

        bad_ksu_arch = self.root / "bad-ksu-arch"
        bad_ksu_arch.mkdir()
        (bad_ksu_arch / "ksuinit").write_bytes(make_synthetic_ksuinit(e_machine=62))
        (bad_ksu_arch / "kernelsu.ko").write_bytes(make_synthetic_ko(versions=[("printk", 0xAABBCCDD)]))
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "ELF machine mismatch"):
            ak3.validate_ksu_lkm(bad_ksu_arch)

        bad_ksu_novers = self.root / "bad-ksu-novers"
        bad_ksu_novers.mkdir()
        (bad_ksu_novers / "ksuinit").write_bytes(make_synthetic_ksuinit())
        (bad_ksu_novers / "kernelsu.ko").write_bytes(make_synthetic_ko(versions=[]))
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "modversions __versions"):
            ak3.validate_ksu_lkm(bad_ksu_novers)

        bad_symvers = self.root / "bad-vmlinux.symvers"
        bad_symvers.write_text("0xdeadbeef\tprintk\tvmlinux\tEXPORT_SYMBOL\n", encoding="utf-8")
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "ABI mismatch"):
            ak3.validate_ksu_lkm(self.ksu_dir, vmlinux_symvers=bad_symvers)

        missing_symvers = self.root / "missing-vmlinux.symvers"
        missing_symvers.write_text("0x11111111\tother_sym\tvmlinux\tEXPORT_SYMBOL\n", encoding="utf-8")
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "ABI mismatch"):
            ak3.validate_ksu_lkm(self.ksu_dir, vmlinux_symvers=missing_symvers)

        with self.assertRaisesRegex(ak3.AnyKernelPackError, "provided together"):
            ak3.build_anykernel_sh(
                kernel_release="5.15.197-test",
                kebab_gz_sha="a" * 64,
                kebab_raw_sha="b" * 64,
                kebab_raw_size=4096,
                findx3_gz_sha="c" * 64,
                findx3_raw_sha="d" * 64,
                findx3_raw_size=4096,
                ksuinit_sha="e" * 64,
                ksu_ko_sha=None,
            )

    def test_verify_detects_tampered_payloads(self) -> None:
        out_zip = self.root / "valid.zip"
        discovered = ak3.resolve_release_inputs(self.rel_dir)
        ak3.pack_anykernel3(
            ak3_template=self.tpl,
            kernel_image=discovered["kernel_image"],
            kebab_dtb=discovered["boards"]["kebab"]["dtb"],
            findx3_dtb=discovered["boards"]["findx3"]["dtb"],
            kebab_vendor_dlkm=discovered["boards"]["kebab"]["vendor_dlkm"],
            findx3_vendor_dlkm=discovered["boards"]["findx3"]["vendor_dlkm"],
            out_zip=out_zip,
            ksu_lkm_dir=self.ksu_dir,
            vmlinux_symvers=self.symvers_path,
            commit_tag="123456789",
        )

        def rewrite_zip(dst: Path, mutator) -> None:
            with zipfile.ZipFile(out_zip, "r") as zin, zipfile.ZipFile(dst, "w") as zout:
                for item in zin.infolist():
                    data = zin.read(item.filename)
                    res = mutator(item.filename, data)
                    if res is None:
                        continue
                    zout.writestr(item, res)

        tampered_vdlkm = self.root / "tampered-vdlkm.zip"
        rewrite_zip(
            tampered_vdlkm,
            lambda n, d: d + b"\x00" if n == "boards/kebab/vendor_dlkm-kebab.img.gz" else d,
        )
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "VDLKM_GZ_SHA mismatch"):
            ak3.verify_anykernel3_zip(tampered_vdlkm)

        tampered_ksuinit = self.root / "tampered-ksuinit.zip"
        rewrite_zip(
            tampered_ksuinit,
            lambda n, d: d + b"\x00" if n == ak3.KSUINIT_ZIP_PATH else d,
        )
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "KSUINIT_SHA mismatch"):
            ak3.verify_anykernel3_zip(tampered_ksuinit, vmlinux_symvers=self.symvers_path)

        tampered_ksuko = self.root / "tampered-ksuko.zip"
        rewrite_zip(
            tampered_ksuko,
            lambda n, d: d + b"\x00" if n == ak3.KSU_KO_ZIP_PATH else d,
        )
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "KSU_KO_SHA mismatch"):
            ak3.verify_anykernel3_zip(tampered_ksuko, vmlinux_symvers=self.symvers_path)

        incomplete_ksu = self.root / "incomplete-ksu.zip"
        rewrite_zip(
            incomplete_ksu,
            lambda n, d: None if n == ak3.KSU_KO_ZIP_PATH else d,
        )
        with self.assertRaisesRegex(ak3.AnyKernelPackError, "incomplete KSU LKM payload"):
            ak3.verify_anykernel3_zip(incomplete_ksu)

        with self.assertRaisesRegex(ak3.AnyKernelPackError, "presence mismatch"):
            ak3.verify_anykernel3_zip(out_zip, expect_ksu_lkm=False)

    def test_parse_verify_boot_spec(self) -> None:
        board, var, path = ak3.parse_verify_boot_spec("kebab:ksu:/tmp/boot.img")
        self.assertEqual((board, var, path), ("kebab", "ksu", Path("/tmp/boot.img")))
        for bad in ("kebab:ksulkm:/tmp/b.img", "other:ksu:/tmp/b.img", "kebab:ksu"):
            with self.assertRaises(ak3.AnyKernelPackError):
                ak3.parse_verify_boot_spec(bad)


if __name__ == "__main__":
    unittest.main()
