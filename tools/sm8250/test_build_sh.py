#!/usr/bin/env python3
"""Host-side regression tests for the DTB/pack-boot shell entry points."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import test_pack_anykernel3 as ak3_test


ROOT = Path(__file__).resolve().parents[2]
BUILD_SH = ROOT / "build.sh"


class BuildShellTests(unittest.TestCase):
    def test_dtb_make_tracks_includes_and_flags(self) -> None:
        dtc = ROOT / "out/core/scripts/dtc/dtc"
        if not (dtc.is_file() or shutil.which("dtc")) or not shutil.which("cc"):
            self.skipTest("requires dtc and cc")
        with tempfile.TemporaryDirectory() as tmp:
            name = "kona-v2.1-19805.dtb"
            out = Path(tmp) / name
            out.write_bytes(b"old build without dependencies")
            source = shutil.copytree(ROOT / "devicetree", Path(tmp) / "devicetree")
            command = ["make", "-s", "-C", str(source), f"SRCTREE={ROOT}", f"OUT_DIR={tmp}", name]
            subprocess.run(command, check=True)
            original = out.read_bytes()
            self.assertEqual(original[:4], bytes.fromhex("d00dfeed"))
            stamp = out.stat().st_mtime_ns
            subprocess.run(command, check=True)
            self.assertEqual(out.stat().st_mtime_ns, stamp)
            with (source / "qcom/kona.dtsi").open("a") as stream:
                stream.write("\n/ { test-shared-include; };\n")
            subprocess.run(command, check=True)
            self.assertIn(b"test-shared-include", out.read_bytes())
            original = out.read_bytes()
            subprocess.run(command + ["EXTRA_CPPFLAGS=-DSM8250_DISABLE_PSCI_CPUIDLE"], check=True)
            self.assertNotEqual(out.read_bytes(), original)

    def run_pack(self, *args: str) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env["OPLUS_TARGET"] = "kebab"
        return subprocess.run(
            [str(BUILD_SH), "pack-boot", *args],
            cwd=ROOT,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_shell_has_valid_syntax(self) -> None:
        result = subprocess.run(
            ["bash", "-n", str(BUILD_SH)],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_pack_boot_rejects_mixed_native_and_legacy_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            dtb_dir = Path(temp)
            for name in (
                "kona-v2.1-19805.dtb",
                "dtb-report.json",
                "kona-5.15-kebab.dtb",
                "migration-report.json",
            ):
                (dtb_dir / name).write_bytes(b"placeholder")
            (dtb_dir / "stock-summary.json").write_text("{}")
            result = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--kernel-image", str(dtb_dir / "Image"),
                "--module-root", str(dtb_dir / "modules"),
                "--module-manifest", str(dtb_dir / "manifest.json"),
                "--migration-dir", str(dtb_dir),
                "--validate-only",
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("both native and legacy DTB/report pairs", result.stderr)

    def test_pack_boot_keeps_legacy_only_pair_compatible(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            dtb_dir = Path(temp)
            for name in ("kona-5.15-kebab.dtb", "migration-report.json"):
                (dtb_dir / name).write_bytes(b"placeholder")
            (dtb_dir / "stock-summary.json").write_text("{}")
            result = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--kernel-image", str(dtb_dir / "Image"),
                "--module-root", str(dtb_dir / "modules"),
                "--module-manifest", str(dtb_dir / "manifest.json"),
                "--migration-dir", str(dtb_dir),
                "--validate-only",
            )
        self.assertNotIn("no complete DTB/report pair", result.stderr)
        # The shell selected the legacy pair and reached pack_boot.py.  A
        # malformed temporary summary then fails at the Python identity gate.
        self.assertIn("unsupported stock summary schema", result.stderr)

    def test_explicit_native_dtb_infers_sibling_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            dtb_dir = Path(temp)
            dtb = dtb_dir / "kona-v2.1-19805.dtb"
            dtb.write_bytes(b"placeholder")
            (dtb_dir / "dtb-report.json").write_bytes(b"placeholder")
            (dtb_dir / "stock-summary.json").write_text("{}")
            result = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--kernel-image", str(dtb_dir / "Image"),
                "--module-root", str(dtb_dir / "modules"),
                "--module-manifest", str(dtb_dir / "manifest.json"),
                "--dtb", str(dtb),
                "--validate-only",
            )
        self.assertNotIn("inferred DTB report is missing", result.stderr)
        # The inferred sibling report was handed to pack_boot.py, whose first
        # identity gate rejects this deliberately malformed temporary summary.
        self.assertIn("unsupported stock summary schema", result.stderr)

    def test_pack_boot_forwards_feature_overrides_for_native_modules(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            dtb_dir = Path(temp)
            dtb = dtb_dir / "kona-v2.1-19805.dtb"
            dtb.write_bytes(b"placeholder")
            (dtb_dir / "dtb-report.json").write_bytes(b"placeholder")
            (dtb_dir / "stock-summary.json").write_text("{}")
            (dtb_dir / "vmlinux.symvers").write_text("")
            result = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--kernel-image", str(dtb_dir / "Image"),
                "--module-root", str(dtb_dir / "modules"),
                "--module-manifest", str(dtb_dir / "manifest.json"),
                "--dtb", str(dtb),
                "--native-modules",
                "--vmlinux-symvers", str(dtb_dir / "vmlinux.symvers"),
                "--feature", "hybridswap=yes",
                "--validate-only",
            )
            self.assertNotIn("unknown pack-boot argument", result.stderr)
            self.assertIn("unsupported stock summary schema", result.stderr)

            # Without --native-modules, --feature is rejected by pack_boot.py.
            rejected = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--kernel-image", str(dtb_dir / "Image"),
                "--module-root", str(dtb_dir / "modules"),
                "--module-manifest", str(dtb_dir / "manifest.json"),
                "--dtb", str(dtb),
                "--feature", "hybridswap=yes",
                "--validate-only",
            )
            self.assertEqual(rejected.returncode, 2)
            self.assertIn("--feature requires --native-modules", rejected.stderr)

    def test_pack_boot_forwards_vendor_dlkm_flags(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            dtb_dir = Path(temp)
            dtb = dtb_dir / "kona-v2.1-19805.dtb"
            dtb.write_bytes(b"placeholder")
            (dtb_dir / "dtb-report.json").write_bytes(b"placeholder")
            (dtb_dir / "stock-summary.json").write_text("{}")
            result = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--kernel-image", str(dtb_dir / "Image"),
                "--zero-boot-modules",
                "--dtb", str(dtb),
                "--vendor-dlkm-fstab",
                "--vendor-dlkm-avb", "none",
                "--validate-only",
            )
            self.assertNotIn("unknown pack-boot argument", result.stderr)
            self.assertIn("unsupported stock summary schema", result.stderr)

            rejected = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--kernel-image", str(dtb_dir / "Image"),
                "--zero-boot-modules",
                "--dtb", str(dtb),
                "--vendor-dlkm-avb", "avb",
                "--validate-only",
            )
            self.assertEqual(rejected.returncode, 2)
            self.assertIn("--vendor-dlkm-avb requires --vendor-dlkm-fstab", rejected.stderr)

    def test_pack_boot_forwards_base_boot_and_stock_ramdisk(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            dtb_dir = Path(temp)
            dtb = dtb_dir / "kona-v2.1-19805.dtb"
            dtb.write_bytes(b"placeholder")
            (dtb_dir / "dtb-report.json").write_bytes(b"placeholder")
            (dtb_dir / "stock-summary.json").write_text("{}")

            forwarded = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--base-boot", str(dtb_dir / "base.img"),
                "--stock-ramdisk", str(dtb_dir / "ramdisk.stock"),
                "--bootconfig-profile", "preserve",
                "--kernel-image", str(dtb_dir / "Image"),
                "--zero-boot-modules",
                "--dtb", str(dtb),
                "--vendor-dlkm-fstab",
                "--validate-only",
            )
            self.assertNotIn("unknown pack-boot argument", forwarded.stderr)
            self.assertNotIn("exactly one of --stock-boot or --base-boot", forwarded.stderr)
            self.assertIn("unsupported stock summary schema", forwarded.stderr)

            both = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--base-boot", str(dtb_dir / "base.img"),
                "--kernel-image", str(dtb_dir / "Image"),
                "--zero-boot-modules",
                "--dtb", str(dtb),
                "--validate-only",
            )
            self.assertEqual(both.returncode, 2)
            self.assertIn("exactly one of --stock-boot or --base-boot is required", both.stderr)

            neither = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--kernel-image", str(dtb_dir / "Image"),
                "--zero-boot-modules",
                "--dtb", str(dtb),
                "--validate-only",
            )
            self.assertEqual(neither.returncode, 2)
            self.assertIn("exactly one of --stock-boot or --base-boot is required", neither.stderr)

            bad_ramdisk = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--stock-ramdisk", str(dtb_dir / "ramdisk.stock"),
                "--kernel-image", str(dtb_dir / "Image"),
                "--zero-boot-modules",
                "--dtb", str(dtb),
                "--validate-only",
            )
            self.assertEqual(bad_ramdisk.returncode, 2)
            self.assertIn("--stock-ramdisk requires --base-boot", bad_ramdisk.stderr)

            none_bc = self.run_pack(
                "--stock-dir", str(dtb_dir),
                "--stock-boot", str(dtb_dir / "stock.img"),
                "--bootconfig-profile", "none",
                "--kernel-image", str(dtb_dir / "Image"),
                "--zero-boot-modules",
                "--dtb", str(dtb),
                "--validate-only",
            )
            self.assertNotIn("unknown pack-boot argument", none_bc.stderr)
            self.assertNotIn("invalid choice", none_bc.stderr)
            self.assertIn("unsupported stock summary schema", none_bc.stderr)

    def run_pack_ak3(
        self, *args: str, env_extra: dict[str, str] | None = None
    ) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.pop("OPLUS_TARGET", None)
        env.pop("AK3_TEMPLATE", None)
        env.pop("KSU_LKM_DIR", None)
        env.pop("MAGISKBOOT", None)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [str(BUILD_SH), "pack-ak3", *args],
            cwd=ROOT,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )

    def test_pack_ak3_forwards_arguments_and_env(self) -> None:
        help_res = self.run_pack_ak3("--help")
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("--ak3-template", help_res.stdout)
        self.assertIn("--release-dir", help_res.stdout)
        self.assertIn("--ksu-lkm-dir", help_res.stdout)
        self.assertIn("--no-ksu-lkm", help_res.stdout)
        self.assertIn("--vmlinux-symvers", help_res.stdout)
        self.assertIn("--magiskboot", help_res.stdout)

        usage_res = subprocess.run(
            [str(BUILD_SH), "help"],
            cwd=ROOT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(usage_res.returncode, 0, usage_res.stderr)
        self.assertIn("KSU_LKM_DIR", usage_res.stdout)

        missing_tpl = self.run_pack_ak3("--release-dir", "/nonexistent")
        self.assertEqual(missing_tpl.returncode, 2)
        self.assertNotIn("Unknown command", missing_tpl.stderr)
        self.assertNotIn("OPLUS_TARGET", missing_tpl.stderr)
        self.assertIn("--ak3-template", missing_tpl.stderr)

        with tempfile.TemporaryDirectory(prefix="sm8250-buildsh-ak3-") as tmp:
            root = Path(tmp)
            tpl = ak3_test.make_synthetic_template(root)
            core_dir = root / "core-abcdef123"
            img_path = core_dir / "arch/arm64/boot/Image"
            img_path.parent.mkdir(parents=True)
            img_path.write_bytes(ak3_test.make_synthetic_kernel("5.15.197-o-gabcdef123456"))
            ksu_dir, symvers_text = ak3_test.make_synthetic_ksu_lkm(root)
            (core_dir / "vmlinux.symvers").write_text(symvers_text, encoding="utf-8")

            rel_dir = root / "release-test"
            kebab_dtb = rel_dir / "dtb/kebab/kona-v2.1-19805.dtb"
            findx3_dtb = rel_dir / "dtb/findx3/kona-v2.1-20061.dtb"
            kebab_dtb.parent.mkdir(parents=True)
            findx3_dtb.parent.mkdir(parents=True)
            kebab_dtb.write_bytes(ak3_test.make_synthetic_dtb(b"kebab"))
            findx3_dtb.write_bytes(ak3_test.make_synthetic_dtb(b"findx3"))

            kebab_vdlkm = rel_dir / "vendor_dlkm-kebab-5.15.197-abcdef123.img"
            findx3_vdlkm = rel_dir / "vendor_dlkm-findx3-5.15.197-abcdef123.img"
            kebab_vdlkm.write_bytes(ak3_test.make_synthetic_ext4(b"kebab"))
            findx3_vdlkm.write_bytes(ak3_test.make_synthetic_ext4(b"findx3"))

            manifest = {
                "core_commit": "abcdef123" + "0" * 31,
                "kernel_release": "5.15.197-o-gabcdef123456",
                "core_dir": str(core_dir),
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
            (rel_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            bad_rel = self.run_pack_ak3(
                "--ak3-template", str(tpl),
                "--release-dir", str(root / "missing-rel"),
            )
            self.assertEqual(bad_rel.returncode, 2)
            self.assertIn("release directory does not exist", bad_rel.stderr)

            out_zip = root / "forwarded-ak3.zip"
            res = self.run_pack_ak3(
                "--release-dir", str(rel_dir),
                "--out", str(out_zip),
                "--update-sha256sums",
                env_extra={
                    "AK3_TEMPLATE": str(tpl),
                    "KSU_LKM_DIR": str(ksu_dir),
                },
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            report = json.loads(res.stdout)
            self.assertTrue(report["verify"]["ok"])
            self.assertTrue(report["verify"]["ksu_lkm_bundled"])
            self.assertTrue(report["pack"]["ksu_lkm"]["enabled"])
            self.assertTrue(report["pack"]["ksu_lkm"]["abi_verified"])
            self.assertTrue(out_zip.is_file())
            self.assertEqual(Path(report["pack"]["zip_path"]), out_zip)
            sha_text = (root / "SHA256SUMS").read_text(encoding="utf-8")
            self.assertIn(f"{report['pack']['zip_sha256']}  {out_zip.name}", sha_text)

            noksu_zip = root / "forwarded-ak3-noksu.zip"
            res_noksu = self.run_pack_ak3(
                "--release-dir", str(rel_dir),
                "--no-ksu-lkm",
                "--out", str(noksu_zip),
                env_extra={"AK3_TEMPLATE": str(tpl)},
            )
            self.assertEqual(res_noksu.returncode, 0, res_noksu.stderr)
            rep_noksu = json.loads(res_noksu.stdout)
            self.assertTrue(rep_noksu["verify"]["ok"])
            self.assertFalse(rep_noksu["verify"]["ksu_lkm_bundled"])
            self.assertFalse(rep_noksu["pack"]["ksu_lkm"]["enabled"])


if __name__ == "__main__":
    unittest.main()
