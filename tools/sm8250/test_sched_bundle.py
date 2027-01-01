"""Host tests for the shared scheduler payload in exported vendor bundles."""
import tempfile
import unittest
from pathlib import Path

from export_kernel_bundle import (
    BundleError,
    DEFAULT_NETMGR_ALLOWLIST,
    OPTIONAL_VENDOR_PATHS,
    PERF_BOOST,
    PERF_TARGET,
    QCOM_POST_BOOT,
    REQUIRED_VENDOR_PATHS,
    _inspect_boot_image,
    scheduler_payload,
    verify_bundle,
)
import export_vendor
import hashlib
import json
import gzip
import pack_boot
from boot_v2 import build_boot_v2, compute_boot_id
import struct


class SchedulerBundleTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.stock = self.root / QCOM_POST_BOOT
        self.stock.parent.mkdir()
        self.stock.write_text("#!/vendor/bin/sh\n# license\necho stock\n")
        self.perf = self.root / PERF_TARGET
        self.perf.parent.mkdir(parents=True)
        self.perf.write_text('<ResourceConfigs><PerfResources><Config Node="stock"/>'
                             '</PerfResources></ResourceConfigs>')
        self.boost = self.root / PERF_BOOST
        self.boost.write_text('<BoostConfigs><PerfBoost><Config Id="0x1081" Resources="0x43000000, 0x19"/>'
                              '</PerfBoost></BoostConfigs>')

    def test_stock_and_reexport(self):
        payload = scheduler_payload(self.root)
        self.assertEqual(len(payload), 9)
        self.assertTrue(payload[QCOM_POST_BOOT].endswith(b"echo stock\n"))
        self.assertIn(b'Node="stock"', payload[PERF_TARGET])
        self.assertIn(b'0x4303C000', payload[PERF_BOOST])
        for rel, data in payload.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        self.assertEqual(payload, scheduler_payload(self.root))

    def test_missing_and_redirected_stock(self):
        self.stock.unlink()
        with self.assertRaisesRegex(BundleError, "missing"):
            scheduler_payload(self.root)
        self.stock.symlink_to(self.perf)
        with self.assertRaisesRegex(BundleError, "symlink"):
            scheduler_payload(self.root)

    def test_partial_guard(self):
        self.stock.write_text("#!/vendor/bin/sh\n# SM8250_MULTIKERNEL_GUARD\n")
        with self.assertRaisesRegex(BundleError, "guard"):
            scheduler_payload(self.root)

    def test_invalid_perf(self):
        for xml in ("<", "<ResourceConfigs><PerfResources/></ResourceConfigs>"):
            self.perf.write_text(xml)
            with self.assertRaises(BundleError):
                scheduler_payload(self.root)

    def test_inspect_zero_boot_ko_flag(self):
        page = 4096
        kernel = b"\x00" * 56 + b"ARM\x64" + b"\x00" * 64 + b"Linux version 5.15.197-test "
        cpio_entries = [
            pack_boot.make_dir_entry(b"lib", 1),
            pack_boot.make_dir_entry(b"lib/modules", 2),
            pack_boot.make_dir_entry(b"lib/modules/5.15", 3),
        ]
        trailer = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(pack_boot.TRAILER) + 1, 0]
        cpio = b"".join(pack_boot.build_cpio_record(n, f, d) for n, f, d in cpio_entries) + pack_boot.build_cpio_record(pack_boot.TRAILER, trailer, b"")
        gz = gzip.compress(cpio, compresslevel=9, mtime=0)
        footer = pack_boot.build_bootconfig_footer('kernel.audit = "0"\n')
        ramdisk = gz + b"\x00" * (-len(gz) % 4) + footer
        dtb = b"\xd0\x0d\xfe\xed" + b"\x00" * 60
        hdr = bytearray(page)
        struct.pack_into("<8s10I", hdr, 0, b"ANDROID!", len(kernel), 0, len(ramdisk), 0, 0, 0, 0, page, 2, 0)
        struct.pack_into("<I", hdr, 1644, 1660)
        struct.pack_into("<I", hdr, 1648, len(dtb))
        hdr[576:608] = compute_boot_id(kernel=kernel, ramdisk=ramdisk, second=b"", recovery_dtbo=b"", dtb=dtb)
        template = bytes(hdr) + kernel + b"\x00" * (-len(kernel) % page) + ramdisk + b"\x00" * (-len(ramdisk) % page) + dtb
        boot_bytes = build_boot_v2(
            template, kernel=kernel, ramdisk=ramdisk, second=b"", recovery_dtbo=b"", dtb=dtb,
            cmdline="androidboot.hardware=qcom androidboot.vbmeta.device_state=unlocked bootconfig",
        )
        boot_path = self.root / "boot_noksu.img"
        boot_path.write_bytes(boot_bytes)
        with self.assertRaisesRegex(BundleError, "contains no .ko"):
            _inspect_boot_image(boot_path, "noksu", allow_zero_boot_ko=False)
        info, elfs, warns = _inspect_boot_image(boot_path, "noksu", allow_zero_boot_ko=True)
        self.assertEqual(info["ramdisk_modules_dir"], "")
        self.assertEqual(info["vendor_dlkm_fstab"], False)
        self.assertEqual(elfs, {})
        self.assertEqual(warns, [])

        # Also verify detection of a valid first-stage /vendor_dlkm fstab entry.
        fstab_txt = (
            "vendor /vendor erofs ro wait,slotselect,logical,first_stage_mount\n"
            "vendor_dlkm /vendor_dlkm ext4 noatime,ro,errors=panic wait,logical,first_stage_mount,slotselect\n"
            "odm /odm erofs ro wait,slotselect,logical,first_stage_mount\n"
        ).encode("utf-8")
        fstab_entry = (b"fstab.qcom", [4, 0o100640, 0, 0, 1, 0, len(fstab_txt), 0, 0, 0, 0, 11, 0], fstab_txt)
        cpio2 = b"".join(pack_boot.build_cpio_record(n, f, d) for n, f, d in [*cpio_entries, fstab_entry]) + pack_boot.build_cpio_record(pack_boot.TRAILER, trailer, b"")
        gz2 = gzip.compress(cpio2, compresslevel=9, mtime=0)
        ramdisk2 = gz2 + b"\x00" * (-len(gz2) % 4) + footer
        boot_bytes2 = build_boot_v2(
            template, kernel=kernel, ramdisk=ramdisk2, second=b"", recovery_dtbo=b"", dtb=dtb,
            cmdline="androidboot.hardware=qcom androidboot.vbmeta.device_state=unlocked bootconfig",
        )
        boot_path2 = self.root / "boot_noksu_vdlkm.img"
        boot_path2.write_bytes(boot_bytes2)
        info2, _elfs2, _warns2 = _inspect_boot_image(
            boot_path2, "noksu", allow_zero_boot_ko=True, expected_slotselect=True
        )
        self.assertTrue(info2["vendor_dlkm_fstab"])

        fx3_fstab = (
            "vendor /vendor erofs ro wait,avb=vbmeta_vendor,logical,first_stage_mount\n"
            "vendor_dlkm /vendor_dlkm ext4 noatime,ro,errors=panic wait,logical,first_stage_mount\n"
            "odm /odm erofs ro wait,logical,first_stage_mount\n"
        ).encode("utf-8")
        fx3_entry = (b"fstab.qcom", [4, 0o100640, 0, 0, 1, 0, len(fx3_fstab), 0, 0, 0, 0, 11, 0], fx3_fstab)
        cpio3 = b"".join(pack_boot.build_cpio_record(n, f, d) for n, f, d in [*cpio_entries, fx3_entry]) + pack_boot.build_cpio_record(pack_boot.TRAILER, trailer, b"")
        gz3 = gzip.compress(cpio3, compresslevel=9, mtime=0)
        ramdisk3 = gz3 + b"\x00" * (-len(gz3) % 4) + footer
        boot_bytes3 = build_boot_v2(
            template, kernel=kernel, ramdisk=ramdisk3, second=b"", recovery_dtbo=b"", dtb=dtb,
            cmdline="androidboot.hardware=qcom androidboot.vbmeta.device_state=unlocked bootconfig",
        )
        boot_path3 = self.root / "boot_noksu_fx3_vdlkm.img"
        boot_path3.write_bytes(boot_bytes3)
        info3, _elfs3, _warns3 = _inspect_boot_image(
            boot_path3, "noksu", allow_zero_boot_ko=True, expected_slotselect=False
        )
        self.assertTrue(info3["vendor_dlkm_fstab"])
        with self.assertRaisesRegex(BundleError, "slotselect"):
            _inspect_boot_image(boot_path3, "noksu", allow_zero_boot_ko=True, expected_slotselect=True)

    def test_netmgr_config_not_injected_or_pinned(self):
        self.assertNotIn("etc/data/netmgr_config.xml", REQUIRED_VENDOR_PATHS)
        self.assertNotIn("etc/data/netmgr_config.xml", OPTIONAL_VENDOR_PATHS)
        self.assertEqual(DEFAULT_NETMGR_ALLOWLIST, frozenset())

        profiles = export_vendor.load_profiles()
        for target, profile in profiles.items():
            asset_paths = [row["path"] for row in profile["assets"]]
            self.assertNotIn("etc/data/netmgr_config.xml", asset_paths, target)

        # Verify a synthetic 5.15 bundle passes without etc/data/netmgr_config.xml,
        # and does not reject an explicitly included stock netmgr_config.xml by default.
        page = 4096
        kernel = b"\x00" * 56 + b"ARM\x64" + b"\x00" * 64 + b"Linux version 5.15.197-test "
        cpio_entries = [
            pack_boot.make_dir_entry(b"lib", 1),
            pack_boot.make_dir_entry(b"lib/modules", 2),
            pack_boot.make_dir_entry(b"lib/modules/5.15", 3),
        ]
        trailer = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(pack_boot.TRAILER) + 1, 0]
        cpio = (
            b"".join(pack_boot.build_cpio_record(n, f, d) for n, f, d in cpio_entries)
            + pack_boot.build_cpio_record(pack_boot.TRAILER, trailer, b"")
        )
        gz = gzip.compress(cpio, compresslevel=9, mtime=0)
        footer = pack_boot.build_bootconfig_footer('kernel.audit = "0"\n')
        ramdisk = gz + b"\x00" * (-len(gz) % 4) + footer
        dtb = b"\xd0\x0d\xfe\xed" + b"\x00" * 60
        hdr = bytearray(page)
        struct.pack_into("<8s10I", hdr, 0, b"ANDROID!", len(kernel), 0, len(ramdisk), 0, 0, 0, 0, page, 2, 0)
        struct.pack_into("<I", hdr, 1644, 1660)
        struct.pack_into("<I", hdr, 1648, len(dtb))
        hdr[576:608] = compute_boot_id(kernel=kernel, ramdisk=ramdisk, second=b"", recovery_dtbo=b"", dtb=dtb)
        template = bytes(hdr) + kernel + b"\x00" * (-len(kernel) % page) + ramdisk + b"\x00" * (-len(ramdisk) % page) + dtb
        boot_bytes = build_boot_v2(
            template, kernel=kernel, ramdisk=ramdisk, second=b"", recovery_dtbo=b"", dtb=dtb,
            cmdline="androidboot.hardware=qcom androidboot.vbmeta.device_state=unlocked bootconfig",
        )

        bdir = self.root / "sm8250-kebab-5.15-test"
        vdir = bdir / "vendor"
        (vdir / "etc/init").mkdir(parents=True)
        (bdir / "boot_noksu.img").write_bytes(boot_bytes)
        symvers = b"0x12345678\tfoo_sym\tvmlinux\tEXPORT_SYMBOL_GPL\t\n"
        (bdir / "vmlinux.symvers").write_bytes(symvers)
        rc_bytes = b"# 5.15\n"
        (vdir / "etc/init/init.sm8250-5.15.rc").write_bytes(rc_bytes)

        def write_manifest(files_list):
            doc = {
                "schema": 1,
                "bundle_id": "sm8250-kebab-5.15-test",
                "device": "OnePlus8T",
                "soc": "SM8250",
                "series": "5.15",
                "kernel_release": "5.15.197-test",
                "source": {"repo": "kernel_sm8250_5.15", "commit": "a" * 40},
                "dtbo": {"mode": "stock", "path": None, "sha256": None},
                "boots": {
                    "noksu": {
                        "path": "boot_noksu.img",
                        "sha256": hashlib.sha256(boot_bytes).hexdigest(),
                        "size": len(boot_bytes),
                        "header_version": 2,
                        "bootconfig_required": True,
                        "ramdisk_modules_dir": "",
                        "ksu_mode": "none",
                    }
                },
                "abi": {
                    "mode": "modversions",
                    "symvers_path": "vmlinux.symvers",
                    "symvers_sha256": hashlib.sha256(symvers).hexdigest(),
                    "require_stripped_debug": True,
                    "allowed_crc_mismatches": [],
                },
                "vendor_inject": {
                    "init_rc_imports": [],
                    "files": files_list,
                    "forbidden_sha256": {},
                },
                "kernel_compat": {"keep_uclamp": True, "allow_mglru": True},
            }
            (bdir / "manifest.json").write_text(json.dumps(doc), encoding="utf-8")

        base_entries = [{
            "path": "etc/init/init.sm8250-5.15.rc",
            "sha256": hashlib.sha256(rc_bytes).hexdigest(),
            "uid": 0,
            "gid": 0,
            "mode": "0644",
            "selinux_context": "u:object_r:vendor_configs_file:s0",
            "runtime_file_context": False,
        }]
        write_manifest(base_entries)
        rep = verify_bundle(bdir, expected_device="OnePlus8T")
        self.assertEqual(rep["vendor_files"], 1)

        stock_bytes = b"<netmgr_config>stock-qmapv5</netmgr_config>\n"
        stock_sha = hashlib.sha256(stock_bytes).hexdigest()
        (vdir / "etc/data").mkdir(parents=True)
        (vdir / "etc/data/netmgr_config.xml").write_bytes(stock_bytes)
        write_manifest(base_entries + [{
            "path": "etc/data/netmgr_config.xml",
            "sha256": stock_sha,
            "uid": 0,
            "gid": 0,
            "mode": "0644",
            "selinux_context": "u:object_r:vendor_configs_file:s0",
            "runtime_file_context": False,
        }])
        rep2 = verify_bundle(bdir, expected_device="OnePlus8T")
        self.assertEqual(rep2["vendor_files"], 2)
        with self.assertRaisesRegex(BundleError, "netmgr_config.xml SHA-256"):
            verify_bundle(bdir, expected_device="OnePlus8T", netmgr_allowlist=frozenset({"0" * 64}))

    def test_bootconfig_absent_and_inconsistent_gates(self):
        page = 4096
        kernel = b"\x00" * 56 + b"ARM\x64" + b"\x00" * 64 + b"Linux version 5.15.197-test "
        cpio_entries = [
            pack_boot.make_dir_entry(b"lib", 1),
            pack_boot.make_dir_entry(b"lib/modules", 2),
            pack_boot.make_dir_entry(b"lib/modules/5.15", 3),
        ]
        trailer = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(pack_boot.TRAILER) + 1, 0]
        cpio = (
            b"".join(pack_boot.build_cpio_record(n, f, d) for n, f, d in cpio_entries)
            + pack_boot.build_cpio_record(pack_boot.TRAILER, trailer, b"")
        )
        gz = gzip.compress(cpio, compresslevel=9, mtime=0)
        footer = pack_boot.build_bootconfig_footer('kernel.audit = "0"\n')
        rd_with_bc = gz + b"\x00" * (-len(gz) % 4) + footer
        dtb = b"\xd0\x0d\xfe\xed" + b"\x00" * 60

        def make_boot(ramdisk: bytes, cmdline: str) -> bytes:
            hdr = bytearray(page)
            struct.pack_into(
                "<8s10I", hdr, 0, b"ANDROID!", len(kernel), 0, len(ramdisk), 0, 0, 0, 0, page, 2, 0
            )
            struct.pack_into("<I", hdr, 1644, 1660)
            struct.pack_into("<I", hdr, 1648, len(dtb))
            hdr[576:608] = compute_boot_id(
                kernel=kernel, ramdisk=ramdisk, second=b"", recovery_dtbo=b"", dtb=dtb
            )
            template = (
                bytes(hdr)
                + kernel
                + b"\x00" * (-len(kernel) % page)
                + ramdisk
                + b"\x00" * (-len(ramdisk) % page)
                + dtb
            )
            return build_boot_v2(
                template, kernel=kernel, ramdisk=ramdisk, second=b"", recovery_dtbo=b"", dtb=dtb,
                cmdline=cmdline,
            )

        clean_nobc = self.root / "boot_nobc.img"
        clean_nobc.write_bytes(
            make_boot(gz, "androidboot.hardware=qcom androidboot.vbmeta.device_state=unlocked")
        )
        info, elfs, warns = _inspect_boot_image(clean_nobc, "noksu", allow_zero_boot_ko=True)
        self.assertFalse(info["bootconfig_required"])
        self.assertEqual(elfs, {})
        self.assertEqual(warns, [])

        # Inconsistent: cmdline has 'bootconfig' but ramdisk has no trailer.
        bad_token_only = self.root / "boot_bad_token.img"
        bad_token_only.write_bytes(
            make_boot(gz, "androidboot.hardware=qcom androidboot.vbmeta.device_state=unlocked bootconfig")
        )
        with self.assertRaisesRegex(BundleError, "inconsistent bootconfig state"):
            _inspect_boot_image(bad_token_only, "noksu", allow_zero_boot_ko=True)

        # Inconsistent: ramdisk has #BOOTCONFIG trailer but cmdline lacks 'bootconfig'.
        bad_footer_only = self.root / "boot_bad_footer.img"
        bad_footer_only.write_bytes(
            make_boot(rd_with_bc, "androidboot.hardware=qcom androidboot.vbmeta.device_state=unlocked")
        )
        with self.assertRaisesRegex(BundleError, "inconsistent bootconfig state"):
            _inspect_boot_image(bad_footer_only, "noksu", allow_zero_boot_ko=True)

        # verify_bundle() accepts bootconfig_required=False and rejects manifest mismatch.
        bdir = self.root / "sm8250-kebab-5.15-nobc"
        vdir = bdir / "vendor"
        (vdir / "etc/init").mkdir(parents=True)
        nobc_bytes = clean_nobc.read_bytes()
        (bdir / "boot_noksu.img").write_bytes(nobc_bytes)
        symvers = b"0x12345678\tfoo_sym\tvmlinux\tEXPORT_SYMBOL_GPL\t\n"
        (bdir / "vmlinux.symvers").write_bytes(symvers)
        rc_bytes = b"# 5.15\n"
        (vdir / "etc/init/init.sm8250-5.15.rc").write_bytes(rc_bytes)

        def write_manifest(bc_required: bool) -> None:
            doc = {
                "schema": 1,
                "bundle_id": "sm8250-kebab-5.15-nobc",
                "device": "OnePlus8T",
                "soc": "SM8250",
                "series": "5.15",
                "kernel_release": "5.15.197-test",
                "source": {"repo": "kernel_sm8250_5.15", "commit": "a" * 40},
                "dtbo": {"mode": "stock", "path": None, "sha256": None},
                "boots": {
                    "noksu": {
                        "path": "boot_noksu.img",
                        "sha256": hashlib.sha256(nobc_bytes).hexdigest(),
                        "size": len(nobc_bytes),
                        "header_version": 2,
                        "bootconfig_required": bc_required,
                        "ramdisk_modules_dir": "",
                        "ksu_mode": "none",
                    }
                },
                "abi": {
                    "mode": "modversions",
                    "symvers_path": "vmlinux.symvers",
                    "symvers_sha256": hashlib.sha256(symvers).hexdigest(),
                    "require_stripped_debug": True,
                    "allowed_crc_mismatches": [],
                },
                "vendor_inject": {
                    "init_rc_imports": [],
                    "files": [{
                        "path": "etc/init/init.sm8250-5.15.rc",
                        "sha256": hashlib.sha256(rc_bytes).hexdigest(),
                        "uid": 0,
                        "gid": 0,
                        "mode": "0644",
                        "selinux_context": "u:object_r:vendor_configs_file:s0",
                        "runtime_file_context": False,
                    }],
                    "forbidden_sha256": {},
                },
                "kernel_compat": {"keep_uclamp": True, "allow_mglru": True},
            }
            (bdir / "manifest.json").write_text(json.dumps(doc), encoding="utf-8")

        write_manifest(False)
        rep = verify_bundle(bdir, expected_device="OnePlus8T")
        self.assertTrue(rep["ok"])

        write_manifest(True)
        with self.assertRaisesRegex(BundleError, "bootconfig_required mismatch"):
            verify_bundle(bdir, expected_device="OnePlus8T")


if __name__ == "__main__":
    unittest.main()
