#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host tests for the native SM8250 module selector and staging gate."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import module_manifest
import native_modules


REPO_ROOT = Path(__file__).resolve().parents[2]


class NativeModulesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="sm8250-native-modules-")
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        (self.base / "boards/common").mkdir(parents=True)
        (self.base / "boards/features/chg_2s_65w").mkdir(parents=True)
        (self.base / "boards/findx3").mkdir(parents=True)
        (self.base / "boards/common/modules.boot.common").write_text(
            "alpha.ko\nbeta.ko\n", encoding="utf-8"
        )
        (self.base / "boards/features/chg_2s_65w/modules.boot").write_text(
            "gamma.ko\n", encoding="utf-8"
        )
        (self.base / "boards/findx3/board.mk").write_text(
            "OPLUS_FEATURE_CHG_2S_65W ?= yes\n", encoding="utf-8"
        )
        self.artifacts = self.base / "artifacts"
        self.artifacts.mkdir()
        for name in ("alpha.ko", "beta.ko", "gamma.ko"):
            (self.artifacts / name).write_bytes(b"ELF test artifact " + name.encode())
        self.image = self.base / "Image"
        self.image.write_bytes(b"kernel image")

    @staticmethod
    def _metadata(path: Path) -> dict[str, str]:
        deps = {"alpha.ko": "", "beta.ko": "alpha", "gamma.ko": "beta"}
        return {
            "name": path.stem.replace("-", "_"),
            # Deliberately use an older release token.  CONFIG_MODVERSIONS
            # makes the suffix after the first space the loader comparison.
            "vermagic": "5.15.197-o-g5f6c469e916c-dirty SMP preempt mod_unload modversions aarch64",
            "depends": deps[path.name],
        }

    def test_stage_and_validate_feature_closure(self) -> None:
        root = self.base / "module-root"
        manifest = self.base / "manifest.json"
        with patch.object(native_modules, "_module_info", side_effect=self._metadata):
            result = native_modules.stage_native_modules(
                repository=self.base,
                target="findx3",
                artifact_dirs=[self.artifacts],
                module_root=root,
                kernel_release="5.15.197-o-g8d7cf4db3a07",
                kernel_image=self.image,
                manifest_path=manifest,
            )
        self.assertTrue(result["validation"]["ok"])
        self.assertEqual(
            (root / "modules.load").read_text(),
            "alpha.ko\nbeta.ko\ngamma.ko\n",
        )
        self.assertEqual(
            (root / "modules.dep").read_text(),
            "alpha.ko:\nbeta.ko: alpha.ko\ngamma.ko: beta.ko\n",
        )
        self.assertTrue(manifest.is_file())
        with patch.object(native_modules, "_module_info", side_effect=self._metadata):
            check = native_modules.validate_native_tree(
                root, "findx3", "5.15.197-o-g8d7cf4db3a07", repository=self.base
            )
        self.assertTrue(check["ok"])

    def test_rejects_dependency_inversion_and_missing_artifact(self) -> None:
        (self.base / "boards/common/modules.boot.common").write_text(
            "beta.ko\nalpha.ko\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, "load order"):
            with patch.object(native_modules, "_module_info", side_effect=self._metadata):
                native_modules.stage_native_modules(
                    repository=self.base, target="findx3", artifact_dirs=[self.artifacts],
                    module_root=self.base / "root", kernel_release="5.15.197-o-current",
                    kernel_image=self.image,
                )
        (self.artifacts / "alpha.ko").unlink()
        (self.base / "boards/common/modules.boot.common").write_text(
            "alpha.ko\nbeta.ko\n", encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, "no built artifact"):
            with patch.object(native_modules, "_module_info", side_effect=self._metadata):
                native_modules.stage_native_modules(
                    repository=self.base, target="findx3", artifact_dirs=[self.artifacts],
                    module_root=self.base / "root2", kernel_release="5.15-o-current",
                    kernel_image=self.image,
                )

    def test_rejects_symlink_and_existing_manifest(self) -> None:
        root = self.base / "root"
        root.mkdir()
        (root / "rogue.ko").symlink_to(self.artifacts / "alpha.ko")
        with patch.object(native_modules, "_module_info", side_effect=self._metadata):
            report = native_modules.validate_native_tree(
                root, "findx3", "5.15-current", repository=self.base
            )
        self.assertFalse(report["ok"])
        manifest = self.base / "manifest.json"
        manifest.write_text("existing", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "already exists"):
            with patch.object(native_modules, "_module_info", side_effect=self._metadata):
                native_modules.stage_native_modules(
                    repository=self.base, target="findx3", artifact_dirs=[self.artifacts],
                    module_root=self.base / "new-root", kernel_release="5.15-o-current",
                    kernel_image=self.image, manifest_path=manifest,
                )

    def test_hybridswap_feature_replaces_stock_zram_exclusively(self) -> None:
        (self.base / "boards/features/hybridswap").mkdir(parents=True)
        (self.base / "boards/common/modules.boot.common").write_text(
            "zsmalloc.ko\nzram.ko\npanel_event_notifier.ko\n", encoding="utf-8"
        )
        (self.base / "boards/features/hybridswap/modules.boot").write_text(
            "oplus_bsp_hybridswap_zram.ko\n", encoding="utf-8"
        )
        (self.base / "boards/findx3/board.mk").write_text(
            "OPLUS_FEATURE_HYBRIDSWAP ?= no\n", encoding="utf-8"
        )
        for name in (
            "zsmalloc.ko",
            "zram.ko",
            "panel_event_notifier.ko",
            "oplus_bsp_hybridswap_zram.ko",
        ):
            (self.artifacts / name).write_bytes(b"ELF test artifact " + name.encode())

        deps = {
            "zsmalloc.ko": "",
            "zram.ko": "zsmalloc",
            "panel_event_notifier.ko": "",
            "oplus_bsp_hybridswap_zram.ko": "panel_event_notifier,zsmalloc",
        }

        def meta(path: Path) -> dict[str, str]:
            return {
                "name": path.stem.replace("-", "_"),
                "vermagic": "5.15.197-o-g4cbd4a6bb0b0 SMP preempt mod_unload modversions aarch64",
                "depends": deps[path.name],
            }

        stock_root = self.base / "stock-zram-root"
        with patch.object(native_modules, "_module_info", side_effect=meta):
            stock = native_modules.stage_native_modules(
                repository=self.base,
                target="findx3",
                artifact_dirs=[self.artifacts],
                module_root=stock_root,
                kernel_release="5.15.197-o-g4cbd4a6bb0b0",
                kernel_image=self.image,
            )
        self.assertTrue(stock["validation"]["ok"])
        self.assertEqual(
            (stock_root / "modules.load").read_text(encoding="utf-8").splitlines(),
            ["zsmalloc.ko", "zram.ko", "panel_event_notifier.ko"],
        )
        self.assertFalse((stock_root / "oplus_bsp_hybridswap_zram.ko").exists())

        hyb_root = self.base / "hybridswap-root"
        with patch.object(native_modules, "_module_info", side_effect=meta):
            hyb = native_modules.stage_native_modules(
                repository=self.base,
                target="findx3",
                artifact_dirs=[self.artifacts],
                module_root=hyb_root,
                kernel_release="5.15.197-o-g4cbd4a6bb0b0",
                kernel_image=self.image,
                feature_overrides={"OPLUS_FEATURE_HYBRIDSWAP": "yes"},
            )
        self.assertTrue(hyb["validation"]["ok"])
        self.assertEqual(
            (hyb_root / "modules.load").read_text(encoding="utf-8").splitlines(),
            ["zsmalloc.ko", "panel_event_notifier.ko", "oplus_bsp_hybridswap_zram.ko"],
        )
        self.assertEqual(
            (hyb_root / "modules.dep").read_text(encoding="utf-8"),
            "zsmalloc.ko:\n"
            "panel_event_notifier.ko:\n"
            "oplus_bsp_hybridswap_zram.ko: panel_event_notifier.ko zsmalloc.ko\n",
        )
        self.assertFalse((hyb_root / "zram.ko").exists())

        # Reject any board configuration that re-introduces zram.ko alongside hybridswap.
        (self.base / "boards/findx3/modules.boot.extra").write_text("zram.ko\n", encoding="utf-8")
        conflict = module_manifest.resolve_board_modules(
            self.base, "findx3", "boot",
            feature_overrides={"OPLUS_FEATURE_HYBRIDSWAP": "yes"},
        )
        self.assertTrue(
            any(issue["code"] == "mutually_exclusive_board_modules" for issue in conflict["issues"])
        )

    def test_repo_boards_resolve_hybridswap_and_zram_opt(self) -> None:
        for target in ("findx3", "kebab"):
            hyb_boot = module_manifest.resolve_board_modules(REPO_ROOT, target, "boot")
            self.assertEqual(hyb_boot["issues"], [])
            self.assertNotIn("zram.ko", hyb_boot["modules"])
            self.assertIn("oplus_bsp_hybridswap_zram.ko", hyb_boot["modules"])
            self.assertLess(
                hyb_boot["modules"].index("zsmalloc.ko"),
                hyb_boot["modules"].index("oplus_bsp_hybridswap_zram.ko"),
            )
            self.assertLess(
                hyb_boot["modules"].index("panel_event_notifier.ko"),
                hyb_boot["modules"].index("oplus_bsp_hybridswap_zram.ko"),
            )

            stock_boot = module_manifest.resolve_board_modules(
                REPO_ROOT, target, "boot",
                feature_overrides={"OPLUS_FEATURE_HYBRIDSWAP": "no"},
            )
            self.assertEqual(stock_boot["issues"], [])
            self.assertIn("zram.ko", stock_boot["modules"])
            self.assertNotIn("oplus_bsp_hybridswap_zram.ko", stock_boot["modules"])

            vendor = module_manifest.resolve_board_modules(REPO_ROOT, target, "vendor")
            self.assertEqual(vendor["issues"], [])
            self.assertIn("oplus_bsp_hybridswap_zram.ko", vendor["modules"])
            self.assertNotIn("zram.ko", vendor["modules"])
            self.assertIn("oplus_bsp_zram_opt.ko", vendor["modules"])
            self.assertLess(
                vendor["modules"].index("oplus_bsp_mm_osvelte.ko"),
                vendor["modules"].index("oplus_bsp_zram_opt.ko"),
            )
            self.assertLess(
                vendor["modules"].index("oplus_bsp_sched_assist.ko"),
                vendor["modules"].index("oplus_bsp_zram_opt.ko"),
            )


if __name__ == "__main__":
    unittest.main()
