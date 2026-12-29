#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Tests for in-tree SM8250 DTB builds (build_dtb.py) and schema v2 report gates."""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import build_dtb
import dt_migrate
import target_identity


def find_test_dtc() -> str | None:
    cand = build_dtb.REPO_ROOT / "out" / "core" / "scripts" / "dtc" / "dtc"
    if cand.is_file() and os.access(cand, os.X_OK):
        return str(cand)
    return shutil.which("dtc")


class BuildDtbTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dtc = find_test_dtc()
        if not self.dtc or not shutil.which("cpp"):
            self.skipTest("dtc or cpp not available on host")

    def test_build_20061_and_19805_and_validate_schema_v2_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for board, project_id in (("findx3", 20061), ("kebab", 19805)):
                out_dtb = tmp_dir / f"kona-v2.1-{project_id}.dtb"
                rep_path = tmp_dir / f"dtb-report-{project_id}.json"
                rep = build_dtb.build_dtb(
                    board=board,
                    out_dtb=out_dtb,
                    report_path=rep_path,
                    dtc_bin=self.dtc,
                )
                self.assertEqual(rep["schema_version"], 2)
                self.assertEqual(rep["source_mode"], "in-tree-dts")
                self.assertEqual(rep["project_id"], project_id)
                self.assertTrue(out_dtb.is_file())
                self.assertEqual(rep["fdtoverlay_check"], "SKIPPED")

                profile = target_identity.profile_for(board)
                synthetic_stock = {
                    "project_id": profile["project_id"],
                    "ab_slots": profile["ab_slots"],
                    "partition": profile["partition"],
                    "dtbo": {"sha256": "a" * 64},
                }
                # DT-only builds are intentionally allowed to emit SKIPPED,
                # but such a report must never pass the release pack gate.
                with self.assertRaisesRegex(ValueError, "passing stock-DTBO"):
                    target_identity.validate_migration_report(
                        rep_path, board, synthetic_stock,
                        dtb_path=out_dtb, dtc=self.dtc,
                    )

                release_report = json.loads(rep_path.read_text(encoding="utf-8"))
                release_report["fdtoverlay_check"] = "PASS"
                release_report["stock_dtbo_sha256"] = synthetic_stock["dtbo"]["sha256"]
                release_path = tmp_dir / f"release-{project_id}.json"
                release_path.write_text(json.dumps(release_report), encoding="utf-8")
                validated = target_identity.validate_migration_report(
                    release_path, board, synthetic_stock,
                    dtb_path=out_dtb, dtc=self.dtc,
                )
                self.assertEqual(validated["out_dtb_sha256"], rep["out_dtb_sha256"])

                # A previously built pair can have a matching digest and stock
                # identity while lacking the bridge required by current SCM.
                old = tmp_dir / f"old-{project_id}.dtb"
                old.write_bytes(out_dtb.read_bytes().replace(
                    b"qcom,tee-shared-memory-bridge", b"qcom,old-shared-memory-bridge"
                ))
                stale = dict(release_report, out_dtb_sha256=hashlib.sha256(old.read_bytes()).hexdigest())
                stale_report = old.with_suffix(".json")
                stale_report.write_text(json.dumps(stale))
                with self.assertRaisesRegex(ValueError, "qtee_shmbridge"):
                    target_identity.validate_migration_report(
                        stale_report, board, synthetic_stock, dtb_path=old, dtc=self.dtc
                    )

                # Cross-board mismatch must fail hard
                other = "kebab" if board == "findx3" else "findx3"
                with self.assertRaises(ValueError):
                    target_identity.validate_migration_report(
                        rep_path,
                        other,
                        synthetic_stock,
                        dtb_path=out_dtb,
                        dtc=self.dtc,
                    )

                # Tampered report hash must fail hard
                tampered = json.loads(release_path.read_text(encoding="utf-8"))
                tampered["out_dtb_sha256"] = "0" * 64
                bad_rep = tmp_dir / f"bad-{project_id}.json"
                bad_rep.write_text(json.dumps(tampered), encoding="utf-8")
                with self.assertRaises(ValueError):
                    target_identity.validate_migration_report(
                        bad_rep,
                        board,
                        synthetic_stock,
                        dtb_path=out_dtb,
                        dtc=self.dtc,
                    )

                # Invalid schema v2 source_mode or fdtoverlay_check must fail hard
                for field, bad_val in (("source_mode", "unknown"), ("fdtoverlay_check", "FAIL"),
                                       ("stock_dtbo_sha256", "b" * 64), ("stock_dtbo_sha256", None)):
                    bad_meta = json.loads(release_path.read_text(encoding="utf-8"))
                    bad_meta[field] = bad_val
                    bad_meta_path = tmp_dir / f"bad-{field}-{project_id}.json"
                    bad_meta_path.write_text(json.dumps(bad_meta), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        target_identity.validate_migration_report(
                            bad_meta_path,
                            board,
                            synthetic_stock,
                            dtb_path=out_dtb,
                            dtc=self.dtc,
                        )

    def test_build_all_nine_in_tree_sm8250_projects(self) -> None:
        self.assertEqual(
            sorted(build_dtb.IN_TREE_PROJECTS),
            [19805, 19811, 19821, 19855, 20061, 20809, 20828, 21615, 21619],
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for pid, spec in sorted(build_dtb.IN_TREE_PROJECTS.items()):
                out_dtb = tmp_dir / f"kona-v2.1-{pid}.dtb"
                rep = build_dtb.build_dtb(
                    project_id=pid,
                    out_dtb=out_dtb,
                    dtc_bin=self.dtc,
                )
                self.assertEqual(rep["project_id"], pid)
                self.assertEqual(rep["target"], spec["board"])
                self.assertEqual(rep["out_dtb_metadata"], spec["metadata"])
                self.assertTrue(rep["psci_cpuidle"]["enabled"])
                self.assertEqual(rep["psci_cpuidle"]["apss_off_param"], "0x4100c244")
                self.assertTrue(out_dtb.is_file())
                pp_dts = out_dtb.with_suffix(".pp.dts").read_text(encoding="utf-8")
                self.assertIn('compatible = "qcom,tee-shared-memory-bridge";', pp_dts)
                self.assertIn("qcom,skip-mem-protection;", pp_dts)

                dts_text = subprocess.check_output(
                    [self.dtc, "-I", "dtb", "-O", "dts", str(out_dtb)],
                    stderr=subprocess.DEVNULL,
                    text=True,
                )
                root = dt_migrate.parse_dts(dts_text)
                resmem = root.get("/reserved-memory")
                self.assertIsNotNone(resmem, f"project {pid} missing /reserved-memory")
                assert resmem is not None
                for cname, cnode in resmem.children.items():
                    if (
                        cnode.props.get("compatible") == '"shared-dma-pool"'
                        and "reusable" in cnode.props
                        and "no-map" not in cnode.props
                        and "size" in cnode.props
                    ):
                        cells = dt_migrate.parse_u32_cells(cnode.props["size"])
                        self.assertEqual(
                            len(cells or []),
                            2,
                            f"project {pid} /reserved-memory/{cname} unexpected size={cnode.props['size']!r}",
                        )
                        size = (cells[0] << 32) | cells[1]
                        self.assertEqual(
                            size % 0x400000,
                            0,
                            f"project {pid} /reserved-memory/{cname} size={size:#x} not 4 MiB aligned",
                        )

                for path, node in root.walk():
                    if node.props.get("compatible") == '"qcom,pm8008-regulator"':
                        for ldo_name, ldo_node in node.children.items():
                            if "reg" in ldo_node.props:
                                reg_cells = dt_migrate.parse_u32_cells(ldo_node.props["reg"])
                                self.assertEqual(
                                    len(reg_cells or []),
                                    1,
                                    f"project {pid} {path}/{ldo_name} reg must be 32-bit u32, "
                                    f"got {ldo_node.props['reg']!r}",
                                )

        # Conflicting board + project_id must fail hard
        with self.assertRaises(ValueError):
            build_dtb.resolve_target(board="findx3", project_id=19805)
        with self.assertRaises(ValueError):
            build_dtb.resolve_target(project_id=20801)

    def test_build_psci_cpuidle_default_and_opt_out_passes_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for pid in (20061, 19811, 21619):
                out_dtb = tmp_dir / f"kona-v2.1-{pid}.dtb"
                rep = build_dtb.build_dtb(
                    project_id=pid,
                    out_dtb=out_dtb,
                    dtc_bin=self.dtc,
                    enable_psci_cpuidle=True,
                    cpuidle_apss_param=0x4100C244,
                )
                self.assertTrue(rep["psci_cpuidle"]["enabled"])
                self.assertEqual(rep["psci_cpuidle"]["apss_off_param"], "0x4100c244")

                out_off = tmp_dir / f"kona-v2.1-{pid}-nocpuidle.dtb"
                rep_off = build_dtb.build_dtb(
                    project_id=pid,
                    out_dtb=out_off,
                    dtc_bin=self.dtc,
                    enable_psci_cpuidle=False,
                )
                self.assertFalse(rep_off["psci_cpuidle"]["enabled"])
                self.assertNotIn("apss_off_param", rep_off["psci_cpuidle"])
                self.assertNotEqual(out_dtb.read_bytes(), out_off.read_bytes())


if __name__ == "__main__":
    unittest.main()
