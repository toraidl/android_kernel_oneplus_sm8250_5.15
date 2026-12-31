#!/usr/bin/env python3
"""Host-side unit tests for Layer 2 multi-kernel post-boot scheduling."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "tools" / "sm8250"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import patch_qcom_post_boot  # noqa: E402

SCHED_RC = ROOT / "boards/common/vendor/etc/init/init.sm8250-sched.rc"
DISPATCH_SH = ROOT / "boards/common/vendor/bin/init.sm8250-post-boot.sh"
POST_BOOT_515 = ROOT / "boards/common/vendor/bin/init.kernel.post_boot-kona.sh"
POST_BOOT_618 = ROOT / "boards/common/vendor/bin/init.kernel.post_boot-kona-6.18.sh"


def active_lines(path: Path) -> list[str]:
    """Return non-empty, non-comment lines from a shell or init rc file."""
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


class SchedPostBootTests(unittest.TestCase):
    def test_shell_scripts_syntax_and_executable(self) -> None:
        for script in (DISPATCH_SH, POST_BOOT_515, POST_BOOT_618):
            self.assertTrue(script.is_file(), f"missing {script}")
            mode = script.stat().st_mode
            self.assertTrue(mode & stat.S_IXUSR, f"{script} must be executable")
            res = subprocess.run(
                ["sh", "-n", str(script)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{script}: {res.stderr}")

    def test_rc_treble_and_selinux_constraints(self) -> None:
        lines = active_lines(SCHED_RC)
        joined = "\n".join(lines)
        self.assertNotIn("ro.kernel.version", joined)
        for line in lines:
            self.assertIsNone(
                re.match(r"^wait\b", line),
                f"blocking wait directive forbidden in {SCHED_RC}: {line}",
            )
        self.assertIn("service sm8250_sched_post_boot /vendor/bin/init.sm8250-post-boot.sh", joined)
        self.assertIn("seclabel u:r:vendor_qti_init_shell:s0", joined)
        self.assertIn("start sm8250_sched_post_boot", joined)
        self.assertNotIn("exec_start sm8250_sched_post_boot", joined)
        self.assertIn("write /proc/sys/vm/page-cluster 0", joined)
        self.assertNotIn("watermark_boost_factor", joined)
        self.assertNotIn("sched_util_clamp_min_rt_default", joined)
        self.assertIn("mkdir /dev/cpuset/kswapd-like 0755 root root", joined)
        self.assertIn("write /dev/cpuctl/top-app/cpu.shares 5120", joined)
        self.assertIn("write /dev/cpuctl/foreground/cpu.shares 4096", joined)
        self.assertIn("write /dev/cpuctl/background/cpu.shares 512", joined)
        self.assertIn("write /sys/class/kgsl/kgsl-3d0/devfreq/mod_percent 200", joined)
        self.assertNotIn("/proc/oplus_mem/swappiness_para", joined)
        self.assertIn("stop vl53l1_daemon_main", joined)
        self.assertIn("stop feature_enabler_client", joined)
        self.assertIn("stop vendor.ss_ramdump", joined)
        self.assertNotIn("/proc/sys/walt/", joined)
        self.assertIn("on property:vendor.post_boot.parsed.sm8250.mode=tuned", joined)
        start = lines.index("on property:sys.boot_completed=1")
        self.assertEqual(lines[start + 1], "start sm8250_sched_select")
        self.assertTrue(lines[start + 2].startswith("on property:"))
        for script in (POST_BOOT_515, POST_BOOT_618):
            active = "\n".join(active_lines(script))
            self.assertNotRegex(active, r"write_(optional_)?check /dev/cpu")
            self.assertNotRegex(active, r"page-cluster|watermark_boost_factor|sched_util_clamp_min_rt_default")

    def test_618_script_avoids_walt_and_legacy_schedutil_nodes(self) -> None:
        joined = "\n".join(active_lines(POST_BOOT_618))
        for forbidden in ("/proc/sys/walt", "core_ctl", "up_rate_limit_us", "down_rate_limit_us"):
            self.assertNotIn(forbidden, joined)
        self.assertIn("schedutil/rate_limit_us", joined)

    def test_patch_qcom_post_boot_idempotent_and_runtime_guarded(self) -> None:
        sample = (
            "#! /vendor/bin/sh\n"
            "# Copyright notice\n"
            "\n"
            "echo RAN_STOCK_BODY\n"
        )
        with self.assertRaises(ValueError):
            patch_qcom_post_boot.patch_post_boot_text("echo no shebang\n")

        patched, changed = patch_qcom_post_boot.patch_post_boot_text(sample)
        self.assertTrue(changed)
        self.assertTrue(patched.startswith("#! /vendor/bin/sh\n# Copyright notice\n\n"))
        self.assertIn(patch_qcom_post_boot.GUARD_MARKER, patched)

        patched_again, changed_again = patch_qcom_post_boot.patch_post_boot_text(patched)
        self.assertFalse(changed_again)
        self.assertEqual(patched, patched_again)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            uname = stub_bin / "uname"
            uname.write_text('#!/bin/sh\necho "$TEST_UNAME_R"\n', encoding="utf-8")
            uname.chmod(0o755)
            target = tmp_path / "init.qcom.post_boot.sh"
            target.write_text(patched, encoding="utf-8")
            target.chmod(0o755)

            # Adjust /vendor/bin/uname -> fallback works on host when absent.
            for krel, expect_ran in (
                ("4.19.157-perf+", True),
                ("5.15.197-o-gcb8aee951992", False),
                ("6.18.0-sm8250", False),
            ):
                env = os.environ.copy()
                env["PATH"] = f"{stub_bin}:{env['PATH']}"
                env["TEST_UNAME_R"] = krel
                res = subprocess.run(
                    ["sh", str(target)],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                if expect_ran:
                    self.assertIn("RAN_STOCK_BODY", res.stdout)
                else:
                    self.assertNotIn("RAN_STOCK_BODY", res.stdout)

    def test_patch_qcom_post_boot_cli_check_and_in_place(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "init.qcom.post_boot.sh"
            path.write_text("#!/vendor/bin/sh\necho body\n", encoding="utf-8")
            path.chmod(0o755)

            self.assertEqual(patch_qcom_post_boot.main([str(path), "--check"]), 1)
            self.assertEqual(patch_qcom_post_boot.main([str(path), "--in-place"]), 0)
            self.assertEqual(patch_qcom_post_boot.main([str(path), "--check"]), 0)
            self.assertEqual(path.stat().st_mode & 0o777, 0o755)

    def _run_dispatch(self, krel: str, profile_prop: str = "", phase: str = "", child_rc: int = 0) -> tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            log_file = tmp_path / "calls.log"
            shutil.copy2(DISPATCH_SH, tmp_path / DISPATCH_SH.name)

            stub_515 = tmp_path / POST_BOOT_515.name
            stub_515.write_text(
                f'#!/bin/sh\necho "515:$*" >> "{log_file}"\nexit {child_rc}\n',
                encoding="utf-8",
            )
            stub_515.chmod(0o755)

            stub_618 = tmp_path / POST_BOOT_618.name
            stub_618.write_text(
                f'#!/bin/sh\necho "618:$*" >> "{log_file}"\n',
                encoding="utf-8",
            )
            stub_618.chmod(0o755)

            stub_bin = tmp_path / "bin"
            stub_bin.mkdir()
            (stub_bin / "uname").write_text(
                f'#!/bin/sh\necho "{krel}"\n', encoding="utf-8"
            )
            (stub_bin / "getprop").write_text(
                f'#!/bin/sh\necho "{profile_prop}"\n',
                encoding="utf-8",
            )
            (stub_bin / "setprop").write_text(
                f'#!/bin/sh\necho "setprop:$1=$2" >> "{log_file}"\n',
                encoding="utf-8",
            )
            for name in ("uname", "getprop", "setprop"):
                (stub_bin / name).chmod(0o755)

            env = os.environ.copy()
            env["PATH"] = f"{stub_bin}:{env['PATH']}"
            res = subprocess.run(
                ["sh", str(tmp_path / DISPATCH_SH.name), phase],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            calls = log_file.read_text(encoding="utf-8") if log_file.exists() else ""
            return res.returncode, res.stdout, calls

    def test_dispatch_419_515_618(self) -> None:
        rc, out, calls = self._run_dispatch("4.19.157-perf+")
        self.assertEqual(rc, 0)
        self.assertIn("SKIP", out)
        self.assertEqual(calls, "")

        rc, _out, calls = self._run_dispatch("5.15.197-o-gcb8aee951992")
        self.assertEqual(rc, 0)
        self.assertEqual(calls.splitlines(), ["515:C", "setprop:vendor.post_boot.parsed=1", "setprop:vendor.post_boot.parsed.sm8250.result=applied"])

        rc, _out, calls = self._run_dispatch("5.15.197-o-gcb8aee951992", "UAG")
        self.assertEqual(rc, 0)
        self.assertEqual(calls.splitlines(), ["515:UAG", "setprop:vendor.post_boot.parsed=1", "setprop:vendor.post_boot.parsed.sm8250.result=applied"])

        rc, out, calls = self._run_dispatch("5.15.197-o-gcb8aee951992", "BOGUS")
        self.assertEqual(rc, 0)
        self.assertIn("WARN", out)
        self.assertEqual(calls.splitlines(), ["515:C", "setprop:vendor.post_boot.parsed=1", "setprop:vendor.post_boot.parsed.sm8250.result=applied"])

        rc, _out, calls = self._run_dispatch("6.18.0-sm8250")
        self.assertEqual(rc, 0)
        self.assertEqual(calls.splitlines(), ["618:", "setprop:vendor.post_boot.parsed=1", "setprop:vendor.post_boot.parsed.sm8250.result=applied"])

        rc, out, calls = self._run_dispatch("6.6.0-unknown")
        self.assertEqual(rc, 0)
        self.assertIn("SKIP", out)
        self.assertEqual(calls, "")

    def test_init_phases(self) -> None:
        for kernel, profile, expected, mode in (
            ("5.15.197", "", "C", "tuned"),
            ("5.15.197", "A", "A", "baseline"),
            ("6.18.1", "", "mainline", "tuned"),
        ):
            rc, _, calls = self._run_dispatch(kernel, profile, "--select")
            self.assertEqual(rc, 0)
            self.assertEqual(calls.splitlines(), [
                f"setprop:vendor.post_boot.parsed.sm8250.profile={expected}",
                f"setprop:vendor.post_boot.parsed.sm8250.mode={mode}",
            ])
            rc, _, calls = self._run_dispatch(kernel, expected, "--apply")
            self.assertEqual(rc, 0)
            self.assertIn("setprop:vendor.post_boot.parsed=1", calls.splitlines())
        self.assertEqual(self._run_dispatch("4.19.1", "", "--select")[2], "")
        self.assertEqual(self._run_dispatch("6.18.1", "C", "--apply")[0], 2)
        rc, _, calls = self._run_dispatch("5.15.197", "C", "--apply", 7)
        self.assertEqual(rc, 7)
        self.assertIn("result=failed-7", calls)
        self.assertIn("setprop:vendor.post_boot.parsed=1", calls.splitlines())
        self.assertNotIn("result=applied", calls)

    def test_618_readback_convergence_and_failure(self) -> None:
        source = POST_BOOT_618.read_text()
        functions = source[source.index("report_error()"):source.index("write_optional_check()")]
        with tempfile.TemporaryDirectory() as tmp:
            # The first cat returns a stale vote. A permanent mismatch
            # must still fail. Keep both cases entirely in a host tmpdir.
            for stale, code in ((1, 0), (10, 1)):
                shell = "RT_CLAMP=1024\n" + functions + r"""
cat() {
  n=$(wc -c < reads)
  echo x >> reads
  if [ "$n" -lt "STALE_BYTES" ]; then echo 300000; else command cat "$1"; fi
}
: > reads
: > vote
write_check vote 614400
exit "$ERR"
""".replace('"STALE_BYTES"', str(2 * stale))
                result = subprocess.run(["sh", "-c", shell], cwd=tmp,
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertEqual((Path(tmp) / "vote").read_text(), "614400\n")

    def test_515_builtin_readback(self) -> None:
        source = POST_BOOT_515.read_text()
        functions = source[source.index("report_error()"):source.index("write_optional_check()")]
        cases = [
            ("normal", "", "80 85", 0, 0),
            ("tabs", r"""write_vote() { /usr/bin/printf '  80\t85  '; }""", "80 85", 0, 0),
            ("literal", "", "*", 0, 0),
            ("denied", "write_vote() { echo 1; return 1; }", "1", 1, 0),
            ("empty", "write_vote() { :; }", "1", 1, 0),
            ("stale", "write_vote() { echo 300000; }; fix=yes", "614400", 0, 1),
            ("permanent", "write_vote() { echo 300000; }", "614400", 1, 5),
            ("extra", "write_vote() { echo 1; echo 2; }", "1", 1, 5),
            ("missing", "rm vote", "1", 1, 0),
        ]
        for interpreter in filter(None, ("sh", shutil.which("mksh"))):
            for name, setup, value, errors, waits in cases:
                with self.subTest(shell=interpreter, case=name), tempfile.TemporaryDirectory() as tmp:
                    shell = "RT_CLAMP=1024\n" + functions + """
: >vote
waits=0
fix=no
sleep() {
    waits=$((waits+1))
    if [ "$fix" = yes ]; then echo 614400 >vote; fi
}
""" + setup + """
if [ -n "${KSH_VERSION:-}" ]; then PATH=/nonexistent; fi
write_check vote "$1"
echo "errors=$ERR waits=$waits"
"""
                    result = subprocess.run([interpreter, "-c", shell, "check", value],
                                            cwd=tmp, capture_output=True, text=True, timeout=5)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(f"errors={errors} waits={waits}", result.stdout)
                    if not errors:
                        self.assertIn(f"OK  vote = {value}", result.stdout)

    @unittest.skipUnless(shutil.which("mksh") and Path("/proc/sys/kernel/pid_max").exists(),
                         "requires mksh and Linux proc sysctls")
    def test_515_proc_read_is_not_truncated(self) -> None:
        source = POST_BOOT_515.read_text()
        functions = source[source.index("normalize_vote()"):source.index("write_check()")]
        path = Path("/proc/sys/kernel/pid_max")
        result = subprocess.run(
            ["mksh", "-c", functions + 'PATH=/nonexistent; read_vote "$1" && print -r -- "$gotn"',
             "check", str(path)], capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), path.read_text().strip())

    def test_child_script_kernel_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stub_bin = Path(tmp)
            uname = stub_bin / "uname"
            env = os.environ.copy()
            env["PATH"] = f"{stub_bin}:{env['PATH']}"

            uname.write_text("#!/bin/sh\necho 6.18.0-sm8250\n", encoding="utf-8")
            uname.chmod(0o755)
            res = subprocess.run(
                ["sh", str(POST_BOOT_515), "C"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0)
            self.assertIn("SKIP", res.stdout)

            uname.write_text("#!/bin/sh\necho 5.15.197-o-test\n", encoding="utf-8")
            uname.chmod(0o755)
            res = subprocess.run(
                ["sh", str(POST_BOOT_618)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0)
            self.assertIn("SKIP", res.stdout)

            res = subprocess.run(
                ["sh", str(POST_BOOT_515), "INVALID"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2)
            self.assertIn("ERR unknown profile", res.stdout)

    def test_515_bus_dcvs_dynamic_ddr_type_and_tuning(self) -> None:
        source = POST_BOOT_515.read_text(encoding="utf-8")
        # Extract helper functions from report_error() through end of apply_bus_dcvs().
        start_idx = source.index("report_error()")
        end_idx = source.index("apply_walt_gov()")
        helpers = source[start_idx:end_idx]

        cases = [
            # (name, dt_bytes, ddr_hw_max, want_zones)
            ("dt_lpddr4x", b"\x00\x00\x00\x07", 2092048, "1720 2086 2929 3879 5161 5931 6881 7980"),
            ("dt_lpddr5", b"\x00\x00\x00\x08", 2735968, "1720 2086 2929 3879 5931 6881 7980 10437"),
            ("fallback_lpddr4x", None, 2092048, "1720 2086 2929 3879 5161 5931 6881 7980"),
            ("fallback_lpddr5", None, 2735968, "1720 2086 2929 3879 5931 6881 7980 10437"),
        ]
        bw_attrs = (
            "mbps_zones", "sample_ms", "window_ms", "io_percent",
            "hist_memory", "hyst_length", "down_thres", "guard_band_mbps",
            "up_scale", "idle_mbps", "max_freq",
        )
        for name, dt_bytes, ddr_hw_max, want_zones in cases:
            with self.subTest(case=name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                bus = root / "bus_dcvs"
                for dom, hmin, hmax in (
                    ("DDR", 200000, ddr_hw_max),
                    ("LLCC", 150000, 1000000),
                    ("L3", 300000, 1612800),
                    ("DDRQOS", 0, 1),
                ):
                    ddir = bus / dom
                    ddir.mkdir(parents=True)
                    (ddir / "hw_min_freq").write_text(f"{hmin}\n", encoding="utf-8")
                    (ddir / "hw_max_freq").write_text(f"{hmax}\n", encoding="utf-8")
                    (ddir / "boost_freq").write_text(f"{hmax}\n", encoding="utf-8")

                llcc_bw = bus / "LLCC" / "90b6400.qcom,cpu-cpu-llcc-bwmon"
                ddr_bw = bus / "DDR" / "9091000.qcom,cpu-llcc-ddr-bwmon"
                for bdir in (llcc_bw, ddr_bw):
                    bdir.mkdir(parents=True)
                    for attr in bw_attrs:
                        (bdir / attr).write_text("0\n", encoding="utf-8")

                (bus / "memlat_settings").mkdir(parents=True)
                (bus / "memlat_settings" / "sample_ms").write_text("10\n", encoding="utf-8")
                for rel in (
                    "L3/soc:qcom,memlat:l3:gold",
                    "L3/soc:qcom,memlat:l3:prime",
                    "DDRQOS/soc:qcom,memlat:ddrqos:gold",
                ):
                    mdir = bus / rel
                    mdir.mkdir(parents=True)
                    (mdir / "ipm_ceil").write_text("400\n", encoding="utf-8")

                dt_file = root / "ddr_device_type"
                if dt_bytes is not None:
                    dt_file.write_bytes(dt_bytes)

                env = os.environ.copy()
                env["SM8250_BUS_DCVS_ROOT"] = str(bus)
                env["SM8250_DDR_TYPE_PATH"] = str(dt_file)
                script = (
                    "RT_CLAMP=1024\nOK=0\nERR=0\nSKIP=0\nFAILED=''\n"
                    + helpers
                    + "\napply_bus_dcvs\nexit \"$ERR\"\n"
                )
                res = subprocess.run(
                    ["sh", "-c", script],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                self.assertEqual((ddr_bw / "mbps_zones").read_text().strip(), want_zones)
                self.assertEqual((ddr_bw / "io_percent").read_text().strip(), "80")
                self.assertEqual((ddr_bw / "sample_ms").read_text().strip(), "4")
                self.assertEqual((ddr_bw / "window_ms").read_text().strip(), "40")
                self.assertEqual((ddr_bw / "max_freq").read_text().strip(), "1804000")
                self.assertEqual(
                    (llcc_bw / "mbps_zones").read_text().strip(),
                    "4577 7110 9155 12298 14236 15258",
                )
                self.assertEqual((llcc_bw / "io_percent").read_text().strip(), "50")
                self.assertEqual((llcc_bw / "max_freq").read_text().strip(), "932984")
                self.assertEqual((bus / "memlat_settings/sample_ms").read_text().strip(), "8")
                self.assertEqual((bus / "L3/soc:qcom,memlat:l3:gold/ipm_ceil").read_text().strip(), "4000")
                self.assertEqual((bus / "L3/soc:qcom,memlat:l3:prime/ipm_ceil").read_text().strip(), "20000")
                self.assertEqual((bus / "DDRQOS/soc:qcom,memlat:ddrqos:gold/ipm_ceil").read_text().strip(), "50")
                self.assertEqual((bus / "DDR/boost_freq").read_text().strip(), "200000")
                self.assertEqual((bus / "LLCC/boost_freq").read_text().strip(), "150000")
                self.assertEqual((bus / "L3/boost_freq").read_text().strip(), "300000")
                self.assertEqual((bus / "DDRQOS/boost_freq").read_text().strip(), "0")

    def test_515_walt_defaults_avoid_aggressive_clamping(self) -> None:
        active = "\n".join(active_lines(POST_BOOT_515))
        self.assertIn(
            "write_optional_check /proc/sys/walt/sched_conservative_pl 1",
            active,
        )
        self.assertIn(
            'write_optional_check /proc/sys/walt/sched_util_busy_hyst_cpu_util "15 15 15 15 15 15 15 15"',
            active,
        )
        self.assertIn(
            'write_optional_check /proc/sys/walt/sched_util_busy_hyst_cpu_ns "5000000 5000000 5000000 5000000 5000000 5000000 5000000 2000000"',
            active,
        )
        self.assertIn('write_check "$dir/down_rate_limit_us" 2000', active)
        self.assertIn("rtg_want=0", active)
        self.assertIn('if [ "$rtg_want" -eq 0 ]; then', active)


if __name__ == "__main__":
    unittest.main()
