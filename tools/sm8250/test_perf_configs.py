#!/usr/bin/env python3
"""Host unit tests for multi-kernel Qualcomm Perf HAL resource configs."""

from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parents[2]
PERF_DIR = REPO_ROOT / "boards" / "common" / "vendor" / "etc" / "perf"
CONFIG_515 = PERF_DIR / "5.15" / "targetresourceconfigs.xml"
BOOST_515 = PERF_DIR / "5.15" / "perfboostsconfig.xml"
CONFIG_618 = PERF_DIR / "6.18" / "targetresourceconfigs.xml"
BOOST_618 = PERF_DIR / "6.18" / "perfboostsconfig.xml"
MAX_NODE_LEN = 150  # strlcpy(entry->node, node, 150) in TargetResourcesCB


def load_configs(path: Path) -> list[ET.Element]:
    tree = ET.parse(path)
    root = tree.getroot()
    if root.tag != "ResourceConfigs":
        raise AssertionError(f"{path}: unexpected root tag {root.tag!r}")
    perf_res = root.find("PerfResources")
    if perf_res is None:
        raise AssertionError(f"{path}: missing <PerfResources>")
    children = list(perf_res)
    for child in children:
        if child.tag != "Config":
            raise AssertionError(f"{path}: unexpected tag <{child.tag}>")
    return children


class TestPerfConfigs(unittest.TestCase):
    def _validate_common(self, path: Path, expected_kernel: str) -> dict[tuple[int, int], ET.Element]:
        self.assertTrue(path.is_file(), f"missing {path}")
        configs = load_configs(path)
        self.assertGreater(len(configs), 50)

        seen: dict[tuple[int, int], ET.Element] = {}
        for elem in configs:
            self.assertIn("MajorValue", elem.attrib)
            self.assertIn("MinorValue", elem.attrib)
            self.assertEqual(elem.attrib.get("Kernel"), expected_kernel)

            major = int(elem.attrib["MajorValue"], 0)
            minor = int(elem.attrib["MinorValue"], 0)
            self.assertGreaterEqual(major, 0)
            self.assertLessEqual(major, 0xE)
            self.assertGreaterEqual(minor, 0)

            key = (major, minor)
            self.assertNotIn(
                key,
                seen,
                f"{path}: duplicate (MajorValue, MinorValue) = ({hex(major)}, {hex(minor)})",
            )
            seen[key] = elem

            has_node = "Node" in elem.attrib
            has_supported = "Supported" in elem.attrib
            self.assertTrue(has_node or has_supported, f"{path}: {key} needs Node or Supported")

            if has_supported:
                self.assertIn(elem.attrib["Supported"].lower(), {"yes", "no"})
            if has_node:
                node = elem.attrib["Node"]
                self.assertTrue(node.startswith("/"), f"{path}: {key} node must be absolute: {node!r}")
                self.assertLess(len(node.encode("utf-8")), MAX_NODE_LEN)
                self.assertNotIn("/dev/stune", node, f"{path}: stale 4.19 stune path in {key}")
                self.assertNotIn(
                    "/proc/sys/kernel/sched_",
                    node,
                    f"{path}: stale 4.19 /proc/sys/kernel/sched_* path in {key}",
                )
        return seen

    def test_515_config_valid_and_verified_paths(self) -> None:
        cfg = self._validate_common(CONFIG_515, "5.15")
        self.assertEqual(cfg[(0x3, 0x0)].attrib.get("Node"), "/proc/sys/walt/sched_boost")
        self.assertEqual(cfg[(0x3, 0x1C)].attrib.get("Node"), "/dev/cpuctl/top-app/cpu.schedtune.boost")
        self.assertEqual(cfg[(0x3, 0x2B)].attrib.get("Node"), "/dev/cpuctl/top-app/cpu.uclamp.min")
        self.assertEqual(
            cfg[(0xB, 0x2)].attrib.get("Node"),
            "/proc/sys/walt/input_boost/input_boost_freq",
        )
        self.assertEqual(
            cfg[(0x6, 0x11)].attrib.get("Node"),
            "/sys/devices/system/cpu/bus_dcvs/LLCC/boost_freq",
        )
        self.assertEqual(
            cfg[(0xC, 0xF)].attrib.get("Node"),
            "/sys/devices/system/cpu/bus_dcvs/DDR/boost_freq",
        )
        self.assertEqual(
            cfg[(0xD, 0x16)].attrib.get("Node"),
            "/sys/devices/system/cpu/bus_dcvs/L3/boost_freq",
        )
        self.assertEqual(
            cfg[(0x5, 0xF)].attrib.get("Node"),
            "/sys/devices/system/cpu/cpu0/cpufreq/walt/hispeed_freq",
        )
        self.assertEqual(
            cfg[(0x5, 0x12)].attrib.get("Node"),
            "/sys/devices/system/cpu/cpu0/cpufreq/walt/down_rate_limit_us",
        )
        self.assertEqual(
            cfg[(0x5, 0x13)].attrib.get("Node"),
            "/sys/devices/system/cpu/cpu0/cpufreq/walt/rtg_boost_freq",
        )
        self.assertEqual(cfg[(0x2, 0x0)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0x2, 0x1)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0x3, 0x7)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0x3, 0x8)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0x3, 0x20)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0x3, 0x34)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0xA, 0x0)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0xA, 0xA)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0xB, 0x4)].attrib.get("Supported"), "no")

    def test_618_config_valid_and_no_vendor_nodes(self) -> None:
        cfg = self._validate_common(CONFIG_618, "6.18")
        forbidden = (
            "/proc/sys/walt",
            "cpu_boost",
            "core_ctl",
            "bw_hwmon",
            "bus_dcvs",
            "lpm_levels",
            "msm_performance",
            "kgsl",
        )
        for key, elem in cfg.items():
            node = elem.attrib.get("Node", "")
            for tok in forbidden:
                self.assertNotIn(tok, node, f"6.18 {key} references downstream path {node!r}")

        self.assertEqual(cfg[(0x2, 0x0)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0x2, 0x1)].attrib.get("Supported"), "no")
        self.assertEqual(
            cfg[(0x5, 0x12)].attrib.get("Node"),
            "/sys/devices/system/cpu/cpu0/cpufreq/schedutil/rate_limit_us",
        )
        self.assertEqual(cfg[(0x3, 0x2B)].attrib.get("Node"), "/dev/cpuctl/top-app/cpu.uclamp.min")
        self.assertEqual(cfg[(0x3, 0xF)].attrib.get("Node"), "/dev/cpuset/top-app/cpus")
        self.assertEqual(cfg[(0x4, 0x0)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0x4, 0x1)].attrib.get("Supported"), "no")
        self.assertEqual(cfg[(0xB, 0x2)].attrib.get("Supported"), "no")

    def test_merged_multi_kernel_keys_are_unique(self) -> None:
        merged_keys: set[tuple[str, int, int]] = set()
        for path in (CONFIG_515, CONFIG_618):
            for elem in load_configs(path):
                key = (
                    elem.attrib["Kernel"],
                    int(elem.attrib["MajorValue"], 0),
                    int(elem.attrib["MinorValue"], 0),
                )
                self.assertNotIn(key, merged_keys, f"collision across kernels: {key}")
                merged_keys.add(key)
        self.assertGreater(len(merged_keys), 200)

    def test_merge_target_resource_configs_idempotent(self) -> None:
        from merge_perf_target_configs import merge_target_resource_configs

        stock_419 = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<ResourceConfigs><PerfResources>\n"
            '  <Config MajorValue="0x1" MinorValue="0x2" Node="/proc/sys/kernel/sched_busy_hyst_ns" />\n'
            '  <Config MajorValue="0xB" MinorValue="0x2" Node="/sys/devices/system/cpu/cpu_boost/input_boost_freq" />\n'
            "</PerfResources></ResourceConfigs>\n"
        )
        merged1 = merge_target_resource_configs(stock_419, [CONFIG_515, CONFIG_618])
        merged2 = merge_target_resource_configs(merged1, [CONFIG_515, CONFIG_618])
        self.assertEqual(merged1, merged2)
        root = ET.fromstring(merged1)
        elems = list(root.find("PerfResources"))
        kernels = {e.attrib.get("Kernel") for e in elems}
        self.assertEqual(kernels, {"4.19", "5.15", "6.18"})
        k419 = [e for e in elems if e.attrib.get("Kernel") == "4.19"]
        self.assertEqual(len(k419), 2)

    def test_515_boost_configs_valid_and_merge_idempotent(self) -> None:
        from merge_perf_target_configs import merge_perf_boost_configs

        self.assertTrue(BOOST_515.is_file(), f"missing {BOOST_515}")
        root = ET.parse(BOOST_515).getroot()
        self.assertEqual(root.tag, "BoostConfigs")
        elems = list(root.find("PerfBoost"))
        self.assertGreaterEqual(len(elems), 15)

        dead_opcodes = {"0x41800000", "0x41818000", "0x42C10000", "0x43000000", "0x43400000", "0x40CA8000"}
        seen_515_opcodes: set[str] = set()
        for elem in elems:
            self.assertEqual(elem.attrib.get("Kernel"), "5.15")
            res = elem.attrib.get("Resources", "")
            tokens = [t.strip() for t in res.split(",") if t.strip()]
            self.assertEqual(len(tokens) % 2, 0, f"unpaired Resources in {elem.attrib}")
            for tok in tokens[::2]:
                self.assertNotIn(tok, dead_opcodes, f"stale 4.19 opcode {tok} in {elem.attrib}")
                seen_515_opcodes.add(tok)
        self.assertTrue({"0x4303C000", "0x41844000", "0x43458000", "0x40CAC000", "0x42804000"} <= seen_515_opcodes)

        stock_419 = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<BoostConfigs><PerfBoost>\n"
            '  <Config Id="0x00001081" Type="1" Enable="true" Timeout="1000" Target="kona" Resources="0x43000000, 0x19" />\n'
            "</PerfBoost></BoostConfigs>\n"
        )
        merged1 = merge_perf_boost_configs(stock_419, [BOOST_515, BOOST_618])
        merged2 = merge_perf_boost_configs(merged1, [BOOST_515, BOOST_618])
        self.assertEqual(merged1, merged2)
        m_elems = list(ET.fromstring(merged1).find("PerfBoost"))
        self.assertEqual({e.attrib.get("Kernel") for e in m_elems}, {"4.19", "5.15", "6.18"})
        self.assertEqual(len([e for e in m_elems if e.attrib.get("Kernel") == "4.19"]), 1)

    def test_618_boost_configs_use_mainline_opcodes_only(self) -> None:
        self.assertTrue(BOOST_618.is_file(), f"missing {BOOST_618}")
        root = ET.parse(BOOST_618).getroot()
        self.assertEqual(root.tag, "BoostConfigs")
        elems = list(root.find("PerfBoost"))
        self.assertGreaterEqual(len(elems), 15)

        allowed_618_opcodes = {"0x40400000", "0x40CAC000", "0x40CE8000", "0x40CEC000"}
        seen: set[str] = set()
        for elem in elems:
            self.assertEqual(elem.attrib.get("Kernel"), "6.18")
            res = elem.attrib.get("Resources", "")
            tokens = [t.strip() for t in res.split(",") if t.strip()]
            self.assertEqual(len(tokens) % 2, 0, f"unpaired Resources in {elem.attrib}")
            for tok in tokens[::2]:
                self.assertIn(tok, allowed_618_opcodes, f"unsupported 6.18 opcode {tok} in {elem.attrib}")
                if tok == "0x40400000":
                    timeout = int(elem.attrib.get("Timeout", "0"))
                    self.assertGreater(
                        timeout, 0,
                        f"cpu_dma_latency (0x40400000) requires bounded Timeout > 0 in {elem.attrib}",
                    )
                seen.add(tok)
        self.assertTrue({"0x40400000", "0x40CAC000", "0x40CE8000"} <= seen)


if __name__ == "__main__":
    unittest.main()
