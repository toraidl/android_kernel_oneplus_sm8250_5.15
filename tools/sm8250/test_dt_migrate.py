#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host-only unit tests for SM8250 4.19 -> 5.15 DT migration rules."""

from pathlib import Path
import tempfile
import unittest

import dt_migrate


def _build_minimal_dts() -> str:
    cpu_blocks = "\n".join(
        f'\t\t{c} {{\n\t\t\tenable-method = "psci";\n\t\t\tphandle = <0x{0x10 + i:x}>;\n\t\t}};'
        for i, c in enumerate(dt_migrate.PSCI_CPUIDLE_CPUS)
    )
    return (
        "/dts-v1/;\n\n/ {\n"
        "\treserved-memory {\n"
        "\t\tlinux,cma {\n\t\t\tphandle = <0x05>;\n\t\t};\n"
        "\t};\n"
        "\tfirmware {\n"
        '\t\tqcom_scm {\n\t\t\tcompatible = "qcom,scm";\n\t\t};\n'
        '\t\tqtee_shmbridge {\n\t\t\tcompatible = "qcom,tee-shared-memory-bridge";\n\t\t\tqcom,skip-mem-protection;\n\t\t};\n'
        "\t};\n"
        "\tsoc {\n"
        '\t\tdma_dev {\n\t\t\tcompatible = "qcom,iommu-dma";\n\t\t\tmemory-region = <0x05>;\n\t\t};\n'
        "\t};\n"
        f"\tcpus {{\n{cpu_blocks}\n\t}};\n"
        '\tpsci {\n\t\tcompatible = "arm,psci-1.0";\n\t\tmethod = "smc";\n\t};\n'
        "};\n"
    )


class GpuCoreSightTests(unittest.TestCase):
    def setUp(self):
        self.root = dt_migrate.parse_dts(_build_minimal_dts())
        self.paths = ["/soc/tpdm@6900000", "/soc/funnel@6902000"]
        for path, name in zip(self.paths, ("coresight-tpdm-gpu", "coresight-funnel-gpu")):
            key = path.split("/")[-1]
            node = dt_migrate.DTNode(key)
            node.props.update({
                "compatible": '"arm,primecell"',
                "coresight-name": f'"{name}"',
                "reg": f'<0x{key.split("@")[1]} 0x1000>',
            })
            self.root.get("/soc").children[key] = node

    def test_config_must_explicitly_disable_coresight_on_kebab(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / ".config"
            off = "# CONFIG_CORESIGHT is not set\n"
            config.write_text(off + "CONFIG_CORESIGHT_TEST=y\n")
            dt_migrate.check_gpu_coresight_config("kebab", config)
            with self.assertRaises(SystemExit):
                dt_migrate.check_gpu_coresight_config("findx3", config)
            for text in ("", "CONFIG_CORESIGHT=y", "CONFIG_CORESIGHT=m",
                         off + "CONFIG_CORESIGHT=y"):
                config.write_text(text)
                with self.subTest(text=text), self.assertRaises(SystemExit):
                    dt_migrate.check_gpu_coresight_config("kebab", config)

    def test_validate_both_before_changing_either(self):
        node = self.root.get(self.paths[1])
        for key in ("reg", "compatible", "coresight-name"):
            old = node.props.pop(key)
            with self.subTest(key=key), self.assertRaises(SystemExit):
                dt_migrate.disable_gpu_coresight(self.root)
            self.assertNotIn("status", self.root.get(self.paths[0]).props)
            node.props[key] = old

    def test_stock_overlay_cannot_restore_or_remove_either_node(self):
        self.assertEqual(dt_migrate.disable_gpu_coresight(self.root), self.paths)
        dt_migrate.check_gpu_coresight_nodes(self.root, merged=True)
        for path in self.paths:
            node = self.root.get(path)
            node.props["status"] = '"okay"'
            with self.assertRaises(SystemExit):
                dt_migrate.check_gpu_coresight_nodes(self.root, merged=True)
            node.props["status"] = '"disabled"'
            del self.root.get("/soc").children[node.name]
            with self.assertRaises(SystemExit):
                dt_migrate.check_gpu_coresight_nodes(self.root, merged=True)
            self.root.get("/soc").children[node.name] = node


class PsciCpuidleMigrationTests(unittest.TestCase):
    def test_inject_psci_cpuidle_builds_hierarchy_and_passes_gate(self) -> None:
        root = dt_migrate.parse_dts(_build_minimal_dts())
        alloc = dt_migrate.PhandleAllocator(dt_migrate.collect_phandles(root))
        info = dt_migrate.inject_psci_cpuidle(root, alloc)
        self.assertTrue(info["enabled"])
        self.assertEqual(info["apss_off_param"], "0x4100c244")

        idle = root.get("/idle-states")
        psci = root.get("/psci")
        self.assertEqual(idle.props["entry-method"], '"psci"')
        cluster_pd_ph = psci.children["cluster-pd"].props["phandle"]
        silver_ph = idle.children["silver-c4"].props["phandle"]
        gold_ph = idle.children["gold-c4"].props["phandle"]

        for idx, cname in enumerate(dt_migrate.PSCI_CPUIDLE_CPUS):
            cnode = root.get(f"/cpus/{cname}")
            self.assertEqual(cnode.props["cpu-idle-states"], silver_ph if idx < 4 else gold_ph)
            self.assertEqual(cnode.props["power-domain-names"], '"psci"')
            pd = psci.children[f"cpu-pd{idx}"]
            self.assertEqual(cnode.props["power-domains"], pd.props["phandle"])
            self.assertEqual(pd.props["power-domains"], cluster_pd_ph)

        reparsed = dt_migrate.parse_dts(dt_migrate.serialize_dts(root))
        dt_migrate.gate_migrated_dt(reparsed, expect_psci_cpuidle=True)

    def test_custom_apss_param_and_duplicate_rejection(self) -> None:
        root = dt_migrate.parse_dts(_build_minimal_dts())
        alloc = dt_migrate.PhandleAllocator(dt_migrate.collect_phandles(root))
        info = dt_migrate.inject_psci_cpuidle(root, alloc, apss_off_param=0x41000044)
        self.assertEqual(info["apss_off_param"], "0x41000044")
        self.assertEqual(
            root.get("/idle-states/cluster-e3").props["arm,psci-suspend-param"],
            "<0x41000044>",
        )
        with self.assertRaisesRegex(ValueError, "already contains /idle-states"):
            dt_migrate.inject_psci_cpuidle(root, alloc)

    def test_rejects_missing_psci_or_out_of_range_param(self) -> None:
        root = dt_migrate.parse_dts("/dts-v1/;\n/ {\n\tcpus {\n\t};\n};\n")
        alloc = dt_migrate.PhandleAllocator(set())
        with self.assertRaisesRegex(ValueError, "missing /psci"):
            dt_migrate.inject_psci_cpuidle(root, alloc)
        with self.assertRaisesRegex(ValueError, "u32 range"):
            dt_migrate.inject_psci_cpuidle(root, alloc, apss_off_param=0x1_0000_0000)



class S6e3hc3GlobalHbmMigrationTests(unittest.TestCase):
    def test_injects_s6e3hc3_and_skips_amb655x(self) -> None:
        base_dts = (
            '/dts-v1/;\n/ {\n'
            '\tsoc {\n\t\tqcom,mdss_mdp@ae00000 {\n\t\t};\n\t};\n'
            '\t__symbols__ {\n\t\tmdss_mdp = "/soc/qcom,mdss_mdp@ae00000";\n\t};\n'
            '};\n'
        )
        sep = chr(92) + "0"
        dtbo_dts = (
            '/dts-v1/;\n/ {\n'
            '\tfragment@38 {\n\t\ttarget = <0xffffffff>;\n\t\t__overlay__ {\n'
            '\t\t\tqcom,mdss_dsi_oplus20061_s6e3hc3 {\n'
            '\t\t\t\toplus,mdss-dsi-vendor-name = "S6E3HC3";\n'
            '\t\t\t\tqcom,mdss-dsi-bl-normal-max-level = <0x7ff>;\n'
            '\t\t\t\tqcom,mdss-dsi-bl-max-level = <0xfff>;\n'
            '\t\t\t};\n\t\t};\n\t};\n'
            '\tfragment@39 {\n\t\ttarget = <0xffffffff>;\n\t\t__overlay__ {\n'
            '\t\t\tqcom,mdss_dsi_oplus20828_amb655x {\n'
            '\t\t\t\toplus,mdss-dsi-vendor-name = "AMB655X";\n'
            '\t\t\t\tqcom,mdss-dsi-bl-normal-max-level = <0x7ff>;\n'
            '\t\t\t\tqcom,mdss-dsi-bl-max-level = <0x7ff>;\n'
            '\t\t\t};\n\t\t};\n\t};\n'
            f'\t__fixups__ {{\n\t\tmdss_mdp = "/fragment@38:target:0{sep}/fragment@39:target:0";\n\t}};\n'
            '};\n'
        )
        root = dt_migrate.parse_dts(base_dts)
        dtbo = dt_migrate.parse_dts(dtbo_dts)
        injected = dt_migrate.inject_s6e3hc3_global_hbm(root, dtbo)
        self.assertEqual(len(injected), 1)
        self.assertEqual(injected[0]["global_hbm_case_id"], 4)
        self.assertEqual(injected[0]["bl_normal_max"], 0x7FF)
        stub = root.get("/soc/qcom,mdss_mdp@ae00000/qcom,mdss_dsi_oplus20061_s6e3hc3")
        self.assertEqual(stub.props["oplus,dsi-global-hbm-case-id"], "<0x4>")
        self.assertEqual(stub.props["oplus,dsi-bl-normal-max-level"], "<0x7ff>")
        self.assertIsNone(root.get("/soc/qcom,mdss_mdp@ae00000/qcom,mdss_dsi_oplus20828_amb655x"))


class GpuArcCornerMigrationTests(unittest.TestCase):
    def test_ignores_legacy_non_rpmh_gpu_opp_table_and_enforces_gate(self) -> None:
        dts = (
            '/dts-v1/;\n/ {\n'
            '\treserved-memory {\n\t\tlinux,cma {\n\t\t\tphandle = <0x05>;\n\t\t};\n\t};\n'
            '\tsoc {\n'
            '\t\trsc@18200000 {\n\t\t};\n'
            '\t\tqcom,gcc@100000 {\n\t\t\tphandle = <0x16>;\n\t\t};\n'
            '\t\tgpu-opp-table_v2 {\n\t\t\tcompatible = "operating-points-v2";\n\t\t\tphandle = <0x336>;\n'
            '\t\t\topp-587000000 {\n\t\t\t\topp-hz = <0x00 0x22fce8c0>;\n\t\t\t\topp-microvolt = <0x88>;\n\t\t\t};\n'
            '\t\t\topp-150000000 {\n\t\t\t\topp-hz = <0x00 0x8f0d180>;\n\t\t\t\topp-microvolt = <0x04>;\n\t\t\t};\n'
            '\t\t};\n'
            '\t\tqcom,kgsl-3d0@3d00000 {\n'
            '\t\t\toperating-points-v2 = <0x336>;\n'
            '\t\t\tqcom,gpu-pwrlevel-bins {\n'
            '\t\t\t\tqcom,gpu-pwrlevels-0 {\n'
            '\t\t\t\t\tqcom,gpu-pwrlevel@0 {\n\t\t\t\t\t\tqcom,gpu-freq = <0x22fce8c0>;\n\t\t\t\t\t\tqcom,bus-freq-ddr8 = <0x0a>;\n\t\t\t\t\t\tqcom,bus-min-ddr8 = <0x08>;\n\t\t\t\t\t\tqcom,bus-max-ddr8 = <0x0a>;\n\t\t\t\t\t};\n'
            '\t\t\t\t\tqcom,gpu-pwrlevel@1 {\n\t\t\t\t\t\tqcom,gpu-freq = <0x8f0d180>;\n\t\t\t\t\t\tqcom,bus-freq-ddr8 = <0x01>;\n\t\t\t\t\t\tqcom,bus-min-ddr8 = <0x01>;\n\t\t\t\t\t\tqcom,bus-max-ddr8 = <0x02>;\n\t\t\t\t\t};\n'
            '\t\t\t\t};\n'
            '\t\t\t};\n'
            '\t\t};\n'
            '\t};\n'
            '};\n'
        )
        root = dt_migrate.parse_dts(dts)
        alloc = dt_migrate.PhandleAllocator(dt_migrate.collect_phandles(root))
        dt_migrate.migrate_tree(root, alloc, {})
        lvl0 = root.get("/soc/qcom,kgsl-3d0@3d00000/qcom,gpu-pwrlevel-bins/qcom,gpu-pwrlevels-0/qcom,gpu-pwrlevel@0")
        lvl1 = root.get("/soc/qcom,kgsl-3d0@3d00000/qcom,gpu-pwrlevel-bins/qcom,gpu-pwrlevels-0/qcom,gpu-pwrlevel@1")
        self.assertEqual(lvl0.props["qcom,level"], "<0x100>")
        self.assertEqual(lvl1.props["qcom,level"], "<0x40>")
        dt_migrate.gate_migrated_dt(root)
        lvl1.props["qcom,level"] = "<0x04>"
        with self.assertRaises(SystemExit):
            dt_migrate.gate_migrated_dt(root)


class KonaDcvsMemlatMigrationTests(unittest.TestCase):
    def test_injects_dcvs_memlat_pmu_and_rewires_bwmon(self) -> None:
        cpu_blocks = "\n".join(
            f'\t\t{c} {{\n\t\t\tenable-method = "psci";\n\t\t\tphandle = <0x{0x0d + i:x}>;\n\t\t}};'
            for i, c in enumerate(dt_migrate.PSCI_CPUIDLE_CPUS)
        )
        dts = (
            '/dts-v1/;\n/ {\n'
            '\treserved-memory {\n\t\tlinux,cma {\n\t\t\tphandle = <0x05>;\n\t\t};\n\t};\n'
            f'\tcpus {{\n{cpu_blocks}\n\t}};\n'
            '\tsoc {\n'
            '\t\trsc@18200000 {\n\t\t};\n'
            '\t\tqcom,gcc@100000 {\n\t\t\tphandle = <0x16>;\n\t\t};\n'
            '\t\tqcom,cpu-cpu-llcc-bwmon@90b6400 {\n'
            '\t\t\tcompatible = "qcom,bimc-bwmon4";\n'
            '\t\t\tqcom,target-dev = <0x4b>;\n'
            '\t\t};\n'
            '\t\tqcom,cpu-llcc-ddr-bwmon@9091000 {\n'
            '\t\t\tcompatible = "qcom,bimc-bwmon5";\n'
            '\t\t\tqcom,target-dev = <0x4d>;\n'
            '\t\t};\n'
            '\t};\n'
            '};\n'
        )
        root = dt_migrate.parse_dts(dts)
        alloc = dt_migrate.PhandleAllocator(dt_migrate.collect_phandles(root))
        report = dt_migrate.migrate_tree(root, alloc, {})
        self.assertIn("dcvs_memlat", report)
        self.assertEqual(len(report["dcvs_memlat"]["bwmon_migrated"]), 2)
        dcvs = root.get("/soc/qcom,dcvs")
        memlat = root.get("/soc/qcom,memlat")
        self.assertIsNotNone(dcvs)
        self.assertIsNotNone(memlat)
        self.assertIsNotNone(root.get("/soc/qcom,pmu"))
        self.assertEqual(
            root.get("/soc/qcom,cpu-cpu-llcc-bwmon@90b6400").props["compatible"],
            '"qcom,bwmon4"',
        )
        self.assertEqual(
            root.get("/soc/qcom,cpu-cpu-llcc-bwmon@90b6400").props["qcom,target-dev"],
            dcvs.children["llcc"].props["phandle"],
        )
        self.assertEqual(
            root.get("/soc/qcom,cpu-llcc-ddr-bwmon@9091000").props["compatible"],
            '"qcom,bwmon5"',
        )
        self.assertEqual(
            root.get("/soc/qcom,cpu-llcc-ddr-bwmon@9091000").props["qcom,target-dev"],
            dcvs.children["ddr"].props["phandle"],
        )
        self.assertEqual(
            memlat.get("l3/prime").props["qcom,cpulist"],
            "<0x14>",
        )
        ddr_tbl = root.get("/soc/ddr-freq-table")
        self.assertIsNotNone(ddr_tbl)
        self.assertEqual(ddr_tbl.children["ddr4-tbl"].props["qcom,ddr-type"], "<0x07>")
        self.assertEqual(ddr_tbl.children["ddr5-tbl"].props["qcom,ddr-type"], "<0x08>")
        self.assertIn("0x14a518", ddr_tbl.children["ddr4-tbl"].props["qcom,freq-tbl"])
        self.assertNotIn("0x29bf60", ddr_tbl.children["ddr4-tbl"].props["qcom,freq-tbl"])
        self.assertIn("0x29bf60", ddr_tbl.children["ddr5-tbl"].props["qcom,freq-tbl"])
        self.assertNotIn("0x14a518", ddr_tbl.children["ddr5-tbl"].props["qcom,freq-tbl"])
        gold_tbl = root.get("/soc/qcom,gold-ddr-tbl")
        self.assertIsNotNone(gold_tbl)
        self.assertEqual(
            memlat.get("ddr/gold").props["qcom,cpufreq-memfreq-tbl"],
            gold_tbl.props["phandle"],
        )
        self.assertIn("0x1fec10", gold_tbl.children["ddr4-tbl"].props["qcom,cpufreq-memfreq-tbl"])
        self.assertNotIn("0x29bf60", gold_tbl.children["ddr4-tbl"].props["qcom,cpufreq-memfreq-tbl"])
        self.assertIn("0x29bf60", gold_tbl.children["ddr5-tbl"].props["qcom,cpufreq-memfreq-tbl"])
        comp_tbl = root.get("/soc/qcom,gold-compute-ddr-tbl")
        self.assertIsNotNone(comp_tbl)
        self.assertEqual(
            memlat.get("ddr/gold-compute").props["qcom,cpufreq-memfreq-tbl"],
            comp_tbl.props["phandle"],
        )
        reparsed = dt_migrate.parse_dts(dt_migrate.serialize_dts(root))
        dt_migrate.gate_migrated_dt(reparsed)

    def test_gcc_clock_remap_respects_clock_cells_stride(self) -> None:
        dts = (
            '/dts-v1/;\n/ {\n'
            '\treserved-memory {\n\t\tlinux,cma {\n\t\t\tphandle = <0x05>;\n\t\t};\n\t};\n'
            '\tsoc {\n'
            '\t\trsc@18200000 {\n\t\t};\n'
            '\t\tqcom,gcc@100000 {\n'
            '\t\t\t#clock-cells = <0x01>;\n'
            '\t\t\tphandle = <0x16>;\n'
            '\t\t};\n'
            '\t\tqcom,camcc@ad00000 {\n'
            '\t\t\t#clock-cells = <0x01>;\n'
            '\t\t\tphandle = <0x6c>;\n'
            '\t\t};\n'
            '\t\tqcom,csiphy@ac70000 {\n'
            '\t\t\tclocks = <0x6c 0x0e 0x6c 0x1e 0x6c 0x16 0x6c 0x15 0x16 0x0b>;\n'
            '\t\t};\n'
            '\t};\n'
            '};\n'
        )
        root = dt_migrate.parse_dts(dts)
        alloc = dt_migrate.PhandleAllocator(dt_migrate.collect_phandles(root))
        report = dt_migrate.migrate_tree(root, alloc, {11: 10})
        self.assertEqual(report["gcc_clocks_remapped"], 1)
        csiphy = root.get("/soc/qcom,csiphy@ac70000")
        # 0x16 as camcc clock-id must NOT corrupt the next <0x6c 0x15> pair;
        # only the genuine <0x16 0x0b> GCC entry remaps to <0x16 0x0a>.
        self.assertEqual(
            csiphy.props["clocks"],
            "<0x6c 0xe 0x6c 0x1e 0x6c 0x16 0x6c 0x15 0x16 0xa>",
        )


class PcieBwScaleMigrationTests(unittest.TestCase):
    def test_migrates_6cell_bw_scale_to_9cell_and_enforces_gate(self) -> None:
        dts = (
            '/dts-v1/;\n/ {\n'
            '\treserved-memory {\n\t\tlinux,cma {\n\t\t\tphandle = <0x05>;\n\t\t};\n\t};\n'
            '\tsoc {\n'
            '\t\trsc@18200000 {\n\t\t};\n'
            '\t\tqcom,gcc@100000 {\n\t\t\tphandle = <0x16>;\n\t\t};\n'
            '\t\tdma_dev {\n\t\t\tcompatible = "qcom,iommu-dma";\n\t\t\tmemory-region = <0x05>;\n\t\t};\n'
            '\t\tqcom,pcie@1c00000 {\n'
            '\t\t\tqcom,drv-supported;\n'
            '\t\t\tqcom,vreg-cx-voltage-level = <0xffff 0x100 0x00>;\n'
            '\t\t\tqcom,bw-scale = <0x40 0x124f800 0x40 0x124f800 0x100 0x5f5e100>;\n'
            '\t\t};\n'
            '\t\tqcom,pcie@1c08000 {\n'
            '\t\t\tstatus = "disabled";\n'
            '\t\t\tqcom,vreg-cx-voltage-level = <0xffff 0x100 0x00>;\n'
            '\t\t\tqcom,bw-scale = <0x40 0x124f800 0x40 0x124f800 0x100 0x5f5e100>;\n'
            '\t\t};\n'
            '\t\tqcom,pcie@1c10000 {\n'
            '\t\t\tqcom,vreg-cx-voltage-level = <0xffff 0x100 0x00>;\n'
            '\t\t\tqcom,bw-scale = <0x40 0x124f800 0x40 0x124f800 0x100 0x5f5e100>;\n'
            '\t\t};\n'
            '\t};\n'
            '};\n'
        )
        expected = "<0x40 0x00 0x124f800 0x40 0x00 0x124f800 0x100 0x00 0x5f5e100>"
        root = dt_migrate.parse_dts(dts)
        alloc = dt_migrate.PhandleAllocator(dt_migrate.collect_phandles(root))
        report = dt_migrate.migrate_tree(root, alloc, {})
        self.assertEqual(
            report["pcie_bw_scale_migrated"],
            [
                "/soc/qcom,pcie@1c00000",
                "/soc/qcom,pcie@1c08000",
                "/soc/qcom,pcie@1c10000",
            ],
        )
        for p in ("/soc/qcom,pcie@1c00000", "/soc/qcom,pcie@1c08000", "/soc/qcom,pcie@1c10000"):
            self.assertEqual(root.get(p).props["qcom,bw-scale"], expected)
        # RC0 DRV must get stock 4.19 clock-suppressible mask; RC1/RC2 untouched
        expected_sup = "<0x00 0x00 0x00 0x00 0x00 0x00 0x01 0x00 0x01 0x01 0x01>"
        self.assertEqual(root.get("/soc/qcom,pcie@1c00000").props["clock-suppressible"], expected_sup)
        self.assertNotIn("clock-suppressible", root.get("/soc/qcom,pcie@1c08000").props)
        self.assertNotIn("clock-suppressible", root.get("/soc/qcom,pcie@1c10000").props)
        # Disabled RC1 must not receive device_type/bus-range or DRV properties
        rc1 = root.get("/soc/qcom,pcie@1c08000")
        self.assertNotIn("device_type", rc1.props)
        self.assertNotIn("bus-range", rc1.props)
        self.assertNotIn("qcom,drv-name", rc1.props)
        # Gate passes on migrated tree
        dt_migrate.gate_migrated_dt(root)
        # Idempotent re-migration keeps 9-cell intact
        report2 = dt_migrate.migrate_tree(root, alloc, {})
        self.assertEqual(report2["pcie_bw_scale_migrated"], [])
        self.assertEqual(root.get("/soc/qcom,pcie@1c00000").props["qcom,bw-scale"], expected)
        self.assertEqual(root.get("/soc/qcom,pcie@1c00000").props["clock-suppressible"], expected_sup)
        # Gate rejects missing/wrong clock-suppressible on DRV RC0
        root.get("/soc/qcom,pcie@1c00000").props.pop("clock-suppressible")
        with self.assertRaises(SystemExit):
            dt_migrate.gate_migrated_dt(root)
        root.get("/soc/qcom,pcie@1c00000").props["clock-suppressible"] = expected_sup
        # Gate rejects legacy 6-cell format
        root.get("/soc/qcom,pcie@1c00000").props["qcom,bw-scale"] = (
            "<0x40 0x124f800 0x40 0x124f800 0x100 0x5f5e100>"
        )
        with self.assertRaises(SystemExit):
            dt_migrate.gate_migrated_dt(root)
        # Gate rejects cx_vreg_min > max_v even with 9 cells
        root.get("/soc/qcom,pcie@1c00000").props["qcom,bw-scale"] = (
            "<0x40 0x00 0x124f800 0x124f800 0x00 0x124f800 0x100 0x00 0x5f5e100>"
        )
        with self.assertRaises(SystemExit):
            dt_migrate.gate_migrated_dt(root)


class CnssInterconnectMigrationTests(unittest.TestCase):
    VECTORS = (
        "<0x2d 0x200 0x00 0x00 0x2d 0x200 0x8ca 0x186a00 0x2d 0x200 0x1d4c 0x186a00 "
        "0x2d 0x200 0x7530 0x1b8a00 0x2d 0x200 0x186a0 0x1b8a00 0x2d 0x200 0x2ab98 0x5eec00 "
        "0x2d 0x200 0x1d4c 0x216600>"
    )

    def _migrate(self, vectors: str):
        dts = (
            '/dts-v1/;\n/ {\n'
            '\treserved-memory {\n\t\tlinux,cma {\n\t\t\tphandle = <0x05>;\n\t\t};\n\t};\n'
            '\tsoc {\n'
            '\t\trsc@18200000 {\n\t\t};\n'
            '\t\tqcom,gcc@100000 {\n\t\t\tphandle = <0x16>;\n\t\t};\n'
            '\t\tdma_dev {\n\t\t\tcompatible = "qcom,iommu-dma";\n\t\t\tmemory-region = <0x05>;\n\t\t};\n'
            '\t\tqcom,cnss-qca6390@b0000000 {\n'
            '\t\t\tqcom,msm-bus,name = "msm-cnss";\n'
            '\t\t\tqcom,msm-bus,num-cases = <0x07>;\n'
            '\t\t\tqcom,msm-bus,num-paths = <0x01>;\n'
            f'\t\t\tqcom,msm-bus,vectors-KBps = {vectors};\n'
            '\t\t};\n'
            '\t};\n'
            '};\n'
        )
        root = dt_migrate.parse_dts(dts)
        alloc = dt_migrate.PhandleAllocator(dt_migrate.collect_phandles(root))
        return root, alloc, dt_migrate.migrate_tree(root, alloc, {})

    def test_converts_msm_bus_table_to_aggre2_icc_and_enforces_gate(self) -> None:
        root, alloc, report = self._migrate(self.VECTORS)
        cnss_path = "/soc/qcom,cnss-qca6390@b0000000"
        self.assertEqual(report["cnss_icc_migrated"], [cnss_path])
        a2 = root.get("/soc/interconnect@1700000")
        self.assertEqual(a2.props["compatible"], '"qcom,kona-aggre2_noc"')
        self.assertEqual(a2.props["reg"], "<0x1700000 0x3d180>")
        a2_ph = dt_migrate.parse_u32_cells(a2.props["phandle"])[0]
        mc_ph = dt_migrate.parse_u32_cells(root.get("/soc/interconnect@2").props["phandle"])[0]
        cnss = root.get(cnss_path)
        self.assertEqual(
            dt_migrate.parse_u32_cells(cnss.props["interconnects"]), [a2_ph, 0x26, mc_ph, 0x200]
        )
        self.assertEqual(cnss.props["interconnect-names"], '"pcie_to_ddr"')
        self.assertEqual(cnss.props["qcom,icc-path-count"], "<0x01>")
        self.assertEqual(cnss.props["qcom,bus-bw-cfg-count"], "<0x07>")
        self.assertEqual(
            dt_migrate.parse_u32_cells(cnss.props["qcom,bus-bw-cfg"]),
            [0, 0, 2250, 1600000, 7500, 1600000, 30000, 1804800,
             100000, 1804800, 175000, 6220800, 7500, 2188800],
        )
        dt_migrate.gate_migrated_dt(root)
        # Idempotent
        report2 = dt_migrate.migrate_tree(root, alloc, {})
        self.assertEqual(report2["cnss_icc_migrated"], [])
        dt_migrate.gate_migrated_dt(root)
        # Gate rejects a missing cnss interconnect vote
        cnss.props.pop("interconnects")
        with self.assertRaises(SystemExit):
            dt_migrate.gate_migrated_dt(root)

    def test_rejects_unexpected_msm_bus_path(self) -> None:
        with self.assertRaises(SystemExit):
            self._migrate(self.VECTORS.replace("0x2d 0x200 0x1d4c 0x216600", "0x2e 0x200 0x1d4c 0x216600"))

class UnboundSyncStateTests(unittest.TestCase):
    def test_disables_base_strips_dtbo_reenabled_and_stubs_dtbo_only_nodes(self):
        base = dt_migrate.parse_dts(
            """
            /dts-v1/;
            / {
                soc {
                    qcom,venus@aab0000 {
                        compatible = "qcom,pil-tz-generic";
                        clocks = <0x1 0x2>;
                    };
                    qcom,qup_uart@a90000 {
                        compatible = "qcom,msm-geni-console";
                        clocks = <0x1 0x3>;
                        clock-names = "se-clk";
                        pinctrl-0 = <0x9>;
                        vdd-supply = <0xa>;
                        phandle = <0x100>;
                        status = "disabled";
                    };
                    i2c@984000 {
                        phandle = <0x200>;
                    };
                    phandle = <0x300>;
                };
                __symbols__ {
                    qupv3_se12_2uart = "/soc/qcom,qup_uart@a90000";
                    qupv3_se1_i2c = "/soc/i2c@984000";
                    soc = "/soc";
                };
            };
            """
        )
        dtbo = dt_migrate.parse_dts(
            """
            /dts-v1/;
            / {
                fragment@1 {
                    target = <0x100>;
                    __overlay__ {
                        status = "ok";
                    };
                };
                fragment@2 {
                    target = <0x300>;
                    __overlay__ {
                        qcom,dsi-display-secondary {
                            compatible = "qcom,dsi-display";
                            vdda-supply = <0xb>;
                        };
                    };
                };
                fragment@3 {
                    target = <0x200>;
                    __overlay__ {
                        magnachip@0C {
                            compatible = "oplus,hall-mxm1120,down";
                            vdd-supply = <0xc>;
                        };
                    };
                };
                __fixups__ {
                    qupv3_se12_2uart = "/fragment@1:target:0";
                    soc = "/fragment@2:target:0";
                    qupv3_se1_i2c = "/fragment@3:target:0";
                };
            };
            """
        )
        rep = dt_migrate.disable_unbound_sync_state_nodes(base, dtbo)
        self.assertEqual(rep["base_disabled"], ["/soc/qcom,venus@aab0000"])
        self.assertEqual(rep["dtbo_re_enabled_stripped"], ["/soc/qcom,qup_uart@a90000"])
        self.assertEqual(
            sorted(rep["dtbo_stubs_disabled"]),
            ["/soc/i2c@984000/magnachip@0C", "/soc/qcom,dsi-display-secondary"],
        )

        # Base-only node keeps compatible, gets status="disabled"
        venus = base.get("/soc/qcom,venus@aab0000")
        self.assertEqual(venus.props["status"], '"disabled"')
        self.assertEqual(venus.props["compatible"], '"qcom,pil-tz-generic"')

        # DTBO-re-enabled node keeps phandle, strips compatible and supplier refs
        uart = base.get("/soc/qcom,qup_uart@a90000")
        self.assertEqual(uart.props["phandle"], "<0x100>")
        self.assertNotIn("compatible", uart.props)
        self.assertNotIn("clocks", uart.props)
        self.assertNotIn("vdd-supply", uart.props)
        self.assertNotIn("pinctrl-0", uart.props)

        # Absent DTBO node (magnachip@0D) is not stubbed (important for Find X3)
        self.assertIsNone(base.get("/soc/i2c@984000/magnachip@0D"))

        # Merged-DT gate passes after simulating DTBO re-enabling qup_uart
        uart.props["status"] = '"ok"'
        dt_migrate.check_unbound_sync_state_merged(base, rep)

    def test_merged_gate_rejects_reenabled_or_unstripped_nodes(self):
        merged = dt_migrate.parse_dts(
            """
            /dts-v1/;
            / {
                soc {
                    qcom,venus@aab0000 {
                        status = "ok";
                    };
                    qcom,qup_uart@a90000 {
                        compatible = "qcom,msm-geni-console";
                        status = "ok";
                    };
                };
            };
            """
        )
        with self.assertRaises(SystemExit):
            dt_migrate.check_unbound_sync_state_merged(
                merged, {"base_disabled": ["/soc/qcom,venus@aab0000"]}
            )
        with self.assertRaises(SystemExit):
            dt_migrate.check_unbound_sync_state_merged(
                merged, {"dtbo_re_enabled_stripped": ["/soc/qcom,qup_uart@a90000"]}
            )


    def test_dispcc_and_videocc_inherit_mmcx_supply_from_vdd_mm(self):
        root = dt_migrate.parse_dts(
            """
            /dts-v1/;
            / {
                soc {
                    qcom,gcc@100000 {
                        compatible = "qcom,gcc-kona";
                        phandle = <0x16>;
                    };
                    qcom,rpmhcc@18200000 {
                        compatible = "qcom,rpmhcc-kona";
                        phandle = <0x15>;
                    };
                    qcom,dispcc@af00000 {
                        compatible = "qcom,dispcc-kona";
                        vdd_mm-supply = <0x68>;
                    };
                    qcom,videocc@abf0000 {
                        compatible = "qcom,videocc-kona-v2";
                        vdd_mm-supply = <0x68>;
                    };
                };
            };
            """
        )
        dt_migrate.migrate_tree(root, dt_migrate.PhandleAllocator(set()), {})
        dispcc = root.get("/soc/qcom,dispcc@af00000")
        videocc = root.get("/soc/qcom,videocc@abf0000")
        self.assertEqual(dispcc.props.get("mmcx-supply"), "<0x68>")
        self.assertEqual(videocc.props.get("mmcx-supply"), "<0x68>")

    def test_mdp_highest_bank_bit_splits_lpddr4x_and_lpddr5(self):
        root = dt_migrate.parse_dts(
            """
            /dts-v1/;
            / {
                soc {
                    qcom,gcc@100000 {
                        compatible = "qcom,gcc-kona";
                        phandle = <0x16>;
                    };
                    qcom,rpmhcc@18200000 {
                        compatible = "qcom,rpmhcc-kona";
                        phandle = <0x15>;
                    };
                    qcom,mdss_mdp@ae00000 {
                        qcom,sde-highest-bank-bit = <0x03>;
                        qcom,sde-reg-bus {
                            qcom,msm-bus,vectors-KBps = <0x01 0x02 0x00 0x00 0x01 0x02 0x00 0x10 0x01 0x02 0x00 0x20 0x01 0x02 0x00 0x30>;
                        };
                    };
                };
            };
            """
        )
        dt_migrate.migrate_tree(root, dt_migrate.PhandleAllocator(set()), {})
        mdp = root.get("/soc/qcom,mdss_mdp@ae00000")
        self.assertEqual(
            dt_migrate.parse_u32_cells(mdp.props.get("qcom,sde-highest-bank-bit") or ""),
            [0x06, 0x02, 0x07, 0x02, 0x08, 0x03],
        )
        # Verify gate_migrated_dt accepts the migrated per-DDR HBB table and
        # rejects wildcard <0x00 0x03> (which forces HBB=16 on LPDDR4X).
        gate_root = dt_migrate.parse_dts(_build_minimal_dts())
        gate_root.get("/soc").children[mdp.name] = mdp
        dt_migrate.gate_migrated_dt(gate_root)
        mdp.props["qcom,sde-highest-bank-bit"] = "<0x00 0x03>"
        with self.assertRaises(SystemExit):
            dt_migrate.gate_migrated_dt(gate_root)

    def test_qtee_shmbridge_node_injected_and_gated(self):
        root = dt_migrate.parse_dts(
            """
            /dts-v1/;
            / {
                reserved-memory {
                    linux,cma {
                        phandle = <0x05>;
                    };
                };
                soc {
                    qcom,gcc@100000 {
                        compatible = "qcom,gcc-kona";
                        phandle = <0x16>;
                    };
                    qcom,rpmhcc@18200000 {
                        compatible = "qcom,rpmhcc-kona";
                        phandle = <0x15>;
                    };
                };
            };
            """
        )
        dt_migrate.migrate_tree(root, dt_migrate.PhandleAllocator(set()), {})
        bridge = root.get("/firmware/qtee_shmbridge")
        self.assertIsNotNone(bridge)
        self.assertEqual(bridge.props.get("compatible"), '"qcom,tee-shared-memory-bridge"')
        self.assertIn("qcom,skip-mem-protection", bridge.props)

        gate_root = dt_migrate.parse_dts(_build_minimal_dts())
        gate_root.children["firmware"] = root.get("/firmware")
        dt_migrate.gate_migrated_dt(gate_root)

        del bridge.props["qcom,skip-mem-protection"]
        with self.assertRaises(SystemExit):
            dt_migrate.gate_migrated_dt(gate_root)

        bridge.props["qcom,skip-mem-protection"] = None
        bridge.props["status"] = '"disabled"'
        with self.assertRaisesRegex(SystemExit, "not available"):
            dt_migrate.gate_migrated_dt(gate_root)

        del gate_root.get("/firmware").children["qtee_shmbridge"]
        with self.assertRaises(SystemExit):
            dt_migrate.gate_migrated_dt(gate_root)

    def test_dwc3_otg_injects_and_gates_usb_role_switch(self):
        root = dt_migrate.parse_dts(
            """
            /dts-v1/;
            / {
                reserved-memory {
                    linux,cma {
                        phandle = <0x05>;
                    };
                };
                soc {
                    qcom,gcc@100000 {
                        compatible = "qcom,gcc-kona";
                        phandle = <0x16>;
                    };
                    qcom,rpmhcc@18200000 {
                        compatible = "qcom,rpmhcc-kona";
                        phandle = <0x15>;
                    };
                    ssusb@a600000 {
                        compatible = "qcom,dwc-usb3-msm";
                        dwc3@a600000 {
                            compatible = "snps,dwc3";
                            dr_mode = "drd";
                        };
                    };
                };
            };
            """
        )
        dt_migrate.migrate_tree(root, dt_migrate.PhandleAllocator(set()), {})
        ssusb = root.get("/soc/ssusb@a600000")
        dwc3 = root.get("/soc/ssusb@a600000/dwc3@a600000")
        self.assertIsNotNone(dwc3)
        self.assertEqual(dwc3.props.get("dr_mode"), '"otg"')
        self.assertIn("usb-role-switch", dwc3.props)

        gate_root = dt_migrate.parse_dts(_build_minimal_dts())
        gate_root.get("/soc").children[ssusb.name] = ssusb
        dt_migrate.gate_migrated_dt(gate_root)

        del dwc3.props["usb-role-switch"]
        with self.assertRaisesRegex(SystemExit, "usb-role-switch"):
            dt_migrate.gate_migrated_dt(gate_root)


if __name__ == "__main__":
    unittest.main()
