// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2011, 2014-2016, 2018, 2020-2021, The Linux Foundation. All rights reserved.
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * SM8250 Linux 5.15 GKI port of MSM Show Resume IRQ.
 *
 * kona.dtsi does not define a separate qcom,show-resume-irqs node, so GICD is
 * resolved directly from the arm,gic-v3 DT node (reg index 0) with no
 * hardcoded physical address. Only read-only GICD_TYPER/ISENABLER/ISPENDR
 * accesses are performed, and output is gated by debug_mask (default 0).
 * Does not touch log_abnormal_wakeup_reason or interfere with
 * sm8250_pdc_wakeup (registers cpuidle_psci vendor hooks at INT_MAX priority).
 */

#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/cpuidle.h>
#include <linux/cpumask.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/irq.h>
#include <linux/irqchip/arm-gic-v3.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/spinlock.h>
#include <linux/syscore_ops.h>
#include <linux/tracepoint.h>
#include <trace/hooks/cpuidle_psci.h>

#define GICD_MIN_MAP_SIZE	0x1000
#define GICD_MAX_LINES		1024u

static void __iomem *base;
static resource_size_t gicd_size;
static int msm_show_resume_irq_mask;
module_param_named(debug_mask, msm_show_resume_irq_mask, int, 0664);
MODULE_PARM_DESC(debug_mask, "Enable pending GICv3 SPI logging on s2idle/suspend resume (default=0)");

static DEFINE_RAW_SPINLOCK(gic_lock);
static cpumask_t s2idle_cpus;
static bool enter_hook_registered;
static bool exit_hook_registered;
static bool syscore_registered;

static void msm_show_resume_irqs(void)
{
	unsigned int i;
	u32 enabled;
	u32 pending[32];
	u32 max_lines;
	u32 gic_line_nr;
	u32 typer;

	if (!READ_ONCE(msm_show_resume_irq_mask) || !base)
		return;

	max_lines = min_t(u32,
			  (gicd_size - GICD_ISPENDR) / sizeof(u32) * 32,
			  GICD_MAX_LINES);
	typer = readl_relaxed(base + GICD_TYPER);
	gic_line_nr = min_t(u32, GICD_TYPER_SPIS(typer), max_lines);

	for (i = 0; i * 32 < gic_line_nr; i++) {
		enabled = readl_relaxed(base + GICD_ISENABLER + i * 4);
		pending[i] = readl_relaxed(base + GICD_ISPENDR + i * 4);
		pending[i] &= enabled;
	}

	for (i = find_first_bit((unsigned long *)pending, gic_line_nr);
	     i < gic_line_nr;
	     i = find_next_bit((unsigned long *)pending, gic_line_nr, i + 1)) {
		if (i < 32)
			continue;

		pr_warn("%s: HWIRQ %u\n", __func__, i);
	}
}

static void gic_s2idle_enter(void *unused, struct cpuidle_device *dev,
			     bool s2idle)
{
	unsigned long flags;
	int cpu = smp_processor_id();

	if (!s2idle)
		return;

	raw_spin_lock_irqsave(&gic_lock, flags);
	cpumask_set_cpu(cpu, &s2idle_cpus);
	raw_spin_unlock_irqrestore(&gic_lock, flags);
}

static void gic_s2idle_exit(void *unused, struct cpuidle_device *dev,
			    bool s2idle)
{
	unsigned long flags;
	int cpu = smp_processor_id();
	bool dump = false;

	if (!s2idle)
		return;

	raw_spin_lock_irqsave(&gic_lock, flags);
	if (cpumask_subset(cpu_online_mask, &s2idle_cpus) &&
	    READ_ONCE(msm_show_resume_irq_mask))
		dump = true;
	cpumask_clear_cpu(cpu, &s2idle_cpus);
	raw_spin_unlock_irqrestore(&gic_lock, flags);

	if (dump)
		msm_show_resume_irqs();
}

static struct syscore_ops gic_syscore_ops = {
	.resume = msm_show_resume_irqs,
};

static int resolve_gicd_resource(struct resource *res_out)
{
	struct device_node *np;
	int ret;

	np = of_find_compatible_node(NULL, NULL, "arm,gic-v3");
	if (!np)
		return -ENODEV;

	ret = of_address_to_resource(np, 0, res_out);
	of_node_put(np);
	if (ret)
		return ret;

	if (resource_size(res_out) < GICD_MIN_MAP_SIZE)
		return -ENODEV;

	return 0;
}

static int __init msm_show_resume_irq_init(void)
{
	struct resource res;
	unsigned long flags;
	int ret;

	ret = resolve_gicd_resource(&res);
	if (ret) {
		pr_err("msm_show_resume_irq: arm,gic-v3 DT node unavailable (%d)\n",
		       ret);
		return ret;
	}

	base = ioremap(res.start, GICD_MIN_MAP_SIZE);
	if (!base)
		return -ENOMEM;
	gicd_size = GICD_MIN_MAP_SIZE;

	raw_spin_lock_irqsave(&gic_lock, flags);
	cpumask_clear(&s2idle_cpus);
	raw_spin_unlock_irqrestore(&gic_lock, flags);

	ret = register_trace_prio_android_vh_cpuidle_psci_exit(
		gic_s2idle_exit, NULL, INT_MAX);
	if (ret) {
		pr_err("msm_show_resume_irq: register psci_exit hook failed (%d)\n",
		       ret);
		goto err_unmap;
	}
	exit_hook_registered = true;

	ret = register_trace_prio_android_vh_cpuidle_psci_enter(
		gic_s2idle_enter, NULL, INT_MAX);
	if (ret) {
		pr_err("msm_show_resume_irq: register psci_enter hook failed (%d)\n",
		       ret);
		unregister_trace_android_vh_cpuidle_psci_exit(
			gic_s2idle_exit, NULL);
		exit_hook_registered = false;
		tracepoint_synchronize_unregister();
		goto err_unmap;
	}
	enter_hook_registered = true;

	register_syscore_ops(&gic_syscore_ops);
	syscore_registered = true;

	pr_info("msm_show_resume_irq: initialized (gicd=%pa debug_mask=%d)\n",
		&res.start, msm_show_resume_irq_mask);
	return 0;

err_unmap:
	iounmap(base);
	base = NULL;
	gicd_size = 0;
	return ret;
}
module_init(msm_show_resume_irq_init);

static void __exit msm_show_resume_irq_exit(void)
{
	WRITE_ONCE(msm_show_resume_irq_mask, 0);

	if (syscore_registered) {
		unregister_syscore_ops(&gic_syscore_ops);
		syscore_registered = false;
	}
	if (enter_hook_registered) {
		unregister_trace_android_vh_cpuidle_psci_enter(
			gic_s2idle_enter, NULL);
		enter_hook_registered = false;
	}
	if (exit_hook_registered) {
		unregister_trace_android_vh_cpuidle_psci_exit(
			gic_s2idle_exit, NULL);
		exit_hook_registered = false;
	}
	tracepoint_synchronize_unregister();

	if (base) {
		iounmap(base);
		base = NULL;
		gicd_size = 0;
	}
}
module_exit(msm_show_resume_irq_exit);

MODULE_DESCRIPTION("Qualcomm Technologies, Inc. MSM Show resume IRQ");
MODULE_LICENSE("GPL");
