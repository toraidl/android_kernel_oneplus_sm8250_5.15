// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/of.h>
#include <linux/of_irq.h>
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/irqdesc.h>
#include <linux/jiffies.h>
#include <linux/pm.h>

static bool clear_pending = true;
module_param(clear_pending, bool, 0644);
MODULE_PARM_DESC(clear_pending,
	"Clear stale IRQCHIP_STATE_PENDING on BT HS-UART wakeup IRQ when suppressing wake (default=1)");

static bool disable_wake;
module_param(disable_wake, bool, 0644);
MODULE_PARM_DESC(disable_wake,
	"Unconditionally suppress BT HS-UART IRQ wake during s2idle (default=0)");

static bool storm_guard = true;
module_param(storm_guard, bool, 0644);
MODULE_PARM_DESC(storm_guard,
	"Suppress BT HS-UART IRQ wake temporarily only when an IRQ storm is detected (default=1)");

static unsigned int storm_window_ms = 5000;
module_param(storm_window_ms, uint, 0644);
MODULE_PARM_DESC(storm_window_ms,
	"Observation window in ms for BT HS-UART wakeup storm detection (default=5000)");

static unsigned int storm_threshold = 4;
module_param(storm_threshold, uint, 0644);
MODULE_PARM_DESC(storm_threshold,
	"BT HS-UART wakeup IRQ hits within storm_window_ms that trigger temporary suppression (default=4)");

static unsigned int storm_cooldown_ms = 60000;
module_param(storm_cooldown_ms, uint, 0644);
MODULE_PARM_DESC(storm_cooldown_ms,
	"Suppression cooldown duration in ms after a storm is detected (default=60000)");

static int bt_irq = -1;
module_param(bt_irq, int, 0444);
MODULE_PARM_DESC(bt_irq, "Auto-detected BT HS-UART wakeup IRQ number");

static unsigned long suspend_cnt;
module_param(suspend_cnt, ulong, 0444);
MODULE_PARM_DESC(suspend_cnt, "Number of suspend_late invocations");

static unsigned long wake_suppressed_cnt;
module_param(wake_suppressed_cnt, ulong, 0444);
MODULE_PARM_DESC(wake_suppressed_cnt, "Number of times irq_set_irq_wake(bt_irq, 0) succeeded");

static unsigned long wake_skipped_cnt;
module_param(wake_skipped_cnt, ulong, 0444);
MODULE_PARM_DESC(wake_skipped_cnt, "Number of times suspend_late skipped wake disable (IRQ wake not armed)");

static unsigned long storm_events_cnt;
module_param(storm_events_cnt, ulong, 0444);
MODULE_PARM_DESC(storm_events_cnt, "Number of BT HS-UART wakeup storms detected");

static bool wake_suppressed;
static bool irq_count_initialized;
static unsigned long last_irq_count;
static unsigned long burst_start_jiffies;
static unsigned long burst_hits;
static unsigned long cooldown_until_jiffies;
static struct platform_device *g_pdev;

static unsigned long read_bt_irq_count(int irq)
{
	struct irq_desc *desc = irq_to_desc(irq);
	unsigned long total = 0;
	int cpu;

	if (!desc)
		return 0;

	for_each_possible_cpu(cpu)
		total += irq_desc_kstat_cpu(desc, cpu);

	return total;
}

static bool update_storm_state(void)
{
	unsigned long now = jiffies;
	unsigned long cur_count = read_bt_irq_count(bt_irq);

	if (!irq_count_initialized) {
		last_irq_count = cur_count;
		irq_count_initialized = true;
		return false;
	}

	if (cur_count > last_irq_count) {
		unsigned long delta = cur_count - last_irq_count;

		if (!burst_hits ||
		    time_after(now, burst_start_jiffies + msecs_to_jiffies(storm_window_ms))) {
			burst_start_jiffies = now;
			burst_hits = delta;
		} else {
			burst_hits += delta;
		}

		if (storm_guard && storm_threshold && burst_hits >= storm_threshold) {
			cooldown_until_jiffies = now + msecs_to_jiffies(storm_cooldown_ms);
			storm_events_cnt++;
			burst_hits = 0;
			pr_warn_ratelimited(
				"sm8250_bt_wakeup_fix: IRQ %d storm detected, suppressing wake for %u ms\n",
				bt_irq, storm_cooldown_ms);
		}
	}

	last_irq_count = cur_count;

	if (!storm_guard || !cooldown_until_jiffies)
		return false;

	if (time_before(now, cooldown_until_jiffies))
		return true;

	cooldown_until_jiffies = 0;
	return false;
}

static int sm8250_bt_wakeup_suspend_late(struct device *dev)
{
	bool should_suppress;

	if (bt_irq <= 0)
		return 0;

	suspend_cnt++;
	should_suppress = update_storm_state() || disable_wake;

	if (!should_suppress)
		return 0;

	if (clear_pending)
		irq_set_irqchip_state(bt_irq, IRQCHIP_STATE_PENDING, false);

	if (!wake_suppressed) {
		struct irq_data *d = irq_get_irq_data(bt_irq);

		if (d && irqd_is_wakeup_set(d)) {
			int ret = irq_set_irq_wake(bt_irq, 0);

			if (ret == 0) {
				wake_suppressed = true;
				wake_suppressed_cnt++;
			}
		} else {
			wake_skipped_cnt++;
		}
	}

	return 0;
}

static int sm8250_bt_wakeup_resume_early(struct device *dev)
{
	if (bt_irq <= 0)
		return 0;

	if (wake_suppressed) {
		irq_set_irq_wake(bt_irq, 1);
		wake_suppressed = false;
	}

	return 0;
}

static const struct dev_pm_ops sm8250_bt_wakeup_pm_ops = {
	.suspend_late = sm8250_bt_wakeup_suspend_late,
	.resume_early = sm8250_bt_wakeup_resume_early,
};

static struct platform_driver sm8250_bt_wakeup_driver = {
	.driver = {
		.name = "sm8250_bt_wakeup_fix",
		.pm = &sm8250_bt_wakeup_pm_ops,
	},
};

static int find_bt_uart_wakeup_irq(void)
{
	struct device_node *np = NULL;
	int irq = -ENODEV;

	while ((np = of_find_compatible_node(np, NULL, "qcom,msm-geni-serial-hs")) != NULL) {
		int candidate;

		if (!of_device_is_available(np))
			continue;

		candidate = of_irq_get(np, 1);
		if (candidate > 0) {
			pr_info("sm8250_bt_wakeup_fix: matched DT node %pOF -> wakeup_irq=%d\n",
				np, candidate);
			irq = candidate;
			of_node_put(np);
			break;
		}
	}

	return irq;
}

static int __init sm8250_bt_wakeup_fix_init(void)
{
	int ret;

	bt_irq = find_bt_uart_wakeup_irq();
	if (bt_irq <= 0) {
		pr_err("sm8250_bt_wakeup_fix: failed to find BT HS-UART wakeup IRQ (%d)\n", bt_irq);
		return bt_irq < 0 ? bt_irq : -ENODEV;
	}

	ret = platform_driver_register(&sm8250_bt_wakeup_driver);
	if (ret)
		return ret;

	g_pdev = platform_device_register_simple("sm8250_bt_wakeup_fix", -1, NULL, 0);
	if (IS_ERR(g_pdev)) {
		ret = PTR_ERR(g_pdev);
		g_pdev = NULL;
		platform_driver_unregister(&sm8250_bt_wakeup_driver);
		return ret;
	}

	pr_info("sm8250_bt_wakeup_fix: active on IRQ %d (suspend_late, clear_pending=%d, disable_wake=%d, storm_guard=%d)\n",
		bt_irq, clear_pending, disable_wake, storm_guard);
	return 0;
}

static void __exit sm8250_bt_wakeup_fix_exit(void)
{
	if (wake_suppressed && bt_irq > 0) {
		irq_set_irq_wake(bt_irq, 1);
		wake_suppressed = false;
	}
	if (g_pdev) {
		platform_device_unregister(g_pdev);
		g_pdev = NULL;
	}
	platform_driver_unregister(&sm8250_bt_wakeup_driver);
	pr_info("sm8250_bt_wakeup_fix: unloaded (suspend_cnt=%lu, wake_suppressed_cnt=%lu, wake_skipped_cnt=%lu)\n",
		suspend_cnt, wake_suppressed_cnt, wake_skipped_cnt);
}

module_init(sm8250_bt_wakeup_fix_init);
module_exit(sm8250_bt_wakeup_fix_exit);
MODULE_LICENSE("GPL v2");
MODULE_DESCRIPTION("SM8250 universal BT HS-UART hs_uart_wakeup s2idle storm fix");
