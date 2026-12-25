// SPDX-License-Identifier: GPL-2.0-only
/*
 * sm8250_reboot_mode - restore Qualcomm warm-reset reason signalling on
 * SM8250 (Kona) Linux 5.15 GKI ports.
 *
 * The stock 4.19 msm-poweroff driver wrote the Android restart reason both to
 * IMEM (0x146bf65c) and to the PMIC PON SOFT_RB_SPARE register before reset.
 * The 5.15 port has no msm-poweroff/qpnp-power-on symbol chain available to a
 * loadable module, so this driver reproduces the two writes directly:
 *
 *   - IMEM restart_reason magic (ABL reads it on a warm reset)
 *   - PM8150 PON SOFT_RB_SPARE reason (survives a hard PMIC reset)
 *
 * It hooks the reboot notifier only; poweroff and non-restart events are left
 * untouched.  Normal restarts get the stock "normal" reason so a stale
 * bootloader/recovery cookie cannot leak into the next boot.
 */

#include <linux/delay.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>
#include <linux/reboot.h>
#include <linux/regmap.h>
#include <linux/string.h>

#define SM8250_IMEM_COMPAT		"qcom,msm-imem-restart_reason"
#define SM8250_PON_COMPAT		"qcom,qpnp-power-on"

#define SM8250_PON_PERPH_SUBTYPE	0x05
#define SM8250_PON_PS_HOLD_RST_CTL	0x5a
#define SM8250_PON_PS_HOLD_RST_CTL2	0x5b
#define SM8250_PON_SOFT_RB_SPARE	0x8f

#define SM8250_PON_RESET_EN		BIT(7)
#define SM8250_PON_POWER_OFF_MASK	0x0f
#define SM8250_PON_POFF_WARM_RESET	0x01

/* PON peripheral subtypes, from include/linux/input/qpnp-power-on.h */
#define SM8250_PON_GEN1_PRIMARY		0x01
#define SM8250_PON_GEN1_SECONDARY	0x02
#define SM8250_PON_1REG			0x03

/* IMEM restart_reason magics, identical to 4.19 msm-poweroff.c */
#define SM8250_MAGIC_NORMAL		0x77665501
#define SM8250_MAGIC_BOOTLOADER		0x77665500
#define SM8250_MAGIC_RECOVERY		0x77665502
#define SM8250_MAGIC_RTC		0x77665503
#define SM8250_MAGIC_DMVERITY_CORRUPTED	0x77665508
#define SM8250_MAGIC_DMVERITY_ENFORCE	0x77665509
#define SM8250_MAGIC_KEYS_CLEAR		0x7766550a
#define SM8250_MAGIC_OEM_PREFIX		0x6f656d00

/* PON restart reasons, identical to the 4.19/5.15 headers */
#define SM8250_REASON_RECOVERY		0x01
#define SM8250_REASON_BOOTLOADER	0x02
#define SM8250_REASON_RTC		0x03
#define SM8250_REASON_DMVERITY_CORRUPTED	0x04
#define SM8250_REASON_DMVERITY_ENFORCE	0x05
#define SM8250_REASON_KEYS_CLEAR	0x06
#define SM8250_REASON_NORMAL		0x3e

static void __iomem *sm8250_imem;
static struct regmap *sm8250_pon_regmap;
static u32 sm8250_pon_base;
static DEFINE_MUTEX(sm8250_pon_lock);
static struct notifier_block sm8250_reboot_nb;

static int sm8250_pon_probe(bool quiet);

static void sm8250_write_imem(u32 magic)
{
	if (!sm8250_imem)
		return;

	wmb();
	__raw_writel(magic, sm8250_imem);
	wmb();
}

static int sm8250_pon_shift(void)
{
	unsigned int subtype = 0;

	if (!sm8250_pon_regmap)
		return 1;
	if (regmap_read(sm8250_pon_regmap,
			sm8250_pon_base + SM8250_PON_PERPH_SUBTYPE, &subtype))
		return 1;

	if (subtype == SM8250_PON_GEN1_PRIMARY ||
	    subtype == SM8250_PON_GEN1_SECONDARY ||
	    subtype == SM8250_PON_1REG)
		return 2;
	return 1;	/* PM8150 is a GEN2 PON: reason in bits 7:1 */
}

static void sm8250_write_pon(u8 reason)
{
	int shift, rc;

	if (!sm8250_pon_regmap && sm8250_pon_probe(false))
		return;

	shift = sm8250_pon_shift();
	rc = regmap_update_bits_base(sm8250_pon_regmap,
				     sm8250_pon_base + SM8250_PON_SOFT_RB_SPARE,
				     GENMASK(7, shift),
				     (unsigned int)reason << shift,
				     NULL, false, false);
	if (rc)
		pr_err("sm8250_reboot_mode: PON spare write failed: %d\n", rc);
}

static void sm8250_set_pon_warm_reset(void)
{
	int rc;

	if (!sm8250_pon_regmap && sm8250_pon_probe(false))
		return;

	/* Mirror qpnp_pon_reset_config() PS_HOLD warm-reset sequence */
	rc = regmap_update_bits_base(sm8250_pon_regmap,
				     sm8250_pon_base + SM8250_PON_PS_HOLD_RST_CTL2,
				     SM8250_PON_RESET_EN, 0, NULL, false, false);
	if (rc)
		goto err;

	udelay(500);

	rc = regmap_update_bits_base(sm8250_pon_regmap,
				     sm8250_pon_base + SM8250_PON_PS_HOLD_RST_CTL,
				     SM8250_PON_POWER_OFF_MASK,
				     SM8250_PON_POFF_WARM_RESET,
				     NULL, false, false);
	if (rc)
		goto err;

	rc = regmap_update_bits_base(sm8250_pon_regmap,
				     sm8250_pon_base + SM8250_PON_PS_HOLD_RST_CTL2,
				     SM8250_PON_RESET_EN, SM8250_PON_RESET_EN,
				     NULL, false, false);
	if (rc)
		goto err;

	return;
err:
	pr_err("sm8250_reboot_mode: PON warm-reset config failed: %d\n", rc);
}

static void sm8250_apply(const char *mode, u32 magic, u8 reason, bool set_pon,
			 bool warm_reset)
{
	sm8250_write_imem(magic);
	if (set_pon)
		sm8250_write_pon(reason);
	if (warm_reset) {
		reboot_mode = REBOOT_WARM;
		sm8250_set_pon_warm_reset();
	}
	pr_info("sm8250_reboot_mode: %s -> imem 0x%08x%s%s\n",
		mode, magic,
		(set_pon && sm8250_pon_regmap) ? " + pon" : "",
		warm_reset ? " + warm" : "");
}

static int sm8250_reboot_notify(struct notifier_block *nb, unsigned long event,
				void *data)
{
	const char *cmd = data;

	if (event != SYS_RESTART)
		return NOTIFY_DONE;

	if (cmd && !strncmp(cmd, "bootloader", 10))
		sm8250_apply("bootloader", SM8250_MAGIC_BOOTLOADER,
			     SM8250_REASON_BOOTLOADER, true, true);
	else if (cmd && !strncmp(cmd, "recovery", 8))
		sm8250_apply("recovery", SM8250_MAGIC_RECOVERY,
			     SM8250_REASON_RECOVERY, true, true);
	else if (cmd && !strcmp(cmd, "rtc"))
		sm8250_apply("rtc", SM8250_MAGIC_RTC,
			     SM8250_REASON_RTC, true, true);
	else if (cmd && !strcmp(cmd, "dm-verity device corrupted"))
		sm8250_apply("dm-verity corrupted",
			     SM8250_MAGIC_DMVERITY_CORRUPTED,
			     SM8250_REASON_DMVERITY_CORRUPTED, true, true);
	else if (cmd && !strcmp(cmd, "dm-verity enforcing"))
		sm8250_apply("dm-verity enforcing",
			     SM8250_MAGIC_DMVERITY_ENFORCE,
			     SM8250_REASON_DMVERITY_ENFORCE, true, true);
	else if (cmd && !strcmp(cmd, "keys clear"))
		sm8250_apply("keys clear", SM8250_MAGIC_KEYS_CLEAR,
			     SM8250_REASON_KEYS_CLEAR, true, true);
	else if (cmd && !strncmp(cmd, "oem-", 4)) {
		unsigned long code;

		if (!kstrtoul(cmd + 4, 16, &code))
			sm8250_apply("oem", SM8250_MAGIC_OEM_PREFIX |
				     (code & 0xff), 0, false, true);
	} else if (cmd && !strncmp(cmd, "edl", 3)) {
		/*
		 * The stock kernel used the emergency-download cookie and an
		 * SCM call here, not restart_reason.  Leave EDL to its own
		 * mechanism rather than arming a normal-boot cookie.
		 */
		pr_info("sm8250_reboot_mode: edl left untouched\n");
	} else {
		sm8250_apply(cmd && cmd[0] ? cmd : "(none)",
			     SM8250_MAGIC_NORMAL, SM8250_REASON_NORMAL,
			     true, false);
	}

	return NOTIFY_DONE;
}

static int sm8250_arm_set(const char *val, const struct kernel_param *kp)
{
	if (!strcmp(val, "bootloader"))
		sm8250_apply("arm bootloader", SM8250_MAGIC_BOOTLOADER,
			     SM8250_REASON_BOOTLOADER, true, false);
	else if (!strcmp(val, "recovery"))
		sm8250_apply("arm recovery", SM8250_MAGIC_RECOVERY,
			     SM8250_REASON_RECOVERY, true, false);
	else if (!strcmp(val, "normal"))
		sm8250_apply("arm normal", SM8250_MAGIC_NORMAL,
			     SM8250_REASON_NORMAL, true, false);
	else
		return -EINVAL;

	return 0;
}

static int sm8250_status_get(char *buffer, const struct kernel_param *kp)
{
	u32 imem = sm8250_imem ? __raw_readl(sm8250_imem) : 0;
	unsigned int pon = 0;

	if (!sm8250_pon_regmap)
		sm8250_pon_probe(true);
	if (sm8250_pon_regmap)
		regmap_read(sm8250_pon_regmap,
			    sm8250_pon_base + SM8250_PON_SOFT_RB_SPARE, &pon);

	return scnprintf(buffer, PAGE_SIZE,
			 "imem=0x%08x pon_spare=0x%02x pon_bound=%d\n",
			 imem, pon, sm8250_pon_regmap ? 1 : 0);
}

static const struct kernel_param_ops sm8250_arm_ops = {
	.set = sm8250_arm_set,
};

static const struct kernel_param_ops sm8250_status_ops = {
	.get = sm8250_status_get,
};

module_param_cb(arm, &sm8250_arm_ops, NULL, 0200);
MODULE_PARM_DESC(arm, "Arm a restart reason (bootloader|recovery|normal) without rebooting");

module_param_cb(status, &sm8250_status_ops, NULL, 0444);
MODULE_PARM_DESC(status, "Read back IMEM restart reason and PON spare");

static int sm8250_pon_probe(bool quiet)
{
	struct device_node *np;
	struct platform_device *pdev;
	struct regmap *regmap;
	const __be32 *addr;
	u32 base = 0;

	mutex_lock(&sm8250_pon_lock);
	if (sm8250_pon_regmap) {
		mutex_unlock(&sm8250_pon_lock);
		return 0;
	}

	np = of_find_compatible_node(NULL, NULL, SM8250_PON_COMPAT);
	while (np) {
		struct device_node *next;

		if (of_property_read_bool(np, "qcom,system-reset"))
			break;

		next = of_find_compatible_node(np, NULL, SM8250_PON_COMPAT);
		of_node_put(np);
		np = next;
	}

	if (!np) {
		mutex_unlock(&sm8250_pon_lock);
		if (!quiet)
			pr_warn("sm8250_reboot_mode: no system-reset PON node\n");
		return -ENODEV;
	}

	addr = of_get_address(np, 0, NULL, NULL);
	if (addr)
		base = be32_to_cpu(*addr);

	pdev = of_find_device_by_node(np);
	of_node_put(np);
	if (!pdev) {
		mutex_unlock(&sm8250_pon_lock);
		if (!quiet)
			pr_warn("sm8250_reboot_mode: PON platform device missing\n");
		return -EPROBE_DEFER;
	}

	regmap = dev_get_regmap(pdev->dev.parent, NULL);
	put_device(&pdev->dev);
	if (!regmap) {
		mutex_unlock(&sm8250_pon_lock);
		if (!quiet)
			pr_warn("sm8250_reboot_mode: PON parent regmap missing\n");
		return -EPROBE_DEFER;
	}

	sm8250_pon_base = base;
	sm8250_pon_regmap = regmap;
	mutex_unlock(&sm8250_pon_lock);

	pr_info("sm8250_reboot_mode: PON base 0x%x shift %d\n",
		sm8250_pon_base, sm8250_pon_shift());
	return 0;
}

static int __init sm8250_reboot_mode_init(void)
{
	struct device_node *np;
	int ret;

	np = of_find_compatible_node(NULL, NULL, SM8250_IMEM_COMPAT);
	if (np) {
		sm8250_imem = of_iomap(np, 0);
		of_node_put(np);
	}
	if (!sm8250_imem)
		pr_warn("sm8250_reboot_mode: IMEM restart reason not mapped\n");

	ret = sm8250_pon_probe(true);
	if (!sm8250_imem && ret && ret != -EPROBE_DEFER)
		return -ENODEV;

	sm8250_reboot_nb.notifier_call = sm8250_reboot_notify;
	sm8250_reboot_nb.priority = 255;
	ret = register_reboot_notifier(&sm8250_reboot_nb);
	if (ret) {
		if (sm8250_imem)
			iounmap(sm8250_imem);
		return ret;
	}

	pr_info("sm8250_reboot_mode: ready (imem %s, pon %s)\n",
		sm8250_imem ? "yes" : "no",
		sm8250_pon_regmap ? "yes" : "deferred");
	return 0;
}

static void __exit sm8250_reboot_mode_exit(void)
{
	unregister_reboot_notifier(&sm8250_reboot_nb);
	if (sm8250_imem)
		iounmap(sm8250_imem);
}

module_init(sm8250_reboot_mode_init);
module_exit(sm8250_reboot_mode_exit);

MODULE_DESCRIPTION("Qualcomm SM8250 restart-reason signalling for Linux 5.15");
MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("SM8250 Linux 5.15 bring-up");
