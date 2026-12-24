// SPDX-License-Identifier: GPL-2.0-only
/*
 * Vendor adapter bridging Oplus scheduling modules (sched_assist, frame_boost)
 * into boot-stage sched-walt.ko via its optional runtime ops interface.
 *
 * Isolation properties:
 * - Only this module imports the new Phase 5B-1 symbols from sched-walt.ko.
 *   Rolling back boot.img to an older sched-walt.ko leaves sched_assist,
 *   frame_boost, and all other vendor modules unaffected.
 * - Feature mask defaults to 0 (all WALT-Oplus hooks inactive) so sub-stages
 *   5B-3..5B-7 can be enabled and A/B-tested independently via enable_mask.
 * - Permanent module (no module_exit): immutable ops table and FBG freq hook
 *   stay valid for the lifetime of the boot once published.
 */

#include <linux/atomic.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/sched/walt_oplus_ops.h>
#include <kernel/sched/sched.h>

#include <sa_common.h>
#include <sa_fair.h>
#include <sa_audio.h>
#include <frame_group.h>

static u32 init_enable_mask = WALT_OPLUS_FEAT_CFS_SELECT |
			      WALT_OPLUS_FEAT_RT_PREEMPT |
			      WALT_OPLUS_FEAT_FBG_FREQ;
static bool ops_registered;
static bool fbg_freq_hooked;
static bool halt_mask_ready;
static u32 adapter_abi_version = WALT_OPLUS_OPS_ABI_VERSION;

static atomic64_t fbg_req_walt_handled = ATOMIC64_INIT(0);
static atomic64_t fbg_req_fallback = ATOMIC64_INIT(0);

static bool walt_adapter_fbg_request_freq(struct rq *rq, unsigned int flags)
{
	unsigned int walt_flags = 0;

	if (unlikely(!rq)) {
		atomic64_inc(&fbg_req_fallback);
		return false;
	}

	/*
	 * Translate FBG flags explicitly; omit SCHED_CPUFREQ_IMS_FRAMEBOOST
	 * (bit 5 = 0x20) so it never collides with WALT_CPUFREQ_BOOST_UPDATE.
	 */
	if (flags & SCHED_CPUFREQ_DEF_FRAMEBOOST)
		walt_flags |= WALT_OPLUS_CPUFREQ_DEF_FRAMEBOOST;
	if (flags & SCHED_CPUFREQ_SF_FRAMEBOOST)
		walt_flags |= WALT_OPLUS_CPUFREQ_SF_FRAMEBOOST;
	if (flags & SCHED_CPUFREQ_EARLY_DET)
		walt_flags |= WALT_OPLUS_CPUFREQ_EARLY_DET;

	if (walt_fbg_request_freq(cpu_of(rq), walt_flags)) {
		atomic64_inc(&fbg_req_walt_handled);
		return true;
	}

	atomic64_inc(&fbg_req_fallback);
	return false;
}

static const struct walt_oplus_ops oplus_walt_ops = {
	/* 5B-3: SA CFS placement & WALT-internal migration filtering */
	.task_tpd_check = task_tpd_check,
	.task_tpd_mask = task_tpd_mask,
	.should_ux_task_skip_cpu = should_ux_task_skip_cpu,
	.should_ux_task_skip_eas = should_ux_task_skip_eas,
	.set_ux_task_to_prefer_cpu = set_ux_task_to_prefer_cpu,
	.test_task_ux = test_task_ux,

	/* 5B-4: SA RT avoidance, non-MVP wakeup preemption & audio wakeup */
	.adjust_rt_lowest_mask = adjust_rt_lowest_mask,
	.sa_skip_rt_sync = sa_skip_rt_sync,
	.check_preempt_wakeup = oplus_check_preempt_wakeup,
	.audio_set_wake_up_idle = oplus_sched_assist_audio_set_wake_up_idle,

	/* 5B-7: Experimental empty-MVP next-task replacement */
	.replace_next_task_fair = android_rvh_replace_next_task_fair_handler,

	/* 5B-3 / 5B-4: FBG placement & migration filtering */
	.fbg_set_prefer_cpu = set_frame_group_task_to_perfer_cpu,
	.fbg_need_up_migration = fbg_need_up_migration,
	.fbg_skip_migration = fbg_skip_migration,
	.fbg_rt_task_fits_capacity = fbg_rt_task_fits_capacity,
	.fbg_is_task = is_fbg_task,
	.fbg_enabled = frame_boost_enabled,

	/* 5B-6: FBG cpufreq policy util & game early-detection */
	.fbg_freq_policy_util = fbg_freq_policy_util,
	.fbg_game_ed = fbg_game_ed,
};

static int param_set_enable_mask(const char *val, const struct kernel_param *kp)
{
	u32 mask;
	int ret;

	ret = kstrtou32(val, 0, &mask);
	if (ret)
		return ret;

	if (mask & ~WALT_OPLUS_FEAT_MASK_ALL)
		return -EINVAL;

	if (!smp_load_acquire(&ops_registered)) {
		WRITE_ONCE(init_enable_mask, mask);
		return 0;
	}

	if ((mask & WALT_OPLUS_FEAT_FBG_FREQ) &&
	    !smp_load_acquire(&fbg_freq_hooked))
		return -ENODEV;

	return walt_set_oplus_feature_mask(mask);
}

static int param_get_enable_mask(char *buffer, const struct kernel_param *kp)
{
	u32 mask = smp_load_acquire(&ops_registered) ?
		walt_get_oplus_feature_mask() : READ_ONCE(init_enable_mask);

	return scnprintf(buffer, PAGE_SIZE, "0x%x\n", mask);
}

static const struct kernel_param_ops enable_mask_param_ops = {
	.set = param_set_enable_mask,
	.get = param_get_enable_mask,
};
module_param_cb(enable_mask, &enable_mask_param_ops, NULL, 0644);
MODULE_PARM_DESC(enable_mask,
	"WALT-Oplus feature bitmask (default 0x7; BIT0=CFS_SELECT BIT1=RT_PREEMPT BIT2=FBG_FREQ BIT3=REPLACE_NEXT)");

static int param_get_stats(char *buffer, const struct kernel_param *kp)
{
	return scnprintf(buffer, PAGE_SIZE, "walt_handled=%lld fallback=%lld\n",
			 atomic64_read(&fbg_req_walt_handled),
			 atomic64_read(&fbg_req_fallback));
}

static const struct kernel_param_ops stats_param_ops = {
	.get = param_get_stats,
};
module_param_cb(stats, &stats_param_ops, NULL, 0444);
MODULE_PARM_DESC(stats, "FBG cpufreq request routing counters (WALT handled vs fallback)");

module_param_named(abi_version, adapter_abi_version, uint, 0444);
module_param_named(registered, ops_registered, bool, 0444);
module_param_named(fbg_freq_hooked, fbg_freq_hooked, bool, 0444);
module_param_named(halt_mask_ready, halt_mask_ready, bool, 0444);

static int __init oplus_walt_adapter_init(void)
{
	u32 mask = READ_ONCE(init_enable_mask);
	int ret;

	if (mask & ~WALT_OPLUS_FEAT_MASK_ALL)
		return -EINVAL;

	halt_mask_ready = (walt_get_cpu_halt_mask() != NULL);

	ret = walt_register_oplus_ops(WALT_OPLUS_OPS_ABI_VERSION, &oplus_walt_ops);
	if (ret) {
		pr_err("oplus_bsp_walt_adapter: walt_register_oplus_ops failed (%d)\n", ret);
		return ret;
	}

	/*
	 * sched-walt.ko now holds a permanent reference to oplus_walt_ops.
	 * Stay resident even if optional hook wiring below encounters an error.
	 */
	smp_store_release(&ops_registered, true);

	ret = fbg_add_request_freq_hook(walt_adapter_fbg_request_freq);
	if (ret) {
		pr_warn("oplus_bsp_walt_adapter: fbg_add_request_freq_hook failed (%d); FBG freq disabled\n",
			ret);
		mask &= ~WALT_OPLUS_FEAT_FBG_FREQ;
	} else {
		smp_store_release(&fbg_freq_hooked, true);
	}

	if (mask) {
		ret = walt_set_oplus_feature_mask(mask);
		if (ret)
			pr_warn("oplus_bsp_walt_adapter: initial enable_mask 0x%x failed (%d)\n",
				mask, ret);
	}

	pr_info("oplus_bsp_walt_adapter: registered (abi=%u, fbg_hook=%d, halt_mask=%d, enable_mask=0x%x)\n",
		WALT_OPLUS_OPS_ABI_VERSION, fbg_freq_hooked, halt_mask_ready,
		walt_get_oplus_feature_mask());
	return 0;
}

/* No module_exit: WALT ops table and FBG freq callback remain live permanently. */
module_init(oplus_walt_adapter_init);

MODULE_DESCRIPTION("Oplus WALT Runtime Adapter");
MODULE_LICENSE("GPL v2");
