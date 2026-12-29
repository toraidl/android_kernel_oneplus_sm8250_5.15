// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018-2020 Oplus. All rights reserved.
 * Description: hung task enhance monitor for SM8250 5.15
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/cred.h>
#include <linux/module.h>
#include <linux/nmi.h>
#include <linux/utsname.h>
#include <linux/workqueue.h>
#include <linux/atomic.h>
#include <linux/sched/debug.h>
#include <linux/sched/sysctl.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/version.h>
#include <linux/string.h>
#include <linux/printk.h>
#include <linux/time.h>

#include "hung_task_enhance.h"
#include "oplus_signal.h"
#include <trace/hooks/hung_task.h>

#if IS_ENABLED(CONFIG_OPLUS_FEATURE_THEIA)
#include "theia_send_event.h"
#endif

#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
#include "oplus_bsp_dfr_ubt.h"
#endif

#define GET_STATE(t) ((t)->__state)

static bool allow_panic;
module_param(allow_panic, bool, 0644);
MODULE_PARM_DESC(allow_panic, "Allow hung_task_enhance BUG()/panic() (default N)");

static bool allow_kill;
module_param(allow_kill, bool, 0644);
MODULE_PARM_DESC(allow_kill, "Allow DeathHealer SIGKILL on hung key processes (default N)");

#if IS_ENABLED(CONFIG_OPLUS_FEATURE_DEATH_HEALER)
#define HUNG_TASK_KILL_LEN	128
char __read_mostly sysctl_hung_task_kill[HUNG_TASK_KILL_LEN];
#define TWICE_DEATH_PERIOD	300000000000ULL /* 300s */
#define MAX_DEATH_COUNT		3
#define MAX_DEATH_COUNT_FOR_AGING 2
#define DISP_TASK_COMM_LEN_MASK 10
#define MAX_IO_WAIT_HUNG	5

int __read_mostly sysctl_hung_task_maxiowait_count = MAX_IO_WAIT_HUNG;
static int io_wait_count;
#endif

#if IS_ENABLED(CONFIG_OPLUS_FEATURE_HUNGTASK_GAIA)
#define CREATE_TRACE_POINTS
#include "hungtask_trace.h"
#define THEIA_KEY_PROCESS_HUNG_APPID 20120
#define THEIA_LOG_TAG "CriticalLog"
#define THEIA_EVENT_ID "Theia"
#define THEIA_LOG_TYPE_INIT_HUNG "init_hung"

static long get_timestamp_ms(void)
{
	struct timespec64 now;

	ktime_get_real_ts64(&now);
	return timespec64_to_ns(&now) / NSEC_PER_MSEC;
}
#endif

#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
/* Defer userspace backtrace out of rcu_read_lock() held by hung_task hook. */
struct ubt_dump_req {
	struct work_struct work;
	struct task_struct *task;
	atomic_t busy;
};

static struct ubt_dump_req g_ubt_req;

static void hung_ubt_work_fn(struct work_struct *work)
{
	struct task_struct *t = g_ubt_req.task;

	if (t) {
		dump_userspace_bt(t);
		put_task_struct(t);
		g_ubt_req.task = NULL;
	}
	atomic_set(&g_ubt_req.busy, 0);
}

static void schedule_hung_ubt_dump(struct task_struct *t)
{
	if (!t || atomic_cmpxchg(&g_ubt_req.busy, 0, 1) != 0)
		return;

	get_task_struct(t);
	g_ubt_req.task = t;
	queue_work(system_freezable_wq, &g_ubt_req.work);
}
#endif

/* key process: zygote, system_server, surfaceflinger, init, watchdog */
static bool is_userspace_key_process(struct task_struct *t)
{
	const struct cred *tcred = __task_cred(t);

	if (!strcmp(t->comm, "main") && tcred->uid.val == 0 &&
	    t->parent && !strcmp(t->parent->comm, "init"))
		return true;
	if (!strncmp(t->comm, "system_server", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "surfaceflinger", TASK_COMM_LEN))
		return true;
	if (!strncmp(t->comm, "Binder:", 7) &&
	    t->group_leader && t->group_leader->pid == t->pid &&
	    tcred->uid.val == 1000 &&
	    t->parent && !strcmp(t->parent->comm, "main"))
		return true;
	if (!strcmp(t->comm, "init") && tcred->uid.val == 0 && t->pid == 1)
		return true;
	if (!strcmp(t->comm, "init") && tcred->uid.val == 0 &&
	    t->parent && !strcmp(t->parent->comm, "init") && t->parent->pid == 1)
		return true;
	if (!strcmp(t->comm, "watchdog") &&
	    t->group_leader && !strcmp(t->group_leader->comm, "system_server"))
		return true;
	return false;
}

static bool is_ignore_process(struct task_struct *t)
{
	if (!strncmp(t->comm, "mdss_dsi_event", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "msm-core:sampli", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "mdss_fb0", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "mdss_fb_ffl0", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "hdcp_2x", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "dp_hdcp2p2", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "opmonitor_boot", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "panic_flush", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "fb_flush", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "crtc_commit", DISP_TASK_COMM_LEN_MASK) ||
	    !strncmp(t->comm, "crtc_event", DISP_TASK_COMM_LEN_MASK))
		return true;
	return false;
}

static int __read_mostly sysctl_hung_task_warnings = 10;
static unsigned int __read_mostly sysctl_hung_task_panic;

static void oplus_check_hung_task(struct task_struct *t, unsigned long timeout, bool *need_check)
{
	unsigned long switch_count = t->nvcsw + t->nivcsw;
#if IS_ENABLED(CONFIG_OPLUS_FEATURE_DEATH_HEALER)
	static unsigned long long last_death_time;
	unsigned long long cur_death_time;
	static int death_count;
	unsigned int local_iowait = 0;
#endif
#if IS_ENABLED(CONFIG_OPLUS_FEATURE_THEIA)
	char extra_info[64];
#endif
#if IS_ENABLED(CONFIG_OPLUS_FEATURE_HUNGTASK_GAIA)
	char init_hung_info[128];
#endif

	if (is_ignore_process(t))
		return;

	if (unlikely(t->flags & (PF_FROZEN | PF_FREEZER_SKIP))) {
#if IS_ENABLED(CONFIG_OPLUS_FEATURE_DEATH_HEALER)
		if (is_userspace_key_process(t)) {
			if (t->flags & PF_FROZEN)
				return;
		} else
#endif
			return;
	}

	if (unlikely(!switch_count))
		return;

	if (switch_count != t->last_switch_count) {
		t->last_switch_count = switch_count;
		t->last_switch_time = jiffies;
		return;
	}

	if (time_is_after_jiffies(t->last_switch_time + timeout * HZ))
		return;

#if IS_ENABLED(CONFIG_OPLUS_FEATURE_DEATH_HEALER)
	if (t->in_iowait) {
		pr_err("DeathHealer task %s:%d io wait too long time\n", t->comm, t->pid);
		if (t->mm && t == t->group_leader) {
			io_wait_count++;
			local_iowait = 1;
#if IS_ENABLED(CONFIG_OPLUS_FEATURE_THEIA)
			scnprintf(extra_info, sizeof(extra_info),
				  "DeathHealer task %s:%d io wait too long", t->comm, t->pid);
			theia_send_event_atomic(THEIA_EVENT_HUNGTASK,
						THEIA_LOGINFO_KERNEL_LOG, extra_info);
#endif
		}
	}

	if (is_userspace_key_process(t)) {
		if (GET_STATE(t) == TASK_UNINTERRUPTIBLE)
			scnprintf(sysctl_hung_task_kill, HUNG_TASK_KILL_LEN,
				  "%s,uninterruptible for %lu seconds", t->comm, timeout);
		else if (GET_STATE(t) == TASK_STOPPED)
			scnprintf(sysctl_hung_task_kill, HUNG_TASK_KILL_LEN,
				  "%s,stopped for %lu seconds", t->comm, timeout);
		else if (GET_STATE(t) == TASK_TRACED)
			scnprintf(sysctl_hung_task_kill, HUNG_TASK_KILL_LEN,
				  "%s,traced for %lu seconds", t->comm, timeout);
		else
			scnprintf(sysctl_hung_task_kill, HUNG_TASK_KILL_LEN,
				  "%s,unknown hung for %lu seconds", t->comm, timeout);

		pr_err("DeathHealer: task %s:%d blocked for >%lu s in state %u. Count:%d\n",
		       t->comm, t->pid, timeout, GET_STATE(t), death_count + 1);

#if IS_ENABLED(CONFIG_OPLUS_FEATURE_HUNGTASK_GAIA)
		scnprintf(init_hung_info, sizeof(init_hung_info),
			  "DeathHealer: task %s:%d blocked >%lu s in state 0x%x. Count:%d.",
			  t->comm, t->pid, timeout, GET_STATE(t), death_count + 1);
		trace_init_hung(get_timestamp_ms(), THEIA_KEY_PROCESS_HUNG_APPID,
				THEIA_LOG_TAG, THEIA_EVENT_ID,
				THEIA_LOG_TYPE_INIT_HUNG, init_hung_info);
#endif
#if IS_ENABLED(CONFIG_OPLUS_FEATURE_THEIA)
		theia_send_event_atomic(THEIA_EVENT_HUNGTASK,
					THEIA_LOGINFO_KERNEL_LOG, init_hung_info);
#endif

#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
		schedule_hung_ubt_dump(t);
#endif
		sched_show_task(t);
		debug_show_held_locks(t);
		trigger_all_cpu_backtrace();

		death_count++;
		cur_death_time = local_clock();
		if (death_count >= MAX_DEATH_COUNT ||
		    (death_count >= MAX_DEATH_COUNT_FOR_AGING && get_eng_version() == AGING)) {
			if (cur_death_time - last_death_time < TWICE_DEATH_PERIOD) {
				pr_err("DeathHealer triggered %d times, last at %llu\n",
				       death_count, last_death_time);
				if (allow_panic)
					BUG();
				else
					pr_warn("allow_panic=0: suppressing DeathHealer BUG()\n");
			} else {
				death_count = 0;
				pr_info("DeathHealer reset death_count to 0\n");
			}
		}
		last_death_time = cur_death_time;

		if (get_eng_version() == AGING) {
			if (allow_panic)
				BUG();
			else
				pr_warn("allow_panic=0: suppressing AGING BUG()\n");
		}

		if (allow_kill) {
			t->flags |= PF_KILLING;
			send_sig_info(SIGKILL, SEND_SIG_PRIV, t);
			wake_up_process(t);
		} else {
			pr_warn("allow_kill=0: suppressing SIGKILL to %s:%d\n", t->comm, t->pid);
		}
	}
#endif

	if (sysctl_hung_task_panic && is_userspace_key_process(t)) {
		trigger_all_cpu_backtrace();
		if (allow_panic)
			panic("hung_task: blocked tasks");
		else
			pr_warn("allow_panic=0: suppressing panic for blocked task %s:%d\n",
				t->comm, t->pid);
	}

#if IS_ENABLED(CONFIG_OPLUS_FEATURE_DEATH_HEALER)
	if (sysctl_hung_task_warnings || local_iowait)
#else
	if (sysctl_hung_task_warnings)
#endif
	{
		if (sysctl_hung_task_warnings > 0)
			sysctl_hung_task_warnings--;
		pr_err("INFO: task %s:%d blocked for more than %lu seconds.\n",
		       t->comm, t->pid, timeout);
		sched_show_task(t);
	}
	touch_nmi_watchdog();
}

void io_check_hung_detection(void *ignore, struct task_struct *t,
			     unsigned long timeout, bool *need_check)
{
	if (!*need_check)
		return;
#if IS_ENABLED(CONFIG_OPLUS_FEATURE_DEATH_HEALER)
	if (GET_STATE(t) == TASK_UNINTERRUPTIBLE ||
	    GET_STATE(t) == TASK_STOPPED ||
	    GET_STATE(t) == TASK_TRACED)
		oplus_check_hung_task(t, timeout, need_check);
#endif
}
EXPORT_SYMBOL(io_check_hung_detection);

void io_block_panic(void *ignore, void *extra)
{
#if IS_ENABLED(CONFIG_OPLUS_FEATURE_DEATH_HEALER)
	if (io_wait_count >= sysctl_hung_task_maxiowait_count) {
		if (allow_panic)
			panic("hung_task:[%u]IO blocked too long time", io_wait_count);
		else
			pr_warn("allow_panic=0: suppressing IO-block panic (io_wait_count=%d)\n",
				io_wait_count);
	}
	io_wait_count = 0;
#endif
}
EXPORT_SYMBOL(io_block_panic);

static int __init hung_task_enhance_init(void)
{
	int ret;

#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
	INIT_WORK(&g_ubt_req.work, hung_ubt_work_fn);
	atomic_set(&g_ubt_req.busy, 0);
	g_ubt_req.task = NULL;
#endif

	ret = register_trace_android_vh_check_uninterruptible_tasks(
					io_check_hung_detection, NULL);
	if (ret)
		return ret;

	ret = register_trace_android_vh_check_uninterruptible_tasks_dn(
					io_block_panic, NULL);
	if (ret) {
		unregister_trace_android_vh_check_uninterruptible_tasks(
					io_check_hung_detection, NULL);
		return ret;
	}

#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
	dump_userspace_init("ubt,hung_task");
#endif
	pr_info("loaded (allow_panic=%d allow_kill=%d)\n", allow_panic, allow_kill);
	return 0;
}
late_initcall(hung_task_enhance_init);

static void __exit hung_task_enh_exit(void)
{
	unregister_trace_android_vh_check_uninterruptible_tasks(
					io_check_hung_detection, NULL);
	unregister_trace_android_vh_check_uninterruptible_tasks_dn(
					io_block_panic, NULL);
#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
	cancel_work_sync(&g_ubt_req.work);
	if (g_ubt_req.task) {
		put_task_struct(g_ubt_req.task);
		g_ubt_req.task = NULL;
	}
	dump_userspace_exit();
#endif
}
module_exit(hung_task_enh_exit);

MODULE_DESCRIPTION("OPLUS hung_task_enhance");
MODULE_LICENSE("GPL v2");
