// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2021, The Linux Foundation. All rights reserved.
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * SM8250 Linux 5.15 GKI port of QCOM Hung Task Enhancement.
 *
 * Safety defaults:
 *  - global_detect_mode defaults to HUNG_TASK_MODE_BLOCKLIST (1) so normal
 *    khungtaskd checking remains active for all tasks unless explicitly
 *    blocklisted or switched to allowlist mode via sysctl.
 *  - max_iowait_timeout_cnt defaults to 0 so prolonged IO wait never triggers
 *    a kernel panic unless explicitly opted in via sysctl.
 */

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/walt.h>
#include <linux/sysctl.h>
#include <linux/tracepoint.h>

#include <trace/hooks/hung_task.h>

#define DEFAULT_MAX_IOWAIT_TASK 5

enum {
	TASK_DEFAULT = 0,
	TASK_IN_ALLOWLIST,
	TASK_IN_BLOCKLIST,
};

enum {
	HUNG_TASK_MODE_ALLOWLIST = 0,
	HUNG_TASK_MODE_BLOCKLIST,
};

/**
 * struct hung_task_enh_data
 * @read_pid: PID of the process that will be read
 * @global_detect_mode: Global detect mode switch (0-Allowlist / 1-Blocklist)
 * @curr_iowait_task_cnt: Number of iowait processes in one scan cycle
 * @max_iowait_task_cnt: Threshold of iowait processes per scan cycle
 * @curr_iowait_timeout_cnt: Consecutive cycles meeting the iowait threshold
 * @max_iowait_timeout_cnt: Cycles before panic (0 disables panic)
 * @ctl_table_hdr: hung_task_enh sysctl table header
 */
struct hung_task_enh_data {
	int read_pid;
	int global_detect_mode;
	int curr_iowait_task_cnt;
	int max_iowait_task_cnt;
	int curr_iowait_timeout_cnt;
	int max_iowait_timeout_cnt;
	struct ctl_table_header *ctl_table_hdr;
};

static struct hung_task_enh_data hung_task_enh = {
	.global_detect_mode = HUNG_TASK_MODE_BLOCKLIST,
	.max_iowait_task_cnt = DEFAULT_MAX_IOWAIT_TASK,
	.max_iowait_timeout_cnt = 0,
};

static void qcom_before_check_tasks(void *ignore, struct task_struct *t,
				    unsigned long timeout, bool *need_check)
{
	struct walt_task_struct *wts =
		(struct walt_task_struct *)t->android_vendor_data1;
	int mode = READ_ONCE(hung_task_enh.global_detect_mode);
	unsigned int state;

	if ((mode == HUNG_TASK_MODE_ALLOWLIST &&
	     wts->hung_detect_status != TASK_IN_ALLOWLIST) ||
	    (mode == HUNG_TASK_MODE_BLOCKLIST &&
	     wts->hung_detect_status == TASK_IN_BLOCKLIST)) {
		*need_check = false;
		return;
	}

	*need_check = true;

	state = READ_ONCE(t->__state);
	if (unlikely(t->in_iowait) &&
	    (state == TASK_UNINTERRUPTIBLE || state == TASK_STOPPED ||
	     state == TASK_TRACED) &&
	    t->last_switch_time != 0 &&
	    time_is_before_jiffies(t->last_switch_time + timeout * HZ) &&
	    t->mm != NULL && t == t->group_leader)
		hung_task_enh.curr_iowait_task_cnt++;
}

static void qcom_check_tasks_done(void *ignore, void *extra)
{
	int max_timeout = READ_ONCE(hung_task_enh.max_iowait_timeout_cnt);
	int max_tasks = READ_ONCE(hung_task_enh.max_iowait_task_cnt);

	if (hung_task_enh.curr_iowait_task_cnt >= max_tasks)
		hung_task_enh.curr_iowait_timeout_cnt++;
	else
		hung_task_enh.curr_iowait_timeout_cnt = 0;

	if (max_timeout != 0 &&
	    hung_task_enh.curr_iowait_timeout_cnt >= max_timeout)
		panic("Detect IO wait too long time for multiple tasks!\n");

	hung_task_enh.curr_iowait_task_cnt = 0;
}

static DEFINE_MUTEX(readpid_mutex);

static int read_pid_handler(struct ctl_table *table, int write,
			    void __user *buffer, size_t *lenp, loff_t *ppos)
{
	int ret;

	mutex_lock(&readpid_mutex);
	ret = proc_dointvec_minmax(table, write, buffer, lenp, ppos);
	mutex_unlock(&readpid_mutex);

	return ret;
}

static int hung_task_handler(struct ctl_table *table, int write,
			     void __user *buffer, size_t *lenp, loff_t *ppos)
{
	int ret;
	struct task_struct *task;
	struct walt_task_struct *wts;
	int pid_and_val[2] = { -1, -1 };
	struct ctl_table tmp = {
		.data	= &pid_and_val,
		.maxlen	= sizeof(pid_and_val),
		.mode	= table->mode,
	};

	mutex_lock(&readpid_mutex);

	if (!write) {
		task = get_pid_task(find_vpid(hung_task_enh.read_pid),
				    PIDTYPE_PID);
		if (!task) {
			ret = -ENOENT;
			goto unlock_mutex;
		}
		wts = (struct walt_task_struct *)task->android_vendor_data1;
		pid_and_val[0] = hung_task_enh.read_pid;
		pid_and_val[1] = wts->hung_detect_status;
		ret = proc_dointvec(&tmp, write, buffer, lenp, ppos);
		goto put_task;
	}

	ret = proc_dointvec(&tmp, write, buffer, lenp, ppos);
	if (ret)
		goto unlock_mutex;

	if (pid_and_val[0] <= 0 || pid_and_val[1] < 0 || pid_and_val[1] > 1) {
		ret = -EINVAL;
		goto unlock_mutex;
	}

	task = get_pid_task(find_vpid(pid_and_val[0]), PIDTYPE_PID);
	if (!task) {
		ret = -ENOENT;
		goto unlock_mutex;
	}

	wts = (struct walt_task_struct *)task->android_vendor_data1;
	if (pid_and_val[1] == 1) {
		if (READ_ONCE(hung_task_enh.global_detect_mode) ==
		    HUNG_TASK_MODE_ALLOWLIST)
			wts->hung_detect_status = TASK_IN_ALLOWLIST;
		else
			wts->hung_detect_status = TASK_IN_BLOCKLIST;
	} else {
		wts->hung_detect_status = TASK_DEFAULT;
	}

put_task:
	put_task_struct(task);
unlock_mutex:
	mutex_unlock(&readpid_mutex);

	return ret;
}

static struct ctl_table hung_task_table[] = {
	{
		.procname	= "global_detect_mode",
		.data		= &hung_task_enh.global_detect_mode,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_ONE,
	},
	{
		.procname	= "per_task_detect_mode",
		.data		= NULL,
		.maxlen		= sizeof(unsigned int) * 2,
		.mode		= 0644,
		.proc_handler	= hung_task_handler,
	},
	{
		.procname	= "max_iowait_timeout_cnt",
		.data		= &hung_task_enh.max_iowait_timeout_cnt,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= SYSCTL_ZERO,
		.extra2		= SYSCTL_INT_MAX,
	},
	{
		.procname	= "max_iowait_task_cnt",
		.data		= &hung_task_enh.max_iowait_task_cnt,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= proc_dointvec_minmax,
		.extra1		= SYSCTL_ONE,
		.extra2		= SYSCTL_INT_MAX,
	},
	{
		.procname	= "read_pid",
		.data		= &hung_task_enh.read_pid,
		.maxlen		= sizeof(int),
		.mode		= 0644,
		.proc_handler	= read_pid_handler,
		.extra1		= SYSCTL_ONE,
		.extra2		= SYSCTL_INT_MAX,
	},
	{ }
};

static int __init hung_task_enh_init(void)
{
	int ret;

	BUILD_BUG_ON(sizeof(struct walt_task_struct) >
		     sizeof(((struct task_struct *)0)->android_vendor_data1));

	ret = register_trace_android_vh_check_uninterruptible_tasks(
		qcom_before_check_tasks, NULL);
	if (ret)
		return ret;

	ret = register_trace_android_vh_check_uninterruptible_tasks_dn(
		qcom_check_tasks_done, NULL);
	if (ret) {
		unregister_trace_android_vh_check_uninterruptible_tasks(
			qcom_before_check_tasks, NULL);
		tracepoint_synchronize_unregister();
		return ret;
	}

	hung_task_enh.ctl_table_hdr = register_sysctl("hung_task_enh",
						      hung_task_table);
	if (!hung_task_enh.ctl_table_hdr) {
		unregister_trace_android_vh_check_uninterruptible_tasks(
			qcom_before_check_tasks, NULL);
		unregister_trace_android_vh_check_uninterruptible_tasks_dn(
			qcom_check_tasks_done, NULL);
		tracepoint_synchronize_unregister();
		return -ENOMEM;
	}

	pr_info("hung_task_enh: initialized (mode=%d max_iowait_tasks=%d max_iowait_timeouts=%d)\n",
		hung_task_enh.global_detect_mode,
		hung_task_enh.max_iowait_task_cnt,
		hung_task_enh.max_iowait_timeout_cnt);
	return 0;
}
module_init(hung_task_enh_init);

static void __exit hung_task_enh_exit(void)
{
	if (hung_task_enh.ctl_table_hdr) {
		unregister_sysctl_table(hung_task_enh.ctl_table_hdr);
		hung_task_enh.ctl_table_hdr = NULL;
	}
	unregister_trace_android_vh_check_uninterruptible_tasks(
		qcom_before_check_tasks, NULL);
	unregister_trace_android_vh_check_uninterruptible_tasks_dn(
		qcom_check_tasks_done, NULL);
	tracepoint_synchronize_unregister();
}
module_exit(hung_task_enh_exit);

MODULE_DESCRIPTION("QCOM Hung Task Enhancement");
MODULE_LICENSE("GPL");
