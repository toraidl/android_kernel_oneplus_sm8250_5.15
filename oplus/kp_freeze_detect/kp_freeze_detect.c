// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (c) 2025, Oplus. All rights reserved.
 */
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/sysfs.h>
#include <linux/kobject.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/pid.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <linux/sched/signal.h>
#include <linux/init.h>
#include <linux/time.h>
#include <linux/atomic.h>

#define CREATE_TRACE_POINTS
#include "kp_freeze_trace.h"

#define KP_FREEZE_DETECT_APPID 20120
#define FREEZE_DETECT_DCS_TAG "CriticalLog"
#define FREEZE_DETECT_DCS_EVENTID "key_process_frozen"
#define KP_FREEZE_DETECT_LOG_TAG "[kp_freeze_detect] "

#define MODULE_NAME "kp_freeze_detect"

static atomic_t cgroup_hook_enabled = ATOMIC_INIT(0);
static atomic_t is_kprobe_registered = ATOMIC_INIT(0);

static char *bad_ptr;
static struct kprobe kp_cgroup_write;

static long get_timestamp_ms(void)
{
	struct timespec64 now;

	ktime_get_real_ts64(&now);
	return timespec64_to_ns(&now) / NSEC_PER_MSEC;
}

static bool is_key_process(struct task_struct *tsk)
{
	struct task_struct *t = tsk->group_leader;

	if (!t)
		return false;

	if (!strncmp(t->comm, "system_server", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "surfaceflinger", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "Binder:netd", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "Binder:vold", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "Binder:camerase", TASK_COMM_LEN) ||
	    !strncmp(t->comm, "audioserver", TASK_COMM_LEN))
		return true;

	return false;
}

static int handler_pre_cgroup_procs_write(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *task = NULL;
	pid_t pid;
	char *buf = NULL;
	char kbuf[32];

	if (!atomic_read(&cgroup_hook_enabled))
		return 0;

	buf = (char *)regs->regs[1];
	if (!buf)
		return 0;

	strscpy(kbuf, buf, sizeof(kbuf));
	if (kstrtoint(strstrip(kbuf), 0, &pid) || pid < 0)
		return 0;

	rcu_read_lock();
	task = find_task_by_vpid(pid);
	if (task && is_key_process(task)) {
		pr_info(KP_FREEZE_DETECT_LOG_TAG "kprobe: key process (pid:%d comm:%s) freeze detected\n",
			task->pid, task->comm);
		trace_key_process_frozen(get_timestamp_ms(), KP_FREEZE_DETECT_APPID,
					 FREEZE_DETECT_DCS_TAG, FREEZE_DETECT_DCS_EVENTID,
					 task->comm);
		if (bad_ptr)
			regs->regs[1] = (unsigned long)bad_ptr;
	}
	rcu_read_unlock();
	return 0;
}

static int register_cgroup_kprobe(void)
{
	int ret = 0;

	if (atomic_cmpxchg(&is_kprobe_registered, 0, 1) != 0)
		return 0;

	memset(&kp_cgroup_write, 0, sizeof(kp_cgroup_write));
	kp_cgroup_write.pre_handler = handler_pre_cgroup_procs_write;
	kp_cgroup_write.symbol_name = "cgroup_procs_write";

	ret = register_kprobe(&kp_cgroup_write);
	if (ret < 0) {
		pr_warn(KP_FREEZE_DETECT_LOG_TAG "register cgroup_kprobe failed: %d\n", ret);
		atomic_set(&is_kprobe_registered, 0);
		return ret;
	}

	pr_info(KP_FREEZE_DETECT_LOG_TAG "cgroup_kprobe registered\n");
	return 0;
}

static void unregister_cgroup_kprobe(void)
{
	if (atomic_xchg(&is_kprobe_registered, 0)) {
		unregister_kprobe(&kp_cgroup_write);
		pr_info(KP_FREEZE_DETECT_LOG_TAG "cgroup_kprobe unregistered\n");
	}
}

/* /sys/kernel/kp_freeze_detect/kp_freeze_detect/cgroup_hook_enabled */
static ssize_t cgroup_hook_enabled_show(struct kobject *kobj,
					struct kobj_attribute *attr, char *buf)
{
	return scnprintf(buf, PAGE_SIZE, "%d\n", atomic_read(&cgroup_hook_enabled));
}

static ssize_t cgroup_hook_enabled_store(struct kobject *kobj,
					 struct kobj_attribute *attr,
					 const char *buf, size_t count)
{
	int ret;
	bool val;

	ret = kstrtobool(buf, &val);
	if (ret < 0)
		return ret;

	if (val) {
		ret = register_cgroup_kprobe();
		if (ret < 0)
			return ret;
		atomic_set(&cgroup_hook_enabled, 1);
	} else {
		atomic_set(&cgroup_hook_enabled, 0);
		unregister_cgroup_kprobe();
	}

	return count;
}

static struct kobj_attribute cgroup_hook_attr =
	__ATTR(cgroup_hook_enabled, 0644, cgroup_hook_enabled_show, cgroup_hook_enabled_store);

static struct attribute *kp_attrs[] = {
	&cgroup_hook_attr.attr,
	NULL,
};

static struct attribute_group kp_attr_group = {
	.name = MODULE_NAME,
	.attrs = kp_attrs,
};

static struct kobject *kp_kobj;

static int __init kp_freeze_detect_init(void)
{
	int ret;

	bad_ptr = kmalloc(9, GFP_KERNEL);
	if (!bad_ptr)
		return -ENOMEM;
	strscpy(bad_ptr, "nofreeze", 9);

	kp_kobj = kobject_create_and_add(MODULE_NAME, kernel_kobj);
	if (!kp_kobj) {
		kfree(bad_ptr);
		bad_ptr = NULL;
		return -ENOMEM;
	}

	ret = sysfs_create_group(kp_kobj, &kp_attr_group);
	if (ret) {
		kobject_put(kp_kobj);
		kp_kobj = NULL;
		kfree(bad_ptr);
		bad_ptr = NULL;
		return ret;
	}

	pr_info(KP_FREEZE_DETECT_LOG_TAG "kp_freeze_detect loaded\n");
	return 0;
}

static void __exit kp_freeze_detect_exit(void)
{
	pr_info(KP_FREEZE_DETECT_LOG_TAG "kp_freeze_detect exit\n");
	atomic_set(&cgroup_hook_enabled, 0);
	sysfs_remove_group(kp_kobj, &kp_attr_group);
	kobject_put(kp_kobj);
	unregister_cgroup_kprobe();
	kfree(bad_ptr);
	bad_ptr = NULL;
}

module_init(kp_freeze_detect_init);
module_exit(kp_freeze_detect_exit);
MODULE_DESCRIPTION("OPLUS key-process freeze detector");
MODULE_LICENSE("GPL");
