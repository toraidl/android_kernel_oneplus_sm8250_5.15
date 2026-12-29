// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018-2020 Oplus. All rights reserved.
 */
#include "powerkey_monitor.h"
#include "theia_kevent_kernel.h"
#include <linux/time.h>
#include <linux/vmalloc.h>

#define POWER_MONITOR_DEBUG_PRINTK(a, arg...) \
	pr_info("[powerkey_monitor]: " a, ##arg)

bool theia_allow_panic;
module_param_named(allow_panic, theia_allow_panic, bool, 0644);
MODULE_PARM_DESC(allow_panic, "Allow Theia forced panic/recovery reboot (default N)");

static char *flow_buf;
static char *flow_buf_curr;
static int flow_index;
static int stage_index;
static int stage_start;
#define FLOW_SIZE 16
#define STAGE_BRIEF_SIZE 64
#define STAGE_TOTAL_SIZE ((STAGE_BRIEF_SIZE) * (FLOW_SIZE))

#define PROC_PWK_MONITOR_PARAM "pwkMonitorParam"
#define PROC_PWK_REPORT "theiaPwkReport"

static bool timer_started;
static bool irq_started;
static bool slow_flag;
static int systemserver_pid = -1;
static bool g_system_boot_completed;
static spinlock_t record_stage_spinlock;
static bool kevent_inited;

int get_systemserver_pid(void)
{
	return systemserver_pid;
}

long get_timestamp_ms(void)
{
	struct timespec64 now;

	ktime_get_real_ts64(&now);
	return timespec64_to_ns(&now) / NSEC_PER_MSEC;
}

void set_timer_started(bool enable)
{
	timer_started = enable;
}

bool is_slowkernel_skip(void)
{
	return slow_flag;
}

void set_pwk_flag(bool enable)
{
	slow_flag = false;
	irq_started = enable;
}
EXPORT_SYMBOL_GPL(set_pwk_flag);

static ssize_t powerkey_monitor_param_proc_read(struct file *file,
	char __user *buf, size_t count, loff_t *off)
{
	char page[512];
	int len;

	len = scnprintf(page, sizeof(page),
			"status=%d timeout_ms=%u is_panic=%d allow_panic=%d get_log=%d systemserver_pid=%d boot_completed=%d\n",
			g_black_data.status, g_black_data.timeout_ms, g_black_data.is_panic,
			theia_allow_panic, g_black_data.get_log, systemserver_pid,
			g_system_boot_completed);

	return simple_read_from_buffer(buf, count, off, page, len);
}

static bool handle_param_setup(char *key, char *value)
{
	bool ret = true;

	POWER_MONITOR_DEBUG_PRINTK("%s: setup param key:%s, value:%s\n", __func__, key, value);
	if (!strcmp(key, "state")) {
		int state;

		if (kstrtoint(value, 10, &state) == 0)
			g_black_data.status = g_bright_data.status = state;
	} else if (!strcmp(key, "timeout")) {
		unsigned int timeout;

		if (kstrtouint(value, 10, &timeout) == 0)
			g_black_data.timeout_ms = g_bright_data.timeout_ms = timeout;
	} else if (!strcmp(key, "log")) {
		int get_log;

		if (kstrtoint(value, 10, &get_log) == 0)
			g_black_data.get_log = g_bright_data.get_log = get_log;
	} else if (!strcmp(key, "panic")) {
		int is_panic;

		if (kstrtoint(value, 10, &is_panic) == 0) {
			if (is_panic && !theia_allow_panic) {
				pr_warn("[powerkey_monitor]: allow_panic=0: refusing is_panic=%d\n", is_panic);
				g_black_data.is_panic = g_bright_data.is_panic = 0;
			} else {
				g_black_data.is_panic = g_bright_data.is_panic = is_panic;
			}
		}
	} else if (!strcmp(key, "systemserver_pid")) {
		int s_pid;

		if (kstrtoint(value, 10, &s_pid) == 0)
			systemserver_pid = s_pid;
	} else if (!strcmp(key, "boot-completed")) {
		int is_boot_completed;

		POWER_MONITOR_DEBUG_PRINTK("boot-completed: del timers\n");
		del_timer(&g_bright_data.timer);
		del_timer(&g_black_data.timer);
		del_timer(&g_recovery_data.timer);
		if (kstrtoint(value, 10, &is_boot_completed) == 0)
			g_system_boot_completed = !!is_boot_completed;
	} else {
		ret = false;
	}

	return ret;
}

bool is_system_boot_completed(void)
{
	return g_system_boot_completed;
}

static ssize_t powerkey_monitor_param_proc_write(struct file *file,
	const char __user *buf, size_t count, loff_t *off)
{
	char buffer[256];
	char *pBuffer;
	char *param;
	size_t n = min_t(size_t, count, sizeof(buffer) - 1);

	if (copy_from_user(buffer, buf, n))
		return -EFAULT;
	buffer[n] = '\0';
	pBuffer = buffer;

	param = strsep(&pBuffer, ";");
	while (param) {
		char key[64] = {0};
		char value[64] = {0};

		if (sscanf(param, "%63s %63s", key, value) == 2) {
			if (!handle_param_setup(key, value))
				POWER_MONITOR_DEBUG_PRINTK("setup param fail: key:%s value:%s\n", key, value);
		}
		param = strsep(&pBuffer, ";");
	}

	return count;
}

static int powerkey_monitor_param_proc_show(struct seq_file *seq_file, void *data)
{
	seq_printf(seq_file, "%s called\n", __func__);
	return 0;
}

static int powerkey_monitor_param_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, powerkey_monitor_param_proc_show, NULL);
}

static const struct proc_ops powerkey_monitor_param_proc_fops = {
	.proc_open = powerkey_monitor_param_proc_open,
	.proc_read = powerkey_monitor_param_proc_read,
	.proc_write = powerkey_monitor_param_proc_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

ssize_t get_last_pwkey_stage(char *buf, size_t buf_size)
{
	unsigned long flags;

	if (!buf || !buf_size)
		return 0;

	spin_lock_irqsave(&record_stage_spinlock, flags);
	if (flow_buf && stage_start != flow_index) {
		int last_index = (flow_index == 0) ? (FLOW_SIZE - 1) : (flow_index - 1);

		strscpy(buf, flow_buf + last_index * STAGE_BRIEF_SIZE, buf_size);
	} else {
		buf[0] = '\0';
	}
	spin_unlock_irqrestore(&record_stage_spinlock, flags);

	return strlen(buf);
}

static ssize_t get_recovery_pwkey_stage(char *buf, size_t buf_size)
{
	unsigned long flags;

	if (!buf || !buf_size)
		return 0;

	spin_lock_irqsave(&record_stage_spinlock, flags);
	if (flow_buf && stage_start != flow_index) {
		int last_index = (flow_index + FLOW_SIZE - 2) % FLOW_SIZE;

		strscpy(buf, flow_buf + last_index * STAGE_BRIEF_SIZE, buf_size);
	} else {
		buf[0] = '\0';
	}
	spin_unlock_irqrestore(&record_stage_spinlock, flags);

	return strlen(buf);
}

ssize_t get_pwkey_stages(char *buf, size_t buf_size)
{
	unsigned long flags;
	int start_index, end_index;
	size_t pos = 0;

	if (!buf || !buf_size)
		return 0;

	buf[0] = '\0';
	spin_lock_irqsave(&record_stage_spinlock, flags);
	if (!flow_buf) {
		spin_unlock_irqrestore(&record_stage_spinlock, flags);
		return 0;
	}

	start_index = stage_start;
	end_index = flow_index;
	while (start_index != end_index && pos < buf_size - 1) {
		const char *entry = flow_buf + start_index * STAGE_BRIEF_SIZE;

		pos += scnprintf(buf + pos, buf_size - pos, "%s,", entry);
		start_index = (start_index + 1) % FLOW_SIZE;
	}
	spin_unlock_irqrestore(&record_stage_spinlock, flags);

	return pos;
}

static ssize_t theia_powerkey_report_proc_read(struct file *file,
	char __user *buf, size_t count, loff_t *off)
{
	char stages[STAGE_TOTAL_SIZE];
	ssize_t stages_len;

	stages_len = get_pwkey_stages(stages, sizeof(stages));
	return simple_read_from_buffer(buf, count, off, stages, stages_len);
}

void record_stage(const char *buf)
{
	unsigned long flags;

	if (!buf || !flow_buf)
		return;

	if (!timer_started) {
		if (irq_started) {
			if (!strcmp(buf, "POWERKEY_InputReaderProcessKey") ||
			    !strcmp(buf, "POWERKEY_interceptKeyBeforeQueueing")) {
				POWER_MONITOR_DEBUG_PRINTK("record_stage: return in case slow kernel\n");
				irq_started = false;
				slow_flag = true;
			}
		}
		return;
	}

	spin_lock_irqsave(&record_stage_spinlock, flags);
	if (stage_index >= (FLOW_SIZE - 1)) {
		spin_unlock_irqrestore(&record_stage_spinlock, flags);
		return;
	}

	memset(flow_buf_curr, 0, STAGE_BRIEF_SIZE);
	strscpy(flow_buf_curr, buf, STAGE_BRIEF_SIZE);
	flow_buf_curr += STAGE_BRIEF_SIZE;

	flow_index++;
	stage_index++;
	if (flow_index >= FLOW_SIZE) {
		flow_index = 0;
		flow_buf_curr = flow_buf;
	}
	spin_unlock_irqrestore(&record_stage_spinlock, flags);
}

static ssize_t theia_powerkey_report_proc_write(struct file *file,
	const char __user *buf, size_t count, loff_t *off)
{
	char buffer[STAGE_BRIEF_SIZE] = {0};
	size_t n = min_t(size_t, count, STAGE_BRIEF_SIZE - 1);

	if (g_black_data.status == BLACK_STATUS_INIT ||
	    g_black_data.status == BLACK_STATUS_INIT_FAIL)
		return count;

	if (copy_from_user(buffer, buf, n))
		return -EFAULT;

	buffer[n] = '\0';
	record_stage(buffer);
	return count;
}

static int theia_powerkey_report_proc_show(struct seq_file *seq_file, void *data)
{
	seq_printf(seq_file, "%s called\n", __func__);
	return 0;
}

static int theia_powerkey_report_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, theia_powerkey_report_proc_show, NULL);
}

static const struct proc_ops theia_powerkey_report_proc_fops = {
	.proc_open = theia_powerkey_report_proc_open,
	.proc_read = theia_powerkey_report_proc_read,
	.proc_write = theia_powerkey_report_proc_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

void theia_pwk_stage_start(char *reason)
{
	unsigned long flags;

	spin_lock_irqsave(&record_stage_spinlock, flags);
	stage_start = flow_index;
	stage_index = 0;
	timer_started = true;
	spin_unlock_irqrestore(&record_stage_spinlock, flags);

	record_stage(reason);
}

void theia_pwk_stage_end(char *reason)
{
	if (timer_started) {
		POWER_MONITOR_DEBUG_PRINTK("theia_pwk_stage_end, reason:%s\n", reason);
		record_stage(reason);
		timer_started = false;
	}

	if (irq_started)
		irq_started = false;
}

static const char * const recovery_panic_stages[] = {
	"POWERKEY_START_BL",
	"POWERKEY_START_BR",
};

void recovery_timer_func(struct timer_list *t)
{
	int num;
	char stage[64] = {0};

	get_recovery_pwkey_stage(stage, sizeof(stage));
	POWER_MONITOR_DEBUG_PRINTK("recovery_timer_func: stage=%s\n", stage);

	if (!theia_allow_panic) {
		pr_warn("[powerkey_monitor]: allow_panic=0: suppressing recovery reboot event (stage=%s)\n",
			stage);
		return;
	}

	for (num = 0; num < ARRAY_SIZE(recovery_panic_stages); num++) {
		if (!strcmp(stage, recovery_panic_stages[num])) {
			POWER_MONITOR_DEBUG_PRINTK("recovery_timer_func: kernel reboot to recovery, stage:%s\n", stage);
			theia_send_event(THEIA_RECOVER_EVENT_PWK_KERNEL_MONITOR, 0, 0, NULL);
			return;
		}
	}

	POWER_MONITOR_DEBUG_PRINTK("recovery_timer_func: system reboot to recovery, stage:%s\n", stage);
	theia_send_event(THEIA_RECOVER_EVENT_PWK_SYSTEM_MONITOR, 0, 0, NULL);
}

static bool is_zygote_process(struct task_struct *t)
{
	const struct cred *tcred = __task_cred(t);

	if (!strcmp(t->comm, "main") && tcred->uid.val == 0 &&
	    t->parent && !strcmp(t->parent->comm, "init"))
		return true;
	return false;
}

static void show_coretask_state(void)
{
	struct task_struct *g, *p;

	rcu_read_lock();
	for_each_process_thread(g, p) {
		if (is_zygote_process(p) ||
		    !strncmp(p->comm, "system_server", TASK_COMM_LEN) ||
		    !strncmp(p->comm, "surfaceflinger", TASK_COMM_LEN)) {
			touch_nmi_watchdog();
			sched_show_task(p);
		}
	}
	rcu_read_unlock();
}

void doPanic(void)
{
	handle_sysrq('w');
	show_coretask_state();
	if (!theia_allow_panic) {
		pr_warn("[powerkey_monitor]: allow_panic=0: suppressing forced panic (bright/black screen)\n");
		return;
	}
	panic("bright screen detected, force panic");
}

static int __init powerkey_monitor_init(void)
{
	POWER_MONITOR_DEBUG_PRINTK("%s called\n", __func__);

	spin_lock_init(&record_stage_spinlock);

	flow_buf = vzalloc(STAGE_TOTAL_SIZE);
	if (!flow_buf) {
		pr_err("[powerkey_monitor]: vzalloc flow_buf failed\n");
		return -ENOMEM;
	}
	flow_buf_curr = flow_buf;

	if (!theia_kevent_module_init())
		kevent_inited = true;

	black_screen_check_init();
	bright_screen_check_init();
	theia_send_event_init();

	if (!proc_create(PROC_PWK_MONITOR_PARAM, 0664, NULL, &powerkey_monitor_param_proc_fops))
		pr_warn("[powerkey_monitor]: pwkMonitorParam proc node create failed\n");

	if (!proc_create(PROC_PWK_REPORT, 0664, NULL, &theia_powerkey_report_proc_fops))
		pr_warn("[powerkey_monitor]: theiaPwkReport proc node create failed\n");

	return 0;
}

static void __exit powerkey_monitor_exit(void)
{
	POWER_MONITOR_DEBUG_PRINTK("%s called\n", __func__);

	remove_proc_entry(PROC_PWK_MONITOR_PARAM, NULL);
	remove_proc_entry(PROC_PWK_REPORT, NULL);

	bright_screen_exit();
	black_screen_exit();
	theia_send_event_exit();
	if (kevent_inited) {
		theia_kevent_module_exit();
		kevent_inited = false;
	}

	if (flow_buf) {
		vfree(flow_buf);
		flow_buf = NULL;
		flow_buf_curr = NULL;
	}
}

module_init(powerkey_monitor_init);
module_exit(powerkey_monitor_exit);

MODULE_DESCRIPTION("powerkey_monitor@2.0");
MODULE_VERSION("2.0");
MODULE_LICENSE("GPL v2");
