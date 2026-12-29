// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018-2020 Oplus. All rights reserved.
 * Description: shutdown_detect Monitor Kernel Driver
 */
#define FILP_OPEN_FUNCTION_CLOSE 0

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/sched.h>
#include <linux/sched/rt.h>
#include <linux/sched/task.h>
#include <linux/interrupt.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/kdev_t.h>
#include <linux/major.h>
#include <linux/reboot.h>
#include <linux/sysrq.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/nmi.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/suspend.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/delay.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/moduleparam.h>
#include <linux/jiffies.h>
#include <linux/rcupdate.h>
#include <linux/kthread.h>
#include <linux/kmsg_dump.h>
#include <linux/version.h>
#include <linux/timekeeping.h>
#include <linux/rtc.h>
#include <linux/ktime.h>
#include <linux/sched/clock.h>
#include <linux/pm_wakeup.h>
#include <linux/blkdev.h>
#include <linux/uio.h>
#include <linux/notifier.h>
#include <soc/oplus/boot/oplus_project.h>

#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
#include "oplus_bsp_dfr_ubt.h"
#endif

#define SEQ_printf(m, x...)						\
	do {								\
		if (m)							\
			seq_printf(m, x);				\
		else							\
			pr_debug(x);					\
	} while (0)

#define OPLUS_SHUTDOWN_FLAG_OFFSET 0
#define OPLUS_SHUTDOWN_KMSG_OFFSET (61 * 1024 * 1024)
#define SHUTDOWN_MAGIC "ShutDown"
#define SHUTDOWN_MAGIC_LEN 16
#define ShutDownTO 0x9B
#define TASK_INIT_COMM "init"
#define OPLUS_PARTITION_OPLUSRESERVE3_LINK "/dev/block/by-name/oplusreserve3"
#define SIG_SHUTDOWN (SIGRTMIN + 0x12)

#define SHUTDOWN_STAGE_KERNEL 20
#define SHUTDOWN_STAGE_INIT 30
#define SHUTDOWN_STAGE_SYSTEMSERVER 40
#define SHUTDOWN_TIMEOUNT_UMOUNT 31
#define SHUTDOWN_TIMEOUNT_VOLUME 32
#define SHUTDOWN_TIMEOUNT_SUBSYSTEM 43
#define SHUTDOWN_TIMEOUNT_RADIOS 44
#define SHUTDOWN_TIMEOUNT_PM 45
#define SHUTDOWN_TIMEOUNT_AM 46
#define SHUTDOWN_TIMEOUNT_BC 47
#define SHUTDOWN_STAGE_INIT_POFF 70
#define SHUTDOWN_STAGE_HARDWARE 100
#define SHUTDOWN_STAGE_UNKNOWN 101
#define SHUTDOWN_TRIGGER_RESTORE 102
#define SHUTDOWN_TRIGGER_STORE 103
#define SHUTDOWN_RUS_MIN 255
#define SHUTDOWN_TOTAL_TIME_MIN 60
#define SHUTDOWN_DEFAULT_NATIVE_TIME 60
#define SHUTDOWN_DEFAULT_JAVA_TIME 60
#define SHUTDOWN_DEFAULT_TOTAL_TIME 90
#define SHUTDOWN_INCREASE_TIME 5
#define SHUTDOWN_DELAY_ENABLE 192
#define SHUTDOWN_DELAY_DISABLE 128
#define KE_LOG_COLLECT_TIMEOUT msecs_to_jiffies(10000)

#define TO_STRING(x) #x

#define PARTLABEL_OPLUS_RESERVE_1 "PARTLABEL=oplusreserve1"
#define OPLUS_RESERVE1_SHUDOWN_RECORD_UFS_OFFSET (1305 * 4096)
#define OPLUS_RESERVE1_SHUDOWN_RECORD_EMMC_OFFSET (9952 * 512)
#define RETRY_COUNT_FOR_GET_DEVICE 3
#define WAITING_FOR_GET_DEVICE 1000
#define COUNT_SHUTDOWN_STAGE 5

static bool allow_panic;
module_param(allow_panic, bool, 0644);
MODULE_PARM_DESC(allow_panic, "Allow shutdown_detect BUG() on timeout/kthread fail (default N)");

static bool enable_reserve1_rw;
module_param(enable_reserve1_rw, bool, 0644);
MODULE_PARM_DESC(enable_reserve1_rw, "Allow reading/clearing/writing oplusreserve1 shutdown record (default N)");

static bool ufs_flag = true;
static struct kmsg_dumper shutdown_kmsg_dumper;
static DECLARE_COMPLETION(shd_comp);
static DEFINE_MUTEX(shd_wf_mutex);

static unsigned int shutdown_phase;
static bool shutdown_detect_started;
static bool shutdown_detect_enable = true;
static bool is_shutdows;
static bool debug_timeout_bumped;
static unsigned int gtimeout;
static unsigned int gtotaltimeout = SHUTDOWN_DEFAULT_TOTAL_TIME;
static unsigned int gjavatimeout = SHUTDOWN_DEFAULT_JAVA_TIME;
static unsigned int gnativetimeout = SHUTDOWN_DEFAULT_NATIVE_TIME;
static struct task_struct *shutdown_task;
static struct task_struct *shd_complete_monitor;
static struct timer_list shutdown_timer;
static struct wakeup_source *shutdown_ws;

unsigned int g_shutdown_flag;
EXPORT_SYMBOL(g_shutdown_flag);

static int flag_restored;
static unsigned long long shutdown_start_time;
static unsigned long long shutdown_end_time;
static unsigned long long shutdown_systemserver_start_time;
static unsigned long long shutdown_init_start_time;
static unsigned long long shutdown_kernel_start_time;

struct shutdown_stage_struct {
	long stage_id;
	unsigned long long uptime;
	unsigned long long utc;
};

struct shutdown_record_struct {
	char magic[SHUTDOWN_MAGIC_LEN];
	unsigned long action;
	struct shutdown_stage_struct stages[COUNT_SHUTDOWN_STAGE];
};

static struct shutdown_record_struct last_shutdown_record;

static struct shutdown_record_struct current_shutdown_record = {
	.magic = SHUTDOWN_MAGIC,
	.stages = {
		{ SHUTDOWN_STAGE_SYSTEMSERVER },
		{ SHUTDOWN_STAGE_INIT },
		{ SHUTDOWN_STAGE_INIT_POFF },
		{ SHUTDOWN_STAGE_KERNEL },
		{ SHUTDOWN_STAGE_HARDWARE }
	}
};

#define LENGTH_SHUTDOWN_RECORD sizeof(current_shutdown_record)

static int shutdown_detect_func(void *dummy);
static void shutdown_timeout_flag_write(int timeout);
static void shutdown_dump_kernel_log(void);
static void try_restore(void);

static int shutdown_kthread(void *data)
{
	if (!allow_panic) {
		pr_warn("allow_panic=0: suppressing forced kernel_power_off() from shutdown_kthread\n");
		return 0;
	}
	kernel_power_off();
	return 0;
}

static struct block_device *get_reserve_partition_bdev(void)
{
	struct block_device *bdev = NULL;
	int retry = RETRY_COUNT_FOR_GET_DEVICE;
	dev_t dev;

	while (retry--) {
		dev = name_to_dev_t(PARTLABEL_OPLUS_RESERVE_1);
		if (dev != 0) {
			bdev = blkdev_get_by_dev(dev, FMODE_READ | FMODE_WRITE | FMODE_EXCL, THIS_MODULE);
			if (!IS_ERR(bdev))
				return bdev;
		}
		msleep_interruptible(WAITING_FOR_GET_DEVICE);
	}
	pr_warn("oplusreserve1 unavailable; skipping partition access\n");
	return NULL;
}

static int read_flash(struct block_device *bdev, loff_t ki_pos, void *iov_base, size_t iov_len)
{
	struct file dev_map_file;
	struct kiocb kiocb;
	struct iov_iter iter;
	struct kvec iov;
	int read_size;

	memset(&dev_map_file, 0, sizeof(struct file));
	dev_map_file.f_mapping = bdev->bd_inode->i_mapping;
	dev_map_file.f_flags = O_DSYNC | __O_SYNC | O_NOATIME;
	dev_map_file.f_inode = bdev->bd_inode;

	init_sync_kiocb(&kiocb, &dev_map_file);
	kiocb.ki_pos = ki_pos;
	iov.iov_base = iov_base;
	iov.iov_len = iov_len;
	iov_iter_kvec(&iter, READ, &iov, 1, iov_len);

	read_size = generic_file_read_iter(&kiocb, &iter);
	if (read_size <= 0) {
		pr_err("generic_file_read_iter failed, read_size=%d\n", read_size);
		return read_size ? read_size : -EIO;
	}
	return 0;
}

static int write_flash(struct block_device *bdev, loff_t ki_pos, void *iov_base, size_t iov_len)
{
	struct kiocb kiocb;
	struct iov_iter iter;
	struct kvec iov;
	const struct file_operations f_op = {};
	struct file dev_map_file;
	int ret;

	memset(&dev_map_file, 0, sizeof(struct file));
	dev_map_file.f_mapping = bdev->bd_inode->i_mapping;
	dev_map_file.f_flags = O_DSYNC | __O_SYNC | O_NOATIME;
	dev_map_file.f_inode = bdev->bd_inode;
	dev_map_file.f_op = &f_op;

	init_sync_kiocb(&kiocb, &dev_map_file);
	kiocb.ki_pos = ki_pos;
	iov.iov_base = iov_base;
	iov.iov_len = iov_len;
	iov_iter_kvec(&iter, WRITE, &iov, 1, iov_len);

	ret = generic_write_checks(&kiocb, &iter);
	if (ret <= 0) {
		pr_err("generic_write_checks failed, ret=%d\n", ret);
		return ret ? ret : -EIO;
	}

	ret = generic_perform_write(&dev_map_file, &iter, kiocb.ki_pos);
	if (ret <= 0) {
		pr_err("generic_perform_write failed, ret=%d\n", ret);
		return ret ? ret : -EIO;
	}

	ret = file_write_and_wait_range(&dev_map_file, kiocb.ki_pos,
					kiocb.ki_pos + ret - 1);
	if (ret) {
		pr_err("file_write_and_wait_range failed, ret=%d\n", ret);
		return ret;
	}
	ret = blkdev_issue_flush(bdev);
	if (ret && ret != -EOPNOTSUPP)
		pr_warn("blkdev_issue_flush failed, ret=%d\n", ret);

	return 0;
}

static int clear_last_shutdown_record(struct block_device *bdev)
{
	char buffer[LENGTH_SHUTDOWN_RECORD] = {0};
	loff_t ki_pos = ufs_flag ? OPLUS_RESERVE1_SHUDOWN_RECORD_UFS_OFFSET :
				   OPLUS_RESERVE1_SHUDOWN_RECORD_EMMC_OFFSET;

	return write_flash(bdev, ki_pos, buffer, LENGTH_SHUTDOWN_RECORD);
}

static int restore_last_shutdown_record(struct block_device *bdev)
{
	loff_t ki_pos = ufs_flag ? OPLUS_RESERVE1_SHUDOWN_RECORD_UFS_OFFSET :
				   OPLUS_RESERVE1_SHUDOWN_RECORD_EMMC_OFFSET;
	int ret;

	ret = read_flash(bdev, ki_pos, &last_shutdown_record, LENGTH_SHUTDOWN_RECORD);
	if (ret) {
		pr_err("read_flash failed, ret=%d\n", ret);
	} else if (strncmp(last_shutdown_record.magic, SHUTDOWN_MAGIC, sizeof(SHUTDOWN_MAGIC) - 1)) {
		last_shutdown_record.magic[sizeof(SHUTDOWN_MAGIC) - 1] = '\0';
		pr_info("last shutdown magic invalid\n");
	} else {
		pr_info("last shutdown magic valid\n");
	}

	return clear_last_shutdown_record(bdev);
}

static unsigned long long get_uptime_ms(void)
{
	struct timespec64 ts = {0};

	ktime_get_boottime_ts64(&ts);
	return (unsigned long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void record_shutdown_stage(long stage_id)
{
	size_t i;
	struct timespec64 ts;

	for (i = 0; i < COUNT_SHUTDOWN_STAGE; i++) {
		if (current_shutdown_record.stages[i].stage_id == stage_id) {
			current_shutdown_record.stages[i].uptime = get_uptime_ms();
			ktime_get_real_ts64(&ts);
			current_shutdown_record.stages[i].utc = ts.tv_sec;
			break;
		}
	}
}

static int store_current_shutdown_record(struct notifier_block *nb, unsigned long action, void *data)
{
	loff_t ki_pos;
	struct block_device *bdev;

	record_shutdown_stage(SHUTDOWN_STAGE_HARDWARE);
	current_shutdown_record.action = action;

	if (!enable_reserve1_rw)
		return NOTIFY_DONE;

	bdev = get_reserve_partition_bdev();
	if (!bdev)
		return NOTIFY_DONE;

	ki_pos = ufs_flag ? OPLUS_RESERVE1_SHUDOWN_RECORD_UFS_OFFSET :
			    OPLUS_RESERVE1_SHUDOWN_RECORD_EMMC_OFFSET;
	write_flash(bdev, ki_pos, &current_shutdown_record, LENGTH_SHUTDOWN_RECORD);
	blkdev_put(bdev, FMODE_READ | FMODE_WRITE | FMODE_EXCL);
	return NOTIFY_DONE;
}

static struct notifier_block reboot_nb = {
	.notifier_call = store_current_shutdown_record,
	.priority = INT_MIN,
};

static const char *get_shutdown_stage_name(long stage_id)
{
	switch (stage_id) {
	case SHUTDOWN_STAGE_KERNEL:
		return TO_STRING(SHUTDOWN_STAGE_KERNEL);
	case SHUTDOWN_STAGE_INIT:
		return TO_STRING(SHUTDOWN_STAGE_INIT);
	case SHUTDOWN_STAGE_SYSTEMSERVER:
		return TO_STRING(SHUTDOWN_STAGE_SYSTEMSERVER);
	case SHUTDOWN_STAGE_INIT_POFF:
		return TO_STRING(SHUTDOWN_STAGE_INIT_POFF);
	case SHUTDOWN_STAGE_HARDWARE:
		return TO_STRING(SHUTDOWN_STAGE_HARDWARE);
	default:
		return TO_STRING(SHUTDOWN_STAGE_UNKNOWN);
	}
}

static const char *get_action_name(long action)
{
	switch (action) {
	case SYS_RESTART:
		return TO_STRING(SYS_RESTART);
	case SYS_HALT:
		return TO_STRING(SYS_HALT);
	case SYS_POWER_OFF:
		return TO_STRING(SYS_POWER_OFF);
	default:
		return TO_STRING(SHUTDOWN_STAGE_UNKNOWN);
	}
}

static unsigned long long current_kernel_time_s(void)
{
	return local_clock() / 1000000000ULL;
}

static ssize_t shutdown_detect_trigger(struct file *filp, const char __user *ubuf,
				       size_t cnt, loff_t *data)
{
	char buf[64];
	unsigned long val = 0;
	int ret;
	unsigned int shutdown_timeout;
	unsigned int temp;

	if (!shutdown_detect_enable)
		return -EPERM;

	if (cnt >= sizeof(buf))
		return -EINVAL;

	if (copy_from_user(buf, ubuf, cnt))
		return -EFAULT;

	buf[cnt] = '\0';
	ret = kstrtoul(buf, 0, &val);
	if (ret < 0)
		return ret;

	record_shutdown_stage(val);

	if (val == SHUTDOWN_STAGE_INIT_POFF) {
		is_shutdows = true;
		val = SHUTDOWN_STAGE_INIT;
	}

	if (!debug_timeout_bumped && OEM_RELEASE != get_eng_version()) {
		gnativetimeout += SHUTDOWN_INCREASE_TIME;
		gjavatimeout += SHUTDOWN_INCREASE_TIME;
		debug_timeout_bumped = true;
	}

	if (val > SHUTDOWN_RUS_MIN) {
		gnativetimeout = val % 16;
		gjavatimeout = ((val - gnativetimeout) % 256) / 16;
		temp = val / 256;
		gtotaltimeout = (temp < SHUTDOWN_TOTAL_TIME_MIN) ?
					SHUTDOWN_TOTAL_TIME_MIN : temp;
		pr_info("rus val=%lu native=%u java=%u total=%u\n",
			val, gnativetimeout, gjavatimeout, gtotaltimeout);
		return cnt;
	}

	if (val < SHUTDOWN_RUS_MIN && val >= SHUTDOWN_DELAY_ENABLE) {
		shutdown_timeout = (val % SHUTDOWN_DELAY_ENABLE) * 5;
		if (!shutdown_task) {
			shutdown_task = kthread_create(shutdown_kthread, NULL, "shutdown_kthread");
			if (IS_ERR(shutdown_task)) {
				pr_err("create shutdown thread fail: %ld\n", PTR_ERR(shutdown_task));
				shutdown_task = NULL;
				if (allow_panic) {
					msleep(60 * 1000);
					BUG();
				}
				return cnt;
			}
		}
		if (shutdown_ws)
			__pm_stay_awake(shutdown_ws);
		mod_timer(&shutdown_timer, jiffies + HZ * shutdown_timeout);
		pr_info("shutdown_delay enable, timeout=%u s\n", shutdown_timeout);
	} else if (val == SHUTDOWN_DELAY_DISABLE) {
		del_timer_sync(&shutdown_timer);
		if (shutdown_ws)
			__pm_relax(shutdown_ws);
		pr_info("shutdown_delay disable\n");
	}

	switch (val) {
	case 0:
		if (shutdown_detect_started) {
			shutdown_detect_started = false;
			shutdown_phase = 0;
		}
		shutdown_detect_enable = false;
		pr_info("abort shutdown detect\n");
		break;
	case SHUTDOWN_STAGE_KERNEL:
		shutdown_kernel_start_time = current_kernel_time_s();
		if ((shutdown_kernel_start_time - shutdown_init_start_time) > gnativetimeout) {
			pr_err("timeout happened in reboot.cpp\n");
			shutdown_dump_kernel_log();
			shutdown_timeout_flag_write(1);
		} else if (shutdown_systemserver_start_time &&
			   ((shutdown_init_start_time - shutdown_systemserver_start_time) > gjavatimeout)) {
			shutdown_timeout_flag_write(1);
		}
		shutdown_phase = val;
		break;
	case SHUTDOWN_STAGE_INIT:
		shutdown_init_start_time = current_kernel_time_s();
		if (!shutdown_detect_started) {
			shutdown_detect_started = true;
			shutdown_start_time = shutdown_init_start_time;
			shd_complete_monitor = kthread_run(shutdown_detect_func, NULL,
							   "shutdown_detect_thread");
			if (IS_ERR(shd_complete_monitor)) {
				pr_err("cannot start thread: %ld\n", PTR_ERR(shd_complete_monitor));
				shd_complete_monitor = NULL;
			}
		} else if ((shutdown_init_start_time - shutdown_systemserver_start_time) > gjavatimeout) {
			pr_err("timeout happened in system_server stage\n");
		}
		shutdown_phase = val;
		del_timer_sync(&shutdown_timer);
		break;
	case SHUTDOWN_TIMEOUNT_UMOUNT:
		pr_err("umount timeout\n");
		break;
	case SHUTDOWN_TIMEOUNT_VOLUME:
		pr_err("volume shutdown timeout\n");
		break;
	case SHUTDOWN_STAGE_SYSTEMSERVER:
		shutdown_systemserver_start_time = current_kernel_time_s();
		if (!shutdown_detect_started) {
			shutdown_detect_started = true;
			shutdown_start_time = shutdown_systemserver_start_time;
			shd_complete_monitor = kthread_run(shutdown_detect_func, NULL,
							   "shutdown_detect_thread");
			if (IS_ERR(shd_complete_monitor)) {
				pr_err("cannot start thread: %ld\n", PTR_ERR(shd_complete_monitor));
				shd_complete_monitor = NULL;
			}
		}
		shutdown_phase = val;
		g_shutdown_flag = 1;
		break;
	case SHUTDOWN_TIMEOUNT_SUBSYSTEM:
		pr_err("ShutdownSubSystem timeout\n");
		break;
	case SHUTDOWN_TIMEOUNT_RADIOS:
		pr_err("ShutdownRadios timeout\n");
		break;
	case SHUTDOWN_TIMEOUNT_PM:
		pr_err("ShutdownPackageManager timeout\n");
		break;
	case SHUTDOWN_TIMEOUNT_AM:
		pr_err("ShutdownActivityManager timeout\n");
		break;
	case SHUTDOWN_TIMEOUNT_BC:
		pr_err("SendShutdownBroadcast timeout\n");
		break;
	case SHUTDOWN_TRIGGER_RESTORE:
		try_restore();
		break;
	case SHUTDOWN_TRIGGER_STORE:
		store_current_shutdown_record(NULL, 0, NULL);
		break;
	default:
		break;
	}

	if (!shutdown_task && is_shutdows) {
		shutdown_task = kthread_create(shutdown_kthread, NULL, "shutdown_kthread");
		if (IS_ERR(shutdown_task)) {
			pr_err("create shutdown thread fail: %ld\n", PTR_ERR(shutdown_task));
			shutdown_task = NULL;
			if (allow_panic) {
				msleep(60 * 1000);
				BUG();
			}
		}
	}
	return cnt;
}

static int shutdown_detect_show(struct seq_file *m, void *v)
{
	size_t i;
	struct rtc_time tm;

	SEQ_printf(m, "=== Last shutdown record ===\n");
	if (!strncmp(last_shutdown_record.magic, SHUTDOWN_MAGIC, SHUTDOWN_MAGIC_LEN)) {
		SEQ_printf(m, "SHUTDOWN_ACTION | %ld:%s\n",
			   last_shutdown_record.action,
			   get_action_name(last_shutdown_record.action));
		for (i = 0; i < COUNT_SHUTDOWN_STAGE; i++) {
			if (last_shutdown_record.stages[i].uptime != 0) {
				rtc_time64_to_tm(last_shutdown_record.stages[i].utc + 8 * 3600, &tm);
				SEQ_printf(m, "%s | %llu | %04d/%02d/%02d %02d:%02d:%02d\n",
					   get_shutdown_stage_name(last_shutdown_record.stages[i].stage_id),
					   last_shutdown_record.stages[i].uptime,
					   tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
					   tm.tm_hour, tm.tm_min, tm.tm_sec);
			}
		}
	} else {
		SEQ_printf(m, "SHUTDOWN_MAGIC_INVALID\n");
	}
	SEQ_printf(m, "=== Last shutdown record ===\n\n");
	SEQ_printf(m, "shutdown_detect: shutdown phase: %u allow_panic: %d enable_reserve1_rw: %d\n",
		   shutdown_phase, allow_panic, enable_reserve1_rw);
	return 0;
}

static int shutdown_detect_open(struct inode *inode, struct file *file)
{
	return single_open(file, shutdown_detect_show, inode->i_private);
}

static const struct proc_ops shutdown_detect_fops = {
	.proc_open = shutdown_detect_open,
	.proc_write = shutdown_detect_trigger,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static int shutdown_kernel_log_save(void *args)
{
#if FILP_OPEN_FUNCTION_CLOSE
	(void)shutdown_kmsg_dumper;
	(void)shd_wf_mutex;
#endif
	(void)shutdown_kmsg_dumper;
	(void)shd_wf_mutex;
	complete(&shd_comp);
	return 0;
}

static int shutdown_timeout_flag_write_now(void *args)
{
	complete(&shd_comp);
	return 0;
}

static struct task_struct *find_task_by_comm_ref(const char *pcomm)
{
	struct task_struct *g, *t, *found = NULL;

	rcu_read_lock();
	for_each_process_thread(g, t) {
		if (!strcmp(t->comm, pcomm)) {
			get_task_struct(t);
			found = t;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static void shutdown_dump_android_log(void)
{
	struct task_struct *sd_init = find_task_by_comm_ref(TASK_INIT_COMM);

	if (sd_init) {
		pr_info("send shutdown_dump_android_log signal %d\n", SIG_SHUTDOWN);
		send_sig_info(SIG_SHUTDOWN, SEND_SIG_NOINFO, sd_init);
		put_task_struct(sd_init);
		schedule_timeout_interruptible(20 * HZ);
	}
}

static void shutdown_dump_kernel_log(void)
{
	struct task_struct *tsk;

	reinit_completion(&shd_comp);
	tsk = kthread_run(shutdown_kernel_log_save, NULL, "shd_collect_dmesg");
	if (IS_ERR(tsk)) {
		pr_err("create kernel thread shd_collect_dmesg failed\n");
		return;
	}
	if (!wait_for_completion_timeout(&shd_comp, KE_LOG_COLLECT_TIMEOUT))
		pr_err("collect kernel log timeout\n");
}

#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
static const char * const shutdown_key_processes[] = {
	"surfaceflinger",
	"Binder:vold",
	"init",
};

static void shutdown_dump_ubt(void)
{
	struct task_struct *p, *target_task;
	int idx;

	for (idx = 0; idx < ARRAY_SIZE(shutdown_key_processes); idx++) {
		target_task = NULL;
		rcu_read_lock();
		for_each_process(p) {
			if (!strncmp(p->comm, shutdown_key_processes[idx], TASK_COMM_LEN)) {
				get_task_struct(p);
				target_task = p;
				break;
			}
		}
		rcu_read_unlock();
		if (target_task) {
			dump_userspace_bt(target_task);
			put_task_struct(target_task);
		}
	}
}
#endif

static void shutdown_timeout_flag_write(int timeout)
{
	struct task_struct *tsk;

	gtimeout = timeout;
	shutdown_end_time = current_kernel_time_s();

	reinit_completion(&shd_comp);
	tsk = kthread_run(shutdown_timeout_flag_write_now, NULL, "shd_to_flag");
	if (IS_ERR(tsk)) {
		pr_err("create kernel thread shd_to_flag failed\n");
		return;
	}
	if (!wait_for_completion_timeout(&shd_comp, KE_LOG_COLLECT_TIMEOUT))
		pr_err("shutdown_timeout_flag_write timeout\n");
}

static int shutdown_detect_func(void *dummy)
{
	msleep(gtotaltimeout * 1000);

	pr_err("shutdown_detect timeout: phase=%u\n", shutdown_phase);
	handle_sysrq('w');
	handle_sysrq('l');

	if (shutdown_phase >= SHUTDOWN_STAGE_INIT)
		shutdown_dump_android_log();

#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
	if (shutdown_phase == SHUTDOWN_STAGE_INIT ||
	    shutdown_phase == SHUTDOWN_TIMEOUNT_UMOUNT ||
	    shutdown_phase == SHUTDOWN_TIMEOUNT_VOLUME)
		shutdown_dump_ubt();
#endif

	shutdown_dump_kernel_log();
	shutdown_timeout_flag_write(1);

	if (get_eng_version() == OEM_RELEASE || get_eng_version() == AGING) {
		if (is_shutdows) {
			pr_err("shutdown timeout in power-off path\n");
			if (shutdown_task && allow_panic)
				wake_up_process(shutdown_task);
			else
				pr_warn("allow_panic=0: suppressing forced power-off\n");
		} else {
			if (allow_panic)
				BUG();
			else
				pr_warn("allow_panic=0: suppressing shutdown timeout BUG()\n");
		}
	} else {
		pr_info("shutdown_detect timeout on non-release build\n");
	}
	return 0;
}

static void shutdown_timer_func(struct timer_list *t)
{
	if (shutdown_task) {
		if (allow_panic)
			wake_up_process(shutdown_task);
		else
			pr_warn("allow_panic=0: suppressing shutdown timer power-off\n");
	}
}

static int restore_thread(void *arg)
{
	struct block_device *bdev;
	int ret;

	bdev = get_reserve_partition_bdev();
	if (!bdev)
		return 0;

	ret = restore_last_shutdown_record(bdev);
	if (ret) {
		pr_err("restore_last_shutdown_record fail, ret=%d\n", ret);
	} else {
		pr_info("last shutdown checkpoint data restored\n");
		flag_restored = 1;
	}
	blkdev_put(bdev, FMODE_READ | FMODE_WRITE | FMODE_EXCL);
	return 0;
}

static void try_restore(void)
{
	struct task_struct *tsk;

	if (!enable_reserve1_rw) {
		pr_info("enable_reserve1_rw=0: skipping oplusreserve1 access\n");
		return;
	}

	if (flag_restored)
		return;

	tsk = kthread_run(restore_thread, NULL, "restore_thread");
	if (IS_ERR(tsk))
		pr_err("restore_thread init failed: %ld\n", PTR_ERR(tsk));
}

static int __init init_shutdown_detect_ctrl(void)
{
	struct proc_dir_entry *pe;

	pr_info("register shutdown_detect interface (allow_panic=%d enable_reserve1_rw=%d)\n",
		allow_panic, enable_reserve1_rw);
	pe = proc_create("shutdown_detect", 0664, NULL, &shutdown_detect_fops);
	if (!pe) {
		pr_err("Failed to register shutdown_detect interface\n");
		return -ENOMEM;
	}

	shutdown_ws = wakeup_source_register(NULL, "shutdown_wakelock");
	timer_setup(&shutdown_timer, shutdown_timer_func, TIMER_DEFERRABLE);

#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
	dump_userspace_init("ubt,shutdown");
#endif
	register_reboot_notifier(&reboot_nb);
	try_restore();
	return 0;
}
device_initcall(init_shutdown_detect_ctrl);

static void __exit exit_shutdown_detect_ctrl(void)
{
	pr_info("unregister shutdown_detect interface\n");
	unregister_reboot_notifier(&reboot_nb);
	del_timer_sync(&shutdown_timer);
	remove_proc_entry("shutdown_detect", NULL);
#if IS_ENABLED(CONFIG_OPLUS_BSP_DFR_USERSPACE_BACKTRACE)
	dump_userspace_exit();
#endif
	if (shutdown_ws) {
		__pm_relax(shutdown_ws);
		wakeup_source_unregister(shutdown_ws);
		shutdown_ws = NULL;
	}
}
module_exit(exit_shutdown_detect_ctrl);

#ifdef MODULE
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
MODULE_DESCRIPTION("OPLUS shutdown_detect");
MODULE_LICENSE("GPL v2");
