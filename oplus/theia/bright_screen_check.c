// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018-2020 Oplus. All rights reserved.
 */
#include "powerkey_monitor.h"
#include "theia_kevent_kernel.h"

#define BRIGHT_MAX_WRITE_NUMBER          50
#define BRIGHT_SLOW_TIMEOUT_MS           20000
#define BRIGHT_ERROR_RECOVERY_MS         200000
#define PROC_BRIGHT_SWITCH               "brightSwitch"
#define CREATE_TRACE_POINTS
#include "theia_trace.h"

#define BRIGHT_DEBUG_PRINTK(a, arg...) \
	pr_info("[bright_screen_check]: " a, ##arg)

struct pwrkey_monitor_data g_bright_data = {
	.is_panic = 0,
	.status = BRIGHT_STATUS_INIT,
	.blank = THEIA_PANEL_UNBLANK_VALUE,
	.timeout_ms = BRIGHT_SLOW_TIMEOUT_MS,
	.get_log = 1,
	.error_count = 0,
#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	.active_panel = NULL,
	.active_panel_second = NULL,
	.cookie = NULL,
	.cookie_second = NULL,
#endif
};

struct pwrkey_monitor_data g_recovery_data;

static const char * const bright_last_skip_block_stages[] = {
	"POWERKEY_interceptKeyBeforeQueueing",
};

static const char * const bright_skip_stages[] = {
	"POWER_wakeUpInternal",
	"POWERKEY_wakeUpFromPowerKey",
	"LIGHT_setScreenState_2_ON",
	"CANCELED_",
};

static int br_start_check_systemid = -1;
u64 mLastPwkTime;
u64 FrequencyInterval = 300000;
bool error_flag;

int bright_screen_timer_restart(void)
{
	BRIGHT_DEBUG_PRINTK("%s enter: blank=%d status=%d\n", __func__,
			    g_bright_data.blank, g_bright_data.status);

	if (g_bright_data.status != BRIGHT_STATUS_CHECK_ENABLE &&
	    g_bright_data.status != BRIGHT_STATUS_CHECK_DEBUG)
		return g_bright_data.status;

	if (!is_system_boot_completed())
		return -1;

	if (g_bright_data.blank == THEIA_PANEL_UNBLANK_VALUE && !error_flag) {
		br_start_check_systemid = get_systemserver_pid();
		mod_timer(&g_bright_data.timer, jiffies + msecs_to_jiffies(g_bright_data.timeout_ms));
		del_timer(&g_black_data.timer);
		theia_pwk_stage_start("POWERKEY_START_BR");
		return 0;
	}
	return g_bright_data.blank;
}
EXPORT_SYMBOL_GPL(bright_screen_timer_restart);

static void send_bright_screen_dcs_msg(void)
{
	char stages[512] = {0};
	u64 ts = ktime_to_ms(ktime_get());

	if (mLastPwkTime > 0 && (ts - mLastPwkTime) < FrequencyInterval)
		return;

	mLastPwkTime = ts;
	get_pwkey_stages(stages, sizeof(stages));
	trace_bright_screen_monitor(get_timestamp_ms(), SYSTEM_ID, PWKKEY_DCS_TAG,
				    PWKKEY_DCS_EVENTID, PWKKEY_BRIGHT_SCREEN_DCS_LOGTYPE,
				    g_bright_data.error_id, g_bright_data.error_count,
				    get_systemserver_pid(), stages);
}

static bool is_bright_last_stage_skip(void)
{
	int i;
	char stage[64] = {0};

	get_last_pwkey_stage(stage, sizeof(stage));
	for (i = 0; i < ARRAY_SIZE(bright_last_skip_block_stages); i++) {
		if (!strcmp(stage, bright_last_skip_block_stages[i]))
			return true;
	}
	return false;
}

static bool is_bright_contain_skip_stage(void)
{
	char stages[512] = {0};
	int i;

	get_pwkey_stages(stages, sizeof(stages));
	if (strstr(stages, "LIGHT_setScreenState_3_OFF") != NULL)
		return true;

	for (i = 0; i < ARRAY_SIZE(bright_skip_stages); i++) {
		if (strstr(stages, bright_skip_stages[i]) != NULL)
			return true;
	}
	return false;
}

static bool is_need_skip(void)
{
	return is_bright_last_stage_skip() || is_bright_contain_skip_stage() ||
	       is_slowkernel_skip();
}

static void delete_timer_bright(char *reason, bool cancel)
{
	del_timer(&g_bright_data.timer);
	del_timer(&g_black_data.timer);

	if (cancel && g_bright_data.error_count != 0) {
		g_bright_data.error_count = 0;
		strscpy(g_bright_data.error_id, "null", sizeof(g_bright_data.error_id));
	}

	theia_pwk_stage_end(reason);
}

static void bright_error_happen_work(struct work_struct *work)
{
	struct pwrkey_monitor_data *bri_data =
		container_of(work, struct pwrkey_monitor_data, error_happen_work);
	struct timespec64 ts;

	if (is_need_skip()) {
		error_flag = false;
		return;
	}

	if (bri_data->error_count == 0) {
		ktime_get_real_ts64(&ts);
		scnprintf(g_bright_data.error_id, sizeof(g_bright_data.error_id),
			  "%d.%lld.%ld", get_systemserver_pid(),
			  (long long)ts.tv_sec, ts.tv_nsec);
	}

	if (bri_data->error_count < BRIGHT_MAX_WRITE_NUMBER) {
		bri_data->error_count++;
		send_bright_screen_dcs_msg();
	}

	if (bri_data->is_panic && theia_allow_panic) {
		mod_timer(&g_recovery_data.timer,
			  jiffies + msecs_to_jiffies(BRIGHT_ERROR_RECOVERY_MS));
		BRIGHT_DEBUG_PRINTK("mod_timer g_recovery_data start\n");
	} else if (bri_data->is_panic) {
		pr_warn("[bright_screen_check]: allow_panic=0: suppressing recovery timer\n");
	}

	BRIGHT_DEBUG_PRINTK("error_id=%s error_count=%u\n",
			    bri_data->error_id, bri_data->error_count);

	set_timer_started(true);
	error_flag = false;
	delete_timer_bright("BR_SCREEN_ERROR_HAPPEN", false);
}

static void bright_timer_func(struct timer_list *t)
{
	struct pwrkey_monitor_data *p = from_timer(p, t, timer);

	set_timer_started(false);
	error_flag = true;
#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	if (!g_bright_data.active_panel || !g_bright_data.cookie) {
		error_flag = false;
		return;
	}
#endif

	if (br_start_check_systemid == get_systemserver_pid())
		queue_work(system_freezable_wq, &p->error_happen_work);
	else
		error_flag = false;
}

#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
static void bright_fb_notifier_callback(enum panel_event_notifier_tag tag,
	struct panel_event_notification *notification, void *client_data)
{
	if (!notification)
		return;

	switch (notification->notif_type) {
	case DRM_PANEL_EVENT_BLANK:
		g_bright_data.blank = THEIA_PANEL_BLANK_VALUE;
		if (g_bright_data.status != BRIGHT_STATUS_CHECK_DEBUG) {
			delete_timer_bright("FINISH_FB", true);
			del_timer(&g_recovery_data.timer);
		}
		break;
	case DRM_PANEL_EVENT_UNBLANK:
		g_bright_data.blank = THEIA_PANEL_UNBLANK_VALUE;
		break;
	default:
		break;
	}
}
#endif

static int bright_screen_cancel_proc_show(struct seq_file *seq_file, void *data)
{
	seq_printf(seq_file, "%s called\n", __func__);
	return 0;
}

static int bright_screen_cancel_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, bright_screen_cancel_proc_show, NULL);
}

static ssize_t bright_screen_cancel_proc_write(struct file *file, const char __user *buf,
					       size_t count, loff_t *off)
{
	char buffer[40] = {0};
	char cancel_str[64] = {0};
	size_t n = min_t(size_t, count, sizeof(buffer) - 1);

	if (g_bright_data.status == BRIGHT_STATUS_INIT ||
	    g_bright_data.status == BRIGHT_STATUS_INIT_FAIL)
		return count;

	if (copy_from_user(buffer, buf, n))
		return -EFAULT;
	buffer[n] = '\0';

	scnprintf(cancel_str, sizeof(cancel_str), "CANCELED_BR_%s", buffer);
	delete_timer_bright(cancel_str, true);

	return count;
}

static ssize_t bright_screen_cancel_proc_read(struct file *file, char __user *buf,
					      size_t count, loff_t *off)
{
	return 0;
}

static const struct proc_ops bright_screen_cancel_proc_fops = {
	.proc_open = bright_screen_cancel_proc_open,
	.proc_read = bright_screen_cancel_proc_read,
	.proc_write = bright_screen_cancel_proc_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
int br_register_panel_event_notify(void)
{
	void *cookie;

	cookie = panel_event_notifier_register(PANEL_EVENT_NOTIFICATION_PRIMARY,
				PANEL_EVENT_NOTIFIER_CLIENT_PRIMARY_THEIA_BRIGHT,
				g_bright_data.active_panel, bright_fb_notifier_callback, NULL);
	if (IS_ERR_OR_NULL(cookie)) {
		pr_warn("[bright_screen_check]: panel_event_notifier_register failed: %ld\n",
			IS_ERR(cookie) ? PTR_ERR(cookie) : -EINVAL);
		return -1;
	}
	g_bright_data.cookie = cookie;
	return 0;
}

int br_register_panel_second_event_notify(void)
{
	void *cookie;

	cookie = panel_event_notifier_register(PANEL_EVENT_NOTIFICATION_SECONDARY,
				PANEL_EVENT_NOTIFIER_CLIENT_SECONDARY_THEIA_BRIGHT,
				g_bright_data.active_panel_second, bright_fb_notifier_callback, NULL);
	if (IS_ERR_OR_NULL(cookie)) {
		pr_warn("[bright_screen_check]: secondary panel_event_notifier_register failed: %ld\n",
			IS_ERR(cookie) ? PTR_ERR(cookie) : -EINVAL);
		return -1;
	}
	g_bright_data.cookie_second = cookie;
	return 0;
}
#endif

void bright_screen_check_init(void)
{
	BRIGHT_DEBUG_PRINTK("%s called\n", __func__);
	g_bright_data.status = BRIGHT_STATUS_INIT;
#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	g_bright_data.active_panel = NULL;
	g_bright_data.cookie = NULL;
#endif
	strscpy(g_bright_data.error_id, "null", sizeof(g_bright_data.error_id));

	if (!proc_create(PROC_BRIGHT_SWITCH, 0664, NULL, &bright_screen_cancel_proc_fops))
		pr_warn("[bright_screen_check]: brightSwitch proc node create failed\n");

	INIT_WORK(&g_bright_data.error_happen_work, bright_error_happen_work);
	timer_setup(&g_bright_data.timer, bright_timer_func, TIMER_DEFERRABLE);
	timer_setup(&g_recovery_data.timer, recovery_timer_func, TIMER_DEFERRABLE);
	g_bright_data.status = BRIGHT_STATUS_CHECK_ENABLE;
}

void bright_screen_exit(void)
{
	BRIGHT_DEBUG_PRINTK("%s called\n", __func__);
	remove_proc_entry(PROC_BRIGHT_SWITCH, NULL);
	del_timer_sync(&g_bright_data.timer);
	del_timer_sync(&g_recovery_data.timer);
	delete_timer_bright("FINISH_DRIVER_EXIT", true);
	cancel_work_sync(&g_bright_data.error_happen_work);
#if IS_ENABLED(CONFIG_DRM_PANEL_NOTIFY) || IS_ENABLED(CONFIG_QCOM_PANEL_EVENT_NOTIFIER)
	if (!IS_ERR_OR_NULL(g_bright_data.cookie)) {
		panel_event_notifier_unregister(g_bright_data.cookie);
		g_bright_data.cookie = NULL;
	}
	if (!IS_ERR_OR_NULL(g_bright_data.cookie_second)) {
		panel_event_notifier_unregister(g_bright_data.cookie_second);
		g_bright_data.cookie_second = NULL;
	}
#endif
}
