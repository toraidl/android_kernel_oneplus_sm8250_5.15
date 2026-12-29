/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (c) 2021, OPLUS Technologies Inc. All rights reserved.
 * Description: last_boot_reason Kernel Driver
 */
#include <linux/version.h>
#include <asm/ftrace.h>
#include "last_boot_reason.h"

#define LAST_BOOT_REASON_MAX_SIZE 512

#define LAST_BOOT_REASON_PRINTK(a, arg...) \
	pr_info("[Last_Boot_Reason]: " a, ##arg)

#define BUF_SIZE 512
#define MAX_STACK_FRAMES 32
#define TARGET_DEV_BLOCK "/dev/block/by-name/oplusreserve1"
#define OPLUS_RESERVE1_SHUDOWN_KERNEL_UFS_START  (1180 * 4096 + 2048)
#define OPLUS_RESERVE1_SHUDOWN_KERNEL_EMMC_START (9076 * 512 + 512)
#define SHUTDOWN_KERNEL_MAGIC "KERNEL_SHD:"

static DEFINE_MUTEX(lbr_lock);
static bool ufs_flag = true;
static char global_buffer[LAST_BOOT_REASON_MAX_SIZE];
static bool shutdown_recorder_enable;

void set_device_type_for_mmc(void)
{
	ufs_flag = false;
}
EXPORT_SYMBOL(set_device_type_for_mmc);

/* Record task name and stack frames into oplusreserve1 on non-init reboot/shutdown. */
static int reboot_callback_func(struct notifier_block *nb,
				unsigned long mode, void *cmd)
{
	void *call = NULL;
	unsigned int i = 0;
	char write_buf[BUF_SIZE] = {0};
	int len = 0, total_len = 0, ret = 0;
	struct block_device *bdev = NULL;
	struct kiocb kiocb;
	struct iov_iter iter;
	struct kvec iov;
	const struct file_operations f_op = {};
	struct file dev_map_file;

	/* init triggers normal shutdown/reboot; skip dumping stack. */
	if (current->pid == 1)
		return NOTIFY_DONE;

	len = scnprintf(write_buf, sizeof(write_buf),
			current->mm ? "%s\n%d:%s\n" : "%s\n%d:[%s]\n",
			SHUTDOWN_KERNEL_MAGIC, current->pid, current->comm);
	total_len = len;

	while (i < MAX_STACK_FRAMES && total_len < BUF_SIZE - 1) {
		call = return_address(i);
		if (!call)
			break;
		len = scnprintf(write_buf + total_len,
				sizeof(write_buf) - total_len, "%pS\n", call);
		if (len <= 0)
			break;
		total_len += len;
		i++;
	}

	bdev = blkdev_get_by_path(TARGET_DEV_BLOCK, FMODE_READ | FMODE_WRITE, NULL);
	if (IS_ERR_OR_NULL(bdev)) {
		pr_warn("[Last_Boot_Reason]: %s unavailable (%ld), skipping record\n",
			TARGET_DEV_BLOCK, IS_ERR(bdev) ? PTR_ERR(bdev) : -ENODEV);
		return NOTIFY_DONE;
	}

	memset(&dev_map_file, 0, sizeof(struct file));
	dev_map_file.f_mapping = bdev->bd_inode->i_mapping;
	dev_map_file.f_flags = O_DSYNC | __O_SYNC | O_NOATIME;
	dev_map_file.f_inode = bdev->bd_inode;
	dev_map_file.f_op = &f_op;

	init_sync_kiocb(&kiocb, &dev_map_file);
	kiocb.ki_pos = ufs_flag ? OPLUS_RESERVE1_SHUDOWN_KERNEL_UFS_START :
				  OPLUS_RESERVE1_SHUDOWN_KERNEL_EMMC_START;
	iov.iov_base = write_buf;
	iov.iov_len = total_len;
	iov_iter_kvec(&iter, WRITE, &iov, 1, total_len);

	ret = generic_write_checks(&kiocb, &iter);
	if (ret <= 0) {
		pr_warn("[Last_Boot_Reason]: generic_write_checks failed: %d\n", ret);
		goto out_put;
	}

	ret = generic_perform_write(&dev_map_file, &iter, kiocb.ki_pos);
	if (ret <= 0) {
		pr_warn("[Last_Boot_Reason]: generic_perform_write failed: %d\n", ret);
		goto out_put;
	}

	ret = file_write_and_wait_range(&dev_map_file, kiocb.ki_pos,
					kiocb.ki_pos + ret - 1);
	if (ret) {
		pr_warn("[Last_Boot_Reason]: file_write_and_wait_range failed: %d\n", ret);
		goto out_put;
	}
	ret = blkdev_issue_flush(bdev);
	if (ret && ret != -EOPNOTSUPP)
		pr_warn("[Last_Boot_Reason]: blkdev_issue_flush failed: %d\n", ret);

out_put:
	blkdev_put(bdev, FMODE_READ | FMODE_WRITE);
	return NOTIFY_DONE;
}

static ssize_t last_boot_reason_write(struct file *file, const char __user *buf,
				      size_t count, loff_t *off)
{
	size_t n = min_t(size_t, count, LAST_BOOT_REASON_MAX_SIZE - 1);

	mutex_lock(&lbr_lock);
	if (copy_from_user(global_buffer, buf, n)) {
		mutex_unlock(&lbr_lock);
		pr_warn("[Last_Boot_Reason]: %s: copy_from_user failed\n", __func__);
		return -EFAULT;
	}
	global_buffer[n] = '\0';
	mutex_unlock(&lbr_lock);

	return count;
}

static ssize_t last_boot_reason_read(struct file *file, char __user *buf,
				     size_t count, loff_t *off)
{
	char page[LAST_BOOT_REASON_MAX_SIZE];
	int len;

	mutex_lock(&lbr_lock);
	len = scnprintf(page, sizeof(page), "%s", global_buffer);
	mutex_unlock(&lbr_lock);

	return simple_read_from_buffer(buf, count, off, page, len);
}

static struct notifier_block monitor_reboot_nb = {
	.notifier_call = reboot_callback_func,
};

static ssize_t shutdown_recorder_trigger(struct file *filp, const char __user *ubuf,
					 size_t cnt, loff_t *data)
{
	char buf[64];
	int val = 0;
	int ret = 0;

	if (cnt >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, cnt))
		return -EFAULT;

	buf[cnt] = '\0';
	ret = kstrtoint(buf, 0, &val);
	if (ret < 0)
		return ret;

	mutex_lock(&lbr_lock);
	if (val && !shutdown_recorder_enable) {
		ret = register_reboot_notifier(&monitor_reboot_nb);
		if (ret) {
			pr_err("[Last_Boot_Reason]: register_reboot_notifier failed: %d\n", ret);
		} else {
			shutdown_recorder_enable = true;
			pr_info("[Last_Boot_Reason]: shutdown_recorder enabled\n");
		}
	} else if (!val && shutdown_recorder_enable) {
		ret = unregister_reboot_notifier(&monitor_reboot_nb);
		if (ret) {
			pr_err("[Last_Boot_Reason]: unregister_reboot_notifier failed: %d\n", ret);
		} else {
			shutdown_recorder_enable = false;
			pr_info("[Last_Boot_Reason]: shutdown_recorder disabled\n");
		}
	}
	mutex_unlock(&lbr_lock);

	return ret < 0 ? ret : cnt;
}

static ssize_t shutdown_recorder_show(struct file *file, char __user *buf,
				      size_t count, loff_t *off)
{
	char page[64];
	int len;

	mutex_lock(&lbr_lock);
	len = scnprintf(page, sizeof(page),
			"=== shutdown_recorder_enable:%d ===\n",
			shutdown_recorder_enable);
	mutex_unlock(&lbr_lock);

	return simple_read_from_buffer(buf, count, off, page, len);
}

static const struct proc_ops last_boot_reason_fops = {
	.proc_read = last_boot_reason_read,
	.proc_write = last_boot_reason_write,
	.proc_lseek = default_llseek,
};

static const struct proc_ops shutdown_recorder_fops = {
	.proc_read = shutdown_recorder_show,
	.proc_write = shutdown_recorder_trigger,
	.proc_lseek = default_llseek,
};

static int __init init_last_boot_reason(void)
{
	struct proc_dir_entry *pe;

	LAST_BOOT_REASON_PRINTK("last_boot_reason init\n");

	pe = proc_create("last_boot_reason", 0666, NULL, &last_boot_reason_fops);
	if (!pe) {
		pr_err("[Last_Boot_Reason]: Failed to register last_boot_reason interface\n");
		return -ENOMEM;
	}

	pe = proc_create("shutdown_recorder", 0664, NULL, &shutdown_recorder_fops);
	if (!pe) {
		pr_err("[Last_Boot_Reason]: Failed to register shutdown_recorder interface\n");
		remove_proc_entry("last_boot_reason", NULL);
		return -ENOMEM;
	}

	return 0;
}

static void __exit exit_last_boot_reason(void)
{
	mutex_lock(&lbr_lock);
	if (shutdown_recorder_enable) {
		unregister_reboot_notifier(&monitor_reboot_nb);
		shutdown_recorder_enable = false;
	}
	mutex_unlock(&lbr_lock);

	remove_proc_entry("shutdown_recorder", NULL);
	remove_proc_entry("last_boot_reason", NULL);
	LAST_BOOT_REASON_PRINTK("last_boot_reason exit\n");
}

module_init(init_last_boot_reason);
module_exit(exit_last_boot_reason);

#ifdef MODULE
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
MODULE_DESCRIPTION("OPLUS last_boot_reason");
MODULE_LICENSE("GPL v2");
