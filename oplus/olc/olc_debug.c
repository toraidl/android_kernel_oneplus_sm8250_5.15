// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018-2020 Oplus. All rights reserved.
 */
#define pr_fmt(fmt) "[olc] " fmt

#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <soc/oplus/dft/olc.h>

static struct proc_dir_entry *olc_proc_dir;

static ssize_t proc_generate_exception_read(struct file *file,
					    char __user *buf, size_t size,
					    loff_t *ppos)
{
	return 0;
}

static ssize_t proc_generate_exception_write(struct file *file,
					     const char __user *buf, size_t size,
					     loff_t *ppos)
{
	char msg[256];
	char *instr;
	char *token;
	char *value;
	struct exception_info exp;

	if (size < 5 || size >= sizeof(msg)) {
		pr_err("%s size should be >= 5 and < %zu bytes\n",
		       __func__, sizeof(msg));
		return -EINVAL;
	}

	if (!buf)
		return -EINVAL;

	memset(msg, 0, sizeof(msg));
	if (copy_from_user(msg, buf, size)) {
		pr_err("%s unable to read message\n", __func__);
		return -EFAULT;
	}

	memset(&exp, 0, sizeof(exp));
	msg[size] = '\0';
	instr = msg;
	while ((token = strsep(&instr, ",")) != NULL) {
		value = strchr(token, '=');
		if (!value)
			continue;
		value++;

		if (strncmp(token, "id=", 3) == 0) {
			if (kstrtou32(value, 16, &exp.exceptionId))
				pr_debug("%s invalid id: %s\n", __func__, value);
		} else if (strncmp(token, "time=", 5) == 0) {
			if (kstrtou64(value, 10, &exp.time))
				pr_debug("%s invalid time: %s\n", __func__, value);
		} else if (strncmp(token, "level=", 6) == 0) {
			if (kstrtou32(value, 10, &exp.level))
				pr_debug("%s invalid level: %s\n", __func__, value);
		} else if (strncmp(token, "exceptionType=", 14) == 0) {
			if (kstrtou32(value, 10, &exp.exceptionType))
				pr_debug("%s invalid exceptionType: %s\n", __func__, value);
		} else if (strncmp(token, "atomicLogs=", 11) == 0) {
			if (kstrtou64(value, 10, &exp.atomicLogs))
				pr_debug("%s invalid atomicLogs: %s\n", __func__, value);
		} else if (strncmp(token, "logParams=", 10) == 0) {
			strscpy(exp.logParams, value, sizeof(exp.logParams));
		}
	}

	if (exp.exceptionId != 0 && olc_raise_exception(&exp) < 0)
		pr_debug("olc_raise_exception failed\n");

	return size;
}

static const struct proc_ops proc_generate_exception_fops = {
	.proc_read	= proc_generate_exception_read,
	.proc_write	= proc_generate_exception_write,
	.proc_lseek	= noop_llseek,
};

int olc_proc_debug_init(void)
{
	olc_proc_dir = proc_mkdir("olc", NULL);
	if (!olc_proc_dir) {
		pr_err("proc_mkdir olc failed\n");
		return -ENOMEM;
	}

	if (!proc_create("generate-exception", 0600, olc_proc_dir,
			 &proc_generate_exception_fops)) {
		pr_err("proc_create generate-exception failed\n");
		proc_remove(olc_proc_dir);
		olc_proc_dir = NULL;
		return -ENOMEM;
	}

	return 0;
}

int olc_proc_debug_done(void)
{
	if (olc_proc_dir) {
		remove_proc_entry("generate-exception", olc_proc_dir);
		proc_remove(olc_proc_dir);
		olc_proc_dir = NULL;
	}
	return 0;
}
