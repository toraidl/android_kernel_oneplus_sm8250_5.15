// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2018-2020 Oplus. All rights reserved.
 */
/*
 * Description: escape mode Kernel Driver
 * Version: 1.0
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/types.h>

static bool escape_mode_enable;
static struct proc_dir_entry *escape_mode_entry;

static bool bootargs_has_escape_mode(const char *bootargs)
{
	const char *p = bootargs;
	const char *key = "escape_mode=1";
	size_t key_len = strlen(key);

	while ((p = strstr(p, key)) != NULL) {
		bool start_ok = (p == bootargs || p[-1] == ' ' || p[-1] == '\t');
		char end = p[key_len];
		bool end_ok = (end == '\0' || end == ' ' || end == '\t' || end == '\n');

		if (start_ok && end_ok)
			return true;
		p += key_len;
	}

	return false;
}

static void check_escape_mode(void)
{
	struct device_node *of_chosen;
	const char *bootargs = NULL;

	of_chosen = of_find_node_by_path("/chosen");
	if (!of_chosen)
		return;

	if (!of_property_read_string(of_chosen, "bootargs", &bootargs) && bootargs)
		escape_mode_enable = bootargs_has_escape_mode(bootargs);

	of_node_put(of_chosen);
}

static int escape_mode_show(struct seq_file *m, void *v)
{
	seq_printf(m, "%x\n", escape_mode_enable ? 1 : 0);
	return 0;
}

static int escape_mode_open(struct inode *inode, struct file *file)
{
	return single_open(file, escape_mode_show, inode->i_private);
}

static const struct proc_ops escape_mode_fops = {
	.proc_open	= escape_mode_open,
	.proc_read	= seq_read,
	.proc_lseek	= seq_lseek,
	.proc_release	= single_release,
};

static int __init oplus_escape_mode_init(void)
{
	check_escape_mode();

	escape_mode_entry = proc_create("escape_mode", 0444, NULL, &escape_mode_fops);
	if (!escape_mode_entry) {
		pr_err("escape_mode proc node create fail\n");
		return -ENOMEM;
	}

	return 0;
}

static void __exit oplus_escape_mode_exit(void)
{
	proc_remove(escape_mode_entry);
	escape_mode_entry = NULL;
}

module_init(oplus_escape_mode_init);
module_exit(oplus_escape_mode_exit);

MODULE_DESCRIPTION("OPLUS escape mode");
MODULE_LICENSE("GPL v2");
