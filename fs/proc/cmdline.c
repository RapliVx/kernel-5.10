// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/err.h>
#include <linux/slab.h>
#include <linux/uname_spoof.h>

static char *spoofed_command_line;

static int cmdline_proc_show(struct seq_file *m, void *v)
{
	struct uname_spoof_identity identity;
	const char *cmdline = saved_command_line;

	if (spoofed_command_line && uname_spoof_get_identity(&identity))
		cmdline = spoofed_command_line;
	seq_puts(m, cmdline);
	seq_putc(m, '\n');
	return 0;
}

static int __init proc_cmdline_init(void)
{
	if (IS_ENABLED(CONFIG_UNAME_SPOOF_BOOT_VIEW)) {
		spoofed_command_line =
			uname_spoof_build_cmdline(saved_command_line);
		if (IS_ERR(spoofed_command_line))
			return PTR_ERR(spoofed_command_line);
	}
	if (!proc_create_single("cmdline", 0, NULL, cmdline_proc_show)) {
		kfree(spoofed_command_line);
		return -ENOMEM;
	}
	return 0;
}
fs_initcall(proc_cmdline_init);
