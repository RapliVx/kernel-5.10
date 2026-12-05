// SPDX-License-Identifier: GPL-2.0
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/utsname.h>
#include <linux/uname_spoof.h>

static int version_proc_show(struct seq_file *m, void *v)
{
#ifdef CONFIG_UNAME_SPOOF_PROC
	struct uname_spoof_identity identity;
	const struct uname_spoof_build_info *build = &uname_spoof_build_info;
	char sysname[__NEW_UTS_LEN + 1];

	if (uname_spoof_get_identity(&identity)) {
		down_read(&uts_sem);
		memcpy(sysname, utsname()->sysname, sizeof(sysname));
		up_read(&uts_sem);
		seq_printf(m, "%s version %s (%s@%s) (%s) %s\n", sysname,
			   identity.release,
			   identity.build_user[0] && identity.build_host[0] ?
			   identity.build_user : build->user,
			   identity.build_user[0] && identity.build_host[0] ?
			   identity.build_host : build->host,
			   build->compiler, identity.version);
		return 0;
	}
#endif
	seq_printf(m, linux_proc_banner,
		utsname()->sysname,
		utsname()->release,
		utsname()->version);
	return 0;
}

static int __init proc_version_init(void)
{
	proc_create_single("version", 0, NULL, version_proc_show);
	return 0;
}
fs_initcall(proc_version_init);
