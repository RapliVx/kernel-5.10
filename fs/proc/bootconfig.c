// SPDX-License-Identifier: GPL-2.0
/*
 * /proc/bootconfig - Extra boot configuration
 */
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/printk.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/bootconfig.h>
#include <linux/slab.h>
#include <linux/uname_spoof.h>

static char *saved_boot_config;
static char *spoofed_boot_config;

static int boot_config_proc_show(struct seq_file *m, void *v)
{
	struct uname_spoof_identity identity;
	const char *config = saved_boot_config;

	if (spoofed_boot_config && uname_spoof_get_identity(&identity))
		config = spoofed_boot_config;
	if (config)
		seq_puts(m, config);
	return 0;
}

/* Return the required length when size is zero. */
static int __init copy_xbc_key_value_list(char *dst, size_t size, bool spoof)
{
	struct xbc_node *leaf, *vnode;
	const char *val, *override;
	size_t len = 0;
	char *key;
	int ret = 0;
	char q;

	key = kzalloc(XBC_KEYLEN_MAX, GFP_KERNEL);
	if (!key)
		return -ENOMEM;

	xbc_for_each_key_value(leaf, val) {
		ret = xbc_node_compose_key(leaf, key, XBC_KEYLEN_MAX);
		if (ret < 0)
			break;
		if (ret >= XBC_KEYLEN_MAX) {
			ret = -ENAMETOOLONG;
			break;
		}
		override = spoof ? uname_spoof_boot_value(key, ret) : NULL;
		ret = snprintf(dst && len < size ? dst + len : NULL, size > len ? size - len : 0,
			       "%s = ", key);
		if (ret < 0)
			break;
		len += ret;
		vnode = xbc_node_get_child(leaf);
		if (vnode) {
			xbc_array_for_each_value(vnode, val) {
				const char *value = override ? override : val;

				q = strchr(value, '"') ? '\'' : '"';
				ret = snprintf(dst && len < size ? dst + len : NULL,
					       size > len ? size - len : 0,
					       "%c%s%c%s", q, value, q,
					       xbc_node_is_array(vnode) ? ", " : "\n");
				if (ret < 0)
					goto out;
				len += ret;
			}
		} else {
			ret = snprintf(dst && len < size ? dst + len : NULL,
				       size > len ? size - len : 0, "\"\"\n");
			if (ret < 0)
				break;
			len += ret;
		}
	}
out:
	kfree(key);
	return ret < 0 ? ret : len;
}

static char * __init boot_config_snapshot(bool spoof)
{
	char *config;
	int len, ret;

	len = copy_xbc_key_value_list(NULL, 0, spoof);
	if (len <= 0)
		return len ? ERR_PTR(len) : NULL;
	config = kzalloc(len + 1, GFP_KERNEL);
	if (!config)
		return ERR_PTR(-ENOMEM);
	ret = copy_xbc_key_value_list(config, len + 1, spoof);
	if (ret < 0 || ret != len) {
		kfree(config);
		return ERR_PTR(ret < 0 ? ret : -EINVAL);
	}
	return config;
}

static int __init proc_boot_config_init(void)
{
	int ret;

	saved_boot_config = boot_config_snapshot(false);
	if (IS_ERR(saved_boot_config))
		return PTR_ERR(saved_boot_config);
	if (IS_ENABLED(CONFIG_UNAME_SPOOF_BOOT_VIEW)) {
		spoofed_boot_config = boot_config_snapshot(true);
		if (IS_ERR(spoofed_boot_config)) {
			ret = PTR_ERR(spoofed_boot_config);
			goto free_config;
		}
	}
	if (!proc_create_single("bootconfig", 0, NULL, boot_config_proc_show)) {
		ret = -ENOMEM;
		kfree(spoofed_boot_config);
		goto free_config;
	}
	return 0;
free_config:
	kfree(saved_boot_config);
	return ret;
}
fs_initcall(proc_boot_config_init);
