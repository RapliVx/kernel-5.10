/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_UNAME_SPOOF_H
#define _LINUX_UNAME_SPOOF_H

#include <linux/stddef.h>
#include <linux/types.h>
#include <uapi/linux/utsname.h>

struct uname_spoof_identity {
	char release[__NEW_UTS_LEN + 1];
	char version[__NEW_UTS_LEN + 1];
	char build_user[__NEW_UTS_LEN + 1];
	char build_host[__NEW_UTS_LEN + 1];
};

#ifdef CONFIG_UNAME_SPOOF
bool uname_spoof_get_identity(struct uname_spoof_identity *identity);
void uname_spoof_apply(char *release, char *version, size_t size);
#else
static inline bool
uname_spoof_get_identity(struct uname_spoof_identity *identity)
{
	return false;
}

static inline void uname_spoof_apply(char *release, char *version, size_t size)
{
}
#endif

#ifdef CONFIG_UNAME_SPOOF_PROC
struct uname_spoof_build_info {
	const char *user;
	const char *host;
	const char *compiler;
};

extern const struct uname_spoof_build_info uname_spoof_build_info;
#endif

#ifdef CONFIG_UNAME_SPOOF_BOOT_VIEW
const char *uname_spoof_boot_value(const char *key, size_t len);
char *uname_spoof_build_cmdline(const char *source);
#else
static inline const char *uname_spoof_boot_value(const char *key, size_t len)
{
	return NULL;
}

static inline char *uname_spoof_build_cmdline(const char *source)
{
	return NULL;
}
#endif

#endif /* _LINUX_UNAME_SPOOF_H */
