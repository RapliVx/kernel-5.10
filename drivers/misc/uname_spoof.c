// SPDX-License-Identifier: GPL-2.0-only
#include <linux/capability.h>
#include <linux/ctype.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/uname_spoof.h>

#define SPOOF_MAX_TARGETS	16
#define SPOOF_TARGET_LEN	128
#define SPOOF_PARENT_DEPTH	3

struct spoof_target {
	char name[SPOOF_TARGET_LEN];
	size_t len;
	bool prefix;
	bool package;
};

struct spoof_policy {
	struct rcu_head rcu;
	refcount_t refs;
	bool enabled;
	unsigned int nr_targets;
	struct uname_spoof_identity identity;
	struct spoof_target targets[SPOOF_MAX_TARGETS];
};

static struct spoof_policy __rcu *spoof_policy;
#ifdef CONFIG_SYSFS
static DEFINE_MUTEX(spoof_lock);
#endif

static struct spoof_policy *spoof_policy_get(void)
{
	struct spoof_policy *policy;

	rcu_read_lock();
	policy = rcu_dereference(spoof_policy);
	if (policy)
		refcount_inc(&policy->refs);
	rcu_read_unlock();
	return policy;
}

static void spoof_policy_put(struct spoof_policy *policy)
{
	if (policy && refcount_dec_and_test(&policy->refs))
		kfree(policy);
}

#ifdef CONFIG_SYSFS
static void spoof_policy_retire(struct rcu_head *rcu)
{
	struct spoof_policy *policy = container_of(rcu, struct spoof_policy, rcu);

	/* Keep the publication reference until readers can acquire their own. */
	spoof_policy_put(policy);
}
#endif

static bool spoof_name_matches(const struct spoof_policy *policy,
			       const char *name, bool parent)
{
	unsigned int i;

	for (i = 0; i < policy->nr_targets; i++) {
		const struct spoof_target *target = &policy->targets[i];

		/* Zygote rules apply to zygote itself, not every child app. */
		if (parent && !target->package)
			continue;
		if (strncmp(name, target->name, target->len))
			continue;
		if (target->prefix || !name[target->len] ||
		    (target->package && name[target->len] == ':'))
			return true;
	}
	return false;
}

static bool spoof_task_matches(const struct spoof_policy *policy,
			       struct task_struct *task, bool parent)
{
	char comm[TASK_COMM_LEN];
	char name[SPOOF_TARGET_LEN + 1];
	int len;

	get_task_comm(comm, task);
	if (spoof_name_matches(policy, comm, parent))
		return true;

	len = get_cmdline(task, name, SPOOF_TARGET_LEN);
	if (len <= 0)
		return false;
	name[len] = '\0';
	return spoof_name_matches(policy, name, parent);
}

static bool spoof_current_matches(const struct spoof_policy *policy)
{
	struct task_struct *task = current;
	unsigned int depth;
	bool matched = false;

	get_task_struct(task);
	for (depth = 0; depth <= SPOOF_PARENT_DEPTH; depth++) {
		struct task_struct *parent;

		if (spoof_task_matches(policy, task, depth != 0)) {
			matched = true;
			break;
		}
		if (depth == SPOOF_PARENT_DEPTH)
			break;

		rcu_read_lock();
		parent = rcu_dereference(task->real_parent);
		if (parent == task || task_pid_nr(parent) <= 1) {
			rcu_read_unlock();
			break;
		}
		get_task_struct(parent);
		rcu_read_unlock();
		put_task_struct(task);
		task = parent;
	}
	put_task_struct(task);
	return matched;
}

bool uname_spoof_get_identity(struct uname_spoof_identity *identity)
{
	struct spoof_policy *policy = spoof_policy_get();
	bool matched = false;

	if (policy && policy->enabled && policy->identity.release[0] &&
	    policy->identity.version[0] && policy->nr_targets &&
	    spoof_current_matches(policy)) {
		*identity = policy->identity;
		matched = true;
	}
	spoof_policy_put(policy);
	return matched;
}

void uname_spoof_apply(char *release, char *version, size_t size)
{
	struct uname_spoof_identity identity;

	if (!uname_spoof_get_identity(&identity))
		return;
	memset(release, 0, size);
	memset(version, 0, size);
	strscpy(release, identity.release, size);
	strscpy(version, identity.version, size);
}

static int spoof_set_string(char *dst, const char *src, size_t count,
			    bool spaces)
{
	size_t i;

	if (count && src[count - 1] == '\n')
		count--;
	if (count > __NEW_UTS_LEN)
		return -E2BIG;
	for (i = 0; i < count; i++) {
		if (src[i] < '!' || src[i] > '~') {
			if (!spaces || src[i] != ' ')
				return -EINVAL;
		}
	}
	memset(dst, 0, __NEW_UTS_LEN + 1);
	memcpy(dst, src, count);
	return 0;
}

static int spoof_parse_targets(struct spoof_policy *policy, const char *buf,
			       size_t count, const char *separators)
{
	char *input, *pos, *name;
	int ret = 0;

	if (count >= PAGE_SIZE || memchr(buf, '\0', count))
		return -EINVAL;
	input = kmemdup_nul(buf, count, GFP_KERNEL);
	if (!input)
		return -ENOMEM;
	policy->nr_targets = 0;
	memset(policy->targets, 0, sizeof(policy->targets));
	pos = strim(input);
	if (!*pos)
		goto out;
	while ((name = strsep(&pos, separators)) != NULL) {
		struct spoof_target *target;
		size_t len = strlen(name), i;

		if (!len || len >= SPOOF_TARGET_LEN) {
			ret = -EINVAL;
			goto out;
		}
		if (policy->nr_targets == SPOOF_MAX_TARGETS) {
			ret = -E2BIG;
			goto out;
		}
		target = &policy->targets[policy->nr_targets];
		if (name[len - 1] == '*') {
			target->prefix = true;
			len--;
		}
		if (!len) {
			ret = -EINVAL;
			goto out;
		}
		for (i = 0; i < len; i++) {
			if (!isalnum(name[i]) && name[i] != '.' &&
			    name[i] != '_' && name[i] != '-' && name[i] != ':') {
				ret = -EINVAL;
				goto out;
			}
		}
		memcpy(target->name, name, len);
		target->len = len;
		target->package = !!memchr(name, '.', len);
		policy->nr_targets++;
	}
out:
	kfree(input);
	return ret;
}

#ifdef CONFIG_UNAME_SPOOF_BOOT_VIEW
const char *uname_spoof_boot_value(const char *key, size_t len)
{
	static const struct {
		const char *key;
		const char *value;
	} values[] = {
		{ "androidboot.verifiedbootstate",
		  CONFIG_UNAME_SPOOF_BOOT_VERIFIED_STATE },
		{ "androidboot.flash.locked",
		  CONFIG_UNAME_SPOOF_BOOT_FLASH_LOCKED },
		{ "androidboot.vbmeta.device_state",
		  CONFIG_UNAME_SPOOF_BOOT_DEVICE_STATE },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(values); i++) {
		if (strlen(values[i].key) == len &&
		    !strncmp(key, values[i].key, len))
			return values[i].value;
	}
	return NULL;
}

static size_t spoof_render_cmdline(const char *source, char *dest)
{
	const char *p = source;
	size_t total = 0;
	bool arguments = false;

	while (*p) {
		const char *start = p, *end, *key, *equal, *value = NULL;
		bool quoted = false, value_quoted;
		size_t len, prefix;

		if (isspace(*p)) {
			if (dest)
				dest[total] = *p;
			total++;
			p++;
			continue;
		}
		do {
			if (*p == '"')
				quoted = !quoted;
			p++;
		} while (*p && (quoted || !isspace(*p)));
		end = p;
		len = end - start;
		if ((len == 2 && !memcmp(start, "--", 2)) ||
		    (len == 4 && !memcmp(start, "\"--\"", 4)))
			arguments = true;
		key = start + (*start == '"');
		equal = memchr(key, '=', end - key);
		if (!arguments && !quoted && equal)
			value = uname_spoof_boot_value(key, equal - key);
		if (!value) {
			if (dest)
				memcpy(dest + total, start, len);
			total += len;
			continue;
		}
		value_quoted = equal + 1 < end && equal[1] == '"';
		prefix = equal + 1 - start + value_quoted;
		if (dest)
			memcpy(dest + total, start, prefix);
		total += prefix;
		len = strlen(value);
		if (dest)
			memcpy(dest + total, value, len);
		total += len;
		if (*start == '"' || value_quoted) {
			if (dest)
				dest[total] = '"';
			total++;
		}
	}
	return total;
}

char *uname_spoof_build_cmdline(const char *source)
{
	size_t len = spoof_render_cmdline(source, NULL);
	char *dest;

	dest = kmalloc(len + 1, GFP_KERNEL);
	if (!dest)
		return ERR_PTR(-ENOMEM);
	spoof_render_cmdline(source, dest);
	dest[len] = '\0';
	return dest;
}

static bool __init spoof_boot_valid(void)
{
	const char *state = CONFIG_UNAME_SPOOF_BOOT_VERIFIED_STATE;
	const char *locked = CONFIG_UNAME_SPOOF_BOOT_FLASH_LOCKED;
	const char *device = CONFIG_UNAME_SPOOF_BOOT_DEVICE_STATE;
	bool is_locked = !strcmp(locked, "1");

	if (strcmp(locked, "0") && !is_locked)
		return false;
	if (strcmp(device, is_locked ? "locked" : "unlocked"))
		return false;
	if (!strcmp(state, "green") || !strcmp(state, "yellow"))
		return is_locked;
	if (!strcmp(state, "orange"))
		return !is_locked;
	return !strcmp(state, "red");
}
#endif

static int __init uname_spoof_init(void)
{
	struct spoof_policy *policy;
	int ret;

	BUILD_BUG_ON(sizeof(CONFIG_UNAME_SPOOF_RELEASE) > __NEW_UTS_LEN + 1);
	BUILD_BUG_ON(sizeof(CONFIG_UNAME_SPOOF_VERSION) > __NEW_UTS_LEN + 1);
	BUILD_BUG_ON(!!(sizeof(CONFIG_UNAME_SPOOF_RELEASE) - 1) !=
		     !!(sizeof(CONFIG_UNAME_SPOOF_VERSION) - 1));
	policy = kzalloc(sizeof(*policy), GFP_KERNEL);
	if (!policy)
		return -ENOMEM;
	ret = spoof_set_string(policy->identity.release,
			       CONFIG_UNAME_SPOOF_RELEASE,
			       strlen(CONFIG_UNAME_SPOOF_RELEASE), false);
	if (ret)
		goto out;
	ret = spoof_set_string(policy->identity.version,
			       CONFIG_UNAME_SPOOF_VERSION,
			       strlen(CONFIG_UNAME_SPOOF_VERSION), true);
	if (ret)
		goto out;
#ifdef CONFIG_UNAME_SPOOF_PROC
	BUILD_BUG_ON(sizeof(CONFIG_UNAME_SPOOF_BUILD_USER) > __NEW_UTS_LEN + 1);
	BUILD_BUG_ON(sizeof(CONFIG_UNAME_SPOOF_BUILD_HOST) > __NEW_UTS_LEN + 1);
	BUILD_BUG_ON(!!(sizeof(CONFIG_UNAME_SPOOF_BUILD_USER) - 1) !=
		     !!(sizeof(CONFIG_UNAME_SPOOF_BUILD_HOST) - 1));
	ret = spoof_set_string(policy->identity.build_user,
			       CONFIG_UNAME_SPOOF_BUILD_USER,
			       strlen(CONFIG_UNAME_SPOOF_BUILD_USER), false);
	if (ret)
		goto out;
	ret = spoof_set_string(policy->identity.build_host,
			       CONFIG_UNAME_SPOOF_BUILD_HOST,
			       strlen(CONFIG_UNAME_SPOOF_BUILD_HOST), false);
	if (ret)
		goto out;
#endif
#ifdef CONFIG_UNAME_SPOOF_BOOT_VIEW
	if (!spoof_boot_valid()) {
		ret = -EINVAL;
		goto out;
	}
#endif
	ret = spoof_parse_targets(policy, CONFIG_UNAME_SPOOF_TARGETS,
				  strlen(CONFIG_UNAME_SPOOF_TARGETS), ",");
	if (ret)
		goto out;
	refcount_set(&policy->refs, 1);
	policy->enabled = policy->identity.release[0] != '\0';
	rcu_assign_pointer(spoof_policy, policy);
	return 0;
out:
	pr_err("uname_spoof: invalid initial policy: %d\n", ret);
	kfree(policy);
	return ret;
}
early_initcall(uname_spoof_init);

#ifdef CONFIG_SYSFS
enum spoof_field {
	SPOOF_ENABLED,
	SPOOF_RELEASE,
	SPOOF_VERSION,
	SPOOF_TARGETS,
	SPOOF_BUILD_USER,
	SPOOF_BUILD_HOST,
};

struct spoof_attribute {
	struct kobj_attribute attr;
	enum spoof_field field;
};

static char *spoof_field_string(struct spoof_policy *policy,
				enum spoof_field field)
{
	switch (field) {
	case SPOOF_RELEASE:
		return policy->identity.release;
	case SPOOF_VERSION:
		return policy->identity.version;
	case SPOOF_BUILD_USER:
		return policy->identity.build_user;
	case SPOOF_BUILD_HOST:
		return policy->identity.build_host;
	default:
		return NULL;
	}
}

static ssize_t spoof_show(struct kobject *kobj, struct kobj_attribute *attr,
			  char *buf)
{
	struct spoof_attribute *attribute =
		container_of(attr, struct spoof_attribute, attr);
	struct spoof_policy *policy = spoof_policy_get();
	ssize_t len = 0;
	unsigned int i;

	if (!policy)
		return -ENODEV;
	if (attribute->field == SPOOF_ENABLED) {
		len = sysfs_emit(buf, "%u\n", policy->enabled);
	} else if (attribute->field == SPOOF_TARGETS) {
		for (i = 0; i < policy->nr_targets; i++)
			len += sysfs_emit_at(buf, len, "%s%s\n",
					     policy->targets[i].name,
					     policy->targets[i].prefix ? "*" : "");
	} else {
		len = sysfs_emit(buf, "%s\n",
				 spoof_field_string(policy, attribute->field));
	}
	spoof_policy_put(policy);
	return len;
}

static ssize_t spoof_store(struct kobject *kobj, struct kobj_attribute *attr,
			   const char *buf, size_t count)
{
	struct spoof_attribute *attribute =
		container_of(attr, struct spoof_attribute, attr);
	struct spoof_policy *old, *policy;
	int ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (memchr(buf, '\0', count))
		return -EINVAL;
	mutex_lock(&spoof_lock);
	old = rcu_dereference_protected(spoof_policy,
					lockdep_is_held(&spoof_lock));
	if (!old) {
		ret = -ENODEV;
		goto unlock;
	}
	policy = kzalloc(sizeof(*policy), GFP_KERNEL);
	if (!policy) {
		ret = -ENOMEM;
		goto unlock;
	}
	policy->enabled = old->enabled;
	policy->nr_targets = old->nr_targets;
	policy->identity = old->identity;
	memcpy(policy->targets, old->targets, sizeof(policy->targets));
	if (attribute->field == SPOOF_ENABLED) {
		ret = kstrtobool(buf, &policy->enabled);
		if (!ret && policy->enabled &&
		    (!policy->identity.release[0] || !policy->identity.version[0]))
			ret = -EINVAL;
	} else if (attribute->field == SPOOF_TARGETS) {
		ret = spoof_parse_targets(policy, buf, count, "\n");
	} else {
		ret = spoof_set_string(spoof_field_string(policy, attribute->field),
				       buf, count, attribute->field == SPOOF_VERSION);
	}
	if (!ret && policy->enabled &&
	    (!policy->identity.release[0] || !policy->identity.version[0] ||
	     !!policy->identity.build_user[0] != !!policy->identity.build_host[0]))
		ret = -EINVAL;
	if (ret) {
		kfree(policy);
		goto unlock;
	}
	refcount_set(&policy->refs, 1);
	rcu_assign_pointer(spoof_policy, policy);
	call_rcu(&old->rcu, spoof_policy_retire);
unlock:
	mutex_unlock(&spoof_lock);
	return ret ? ret : count;
}

#define SPOOF_ATTR(_name, _field) \
	static struct spoof_attribute _name##_attr = { \
		.attr = __ATTR(_name, 0600, spoof_show, spoof_store), \
		.field = _field, \
	}

SPOOF_ATTR(enabled, SPOOF_ENABLED);
SPOOF_ATTR(release, SPOOF_RELEASE);
SPOOF_ATTR(version, SPOOF_VERSION);
SPOOF_ATTR(targets, SPOOF_TARGETS);
#ifdef CONFIG_UNAME_SPOOF_PROC
SPOOF_ATTR(build_user, SPOOF_BUILD_USER);
SPOOF_ATTR(build_host, SPOOF_BUILD_HOST);
#endif

static struct attribute *spoof_attrs[] = {
	&enabled_attr.attr.attr,
	&release_attr.attr.attr,
	&version_attr.attr.attr,
	&targets_attr.attr.attr,
#ifdef CONFIG_UNAME_SPOOF_PROC
	&build_user_attr.attr.attr,
	&build_host_attr.attr.attr,
#endif
	NULL,
};

static const struct attribute_group spoof_attr_group = {
	.attrs = spoof_attrs,
};

static int __init uname_spoof_sysfs_init(void)
{
	struct kobject *kobj;
	int ret;

	if (!rcu_access_pointer(spoof_policy))
		return -ENODEV;
	kobj = kobject_create_and_add("uname_spoof", kernel_kobj);
	if (!kobj)
		return -ENOMEM;
	ret = sysfs_create_group(kobj, &spoof_attr_group);
	if (ret)
		kobject_put(kobj);
	return ret;
}
device_initcall(uname_spoof_sysfs_init);
#endif
