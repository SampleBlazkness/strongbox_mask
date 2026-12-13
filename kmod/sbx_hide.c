// SPDX-License-Identifier: MIT
//
// strongbox_mask_kmod: make a short list of absolute paths answer ENOENT for
// every reader. Used for the StrongBox VINTF fragments, which live on a
// read-only partition and are read by detector apps from their own mount
// namespace, where a script-side bind mount is not visible.

#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/namei.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/version.h>
#include <linux/cred.h>
#include <linux/sched.h>

#define SBX_MAX 8

struct sbx_rule {
	char full[192];
	char name[64];
	char parent[72];
	char grand[72];
};

static struct sbx_rule rules[SBX_MAX];
static int nr_rules;

static char *hide_paths = "";
module_param(hide_paths, charp, 0444);
MODULE_PARM_DESC(hide_paths, "Comma-separated absolute paths answered with ENOENT");

/* Apps (uid >= 10000 by default) are the only callers that should see ENOENT.
 * Hiding from init/system_server/keystore2 during boot makes them fail their
 * VINTF probe and the device never reaches the launcher.
 */
static unsigned int uid_min = 10000;
module_param(uid_min, uint, 0444);
MODULE_PARM_DESC(uid_min, "Hide only from callers with uid >= this value (0 = everyone)");

static bool caller_hidden_from(void)
{
	kuid_t uid = current_uid();

	if (!uid_min)
		return true;
	return from_kuid(&init_user_ns, uid) >= uid_min;
}

static bool name_eq(const char *s, size_t len, const char *want)
{
	size_t n = strlen(want);

	return s && len == n && !memcmp(s, want, n);
}

static void parse_rules(void)
{
	char *buf, *cur;

	nr_rules = 0;
	if (!hide_paths || !*hide_paths)
		return;
	buf = kstrdup(hide_paths, GFP_KERNEL);
	if (!buf)
		return;

	cur = buf;
	while (cur && *cur && nr_rules < SBX_MAX) {
		char *comma = strchr(cur, ',');
		struct sbx_rule *r;
		char *last, *prev;

		if (comma)
			*comma = '\0';
		if (*cur != '/')
			goto next;

		r = &rules[nr_rules];
		memset(r, 0, sizeof(*r));
		strscpy(r->full, cur, sizeof(r->full));

		last = strrchr(cur, '/');
		if (!last)
			goto next;
		strscpy(r->name, last + 1, sizeof(r->name));
		*last = '\0';

		prev = strrchr(cur, '/');
		if (prev) {
			strscpy(r->parent, prev + 1, sizeof(r->parent));
			*prev = '\0';
			{
				char *prev2 = strrchr(cur, '/');

				if (prev2)
					strscpy(r->grand, prev2 + 1, sizeof(r->grand));
			}
		}
		if (r->name[0] && r->parent[0])
			nr_rules++;
next:
		cur = comma ? comma + 1 : NULL;
	}
	kfree(buf);
	pr_info("strongbox_mask: %d hidden path rule(s)\n", nr_rules);
}

static bool dentry_hidden(const struct dentry *d)
{
	int i;

	if (!d || !d->d_parent)
		return false;
	for (i = 0; i < nr_rules; i++) {
		const struct sbx_rule *r = &rules[i];

		if (!name_eq(d->d_name.name, d->d_name.len, r->name))
			continue;
		if (!name_eq(d->d_parent->d_name.name, d->d_parent->d_name.len,
			     r->parent))
			continue;
		if (r->grand[0]) {
			if (!d->d_parent->d_parent)
				continue;
			if (!name_eq(d->d_parent->d_parent->d_name.name,
				     d->d_parent->d_parent->d_name.len, r->grand))
				continue;
		}
		return true;
	}
	return false;
}

static bool path_hidden(const char *path)
{
	int i;

	if (!path)
		return false;
	for (i = 0; i < nr_rules; i++) {
		if (!strcmp(path, rules[i].full))
			return true;
	}
	return false;
}

/* ---------------------------------------------------------------- open() */

struct open_data {
	bool hide;
};

static int open_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct open_data *d = (struct open_data *)ri->data;
	struct file *file = (struct file *)regs_get_kernel_argument(regs, 0);

	d->hide = false;
	if (!caller_hidden_from())
		return 0;
	if (!nr_rules || !file || !file->f_path.dentry)
		return 0;
	d->hide = dentry_hidden(file->f_path.dentry);
	return 0;
}

static int open_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct open_data *d = (struct open_data *)ri->data;

	if (d->hide && (long)regs_return_value(regs) == 0)
		regs_set_return_value(regs, -ENOENT);
	return 0;
}

static struct kretprobe open_krp = {
	.kp.symbol_name = "security_file_open",
	.entry_handler = open_entry,
	.handler = open_ret,
	.data_size = sizeof(struct open_data),
	.maxactive = 64,
};

/* ---------------------------------------------------------------- stat() */

struct stat_data {
	bool hide;
};

static int statx_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct stat_data *d = (struct stat_data *)ri->data;
	struct filename *fn;

	d->hide = false;
	if (!caller_hidden_from())
		return 0;
	if (!nr_rules)
		return 0;
	fn = (struct filename *)regs_get_kernel_argument(regs, 1);
	if (fn && !IS_ERR(fn) && fn->name)
		d->hide = path_hidden(fn->name);
	return 0;
}

static int getattr_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct stat_data *d = (struct stat_data *)ri->data;
	struct path *path = (struct path *)regs_get_kernel_argument(regs, 0);

	d->hide = false;
	if (!caller_hidden_from())
		return 0;
	if (!nr_rules)
		return 0;
	if (path && path->dentry)
		d->hide = dentry_hidden(path->dentry);
	return 0;
}

static int stat_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct stat_data *d = (struct stat_data *)ri->data;

	if (d->hide && (long)regs_return_value(regs) == 0)
		regs_set_return_value(regs, -ENOENT);
	return 0;
}

static struct kretprobe statx_krp = {
	.kp.symbol_name = "vfs_statx",
	.entry_handler = statx_entry,
	.handler = stat_ret,
	.data_size = sizeof(struct stat_data),
	.maxactive = 64,
};

static struct kretprobe getattr_krp = {
	.kp.symbol_name = "vfs_getattr",
	.entry_handler = getattr_entry,
	.handler = stat_ret,
	.data_size = sizeof(struct stat_data),
	.maxactive = 64,
};

static bool open_ok, statx_ok, getattr_ok;

static int __init sbx_init(void)
{
	int r;

	parse_rules();
	if (!nr_rules) {
		pr_warn("strongbox_mask: no hide_paths, nothing to do\n");
		return -EINVAL;
	}

	r = register_kretprobe(&open_krp);
	if (r)
		pr_warn("strongbox_mask: security_file_open probe failed: %d\n", r);
	else
		open_ok = true;

	r = register_kretprobe(&statx_krp);
	if (r) {
		r = register_kretprobe(&getattr_krp);
		if (r)
			pr_warn("strongbox_mask: stat probes failed: %d\n", r);
		else
			getattr_ok = true;
	} else {
		statx_ok = true;
	}

	pr_info("strongbox_mask: open=%d statx=%d getattr=%d rules=%d\n",
		open_ok, statx_ok, getattr_ok, nr_rules);
	return (open_ok || statx_ok || getattr_ok) ? 0 : -ENOENT;
}

static void __exit sbx_exit(void)
{
	if (open_ok)
		unregister_kretprobe(&open_krp);
	if (statx_ok)
		unregister_kretprobe(&statx_krp);
	if (getattr_ok)
		unregister_kretprobe(&getattr_krp);
}

module_init(sbx_init);
module_exit(sbx_exit);
MODULE_LICENSE("MIT");
MODULE_DESCRIPTION("Hide selected absolute paths from every reader");
