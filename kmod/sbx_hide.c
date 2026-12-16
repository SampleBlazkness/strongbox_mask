// SPDX-License-Identifier: MIT
//
// strongbox_mask_kmod
//
// Two independent filters, both driven by absolute paths:
//
//   hide_paths        paths whose open()/stat() answer ENOENT for every reader
//                     (the read-only VINTF fragment detector apps look at)
//   mount_hide_paths  mount points whose row is removed from /proc/*/mountinfo
//                     and /proc/*/mounts, so a device-wide bind mount stays
//                     invisible to every reader instead of relying on whichever
//                     zygisk framework does (or does not) clean up the mount
//                     namespace of app processes.

#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/namei.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/version.h>

#define SBX_MAX 8

struct sbx_rule {
    char full[192];
    char name[64];
    char parent[72];
    char grand[72];
};

static struct sbx_rule rules[SBX_MAX];
static int nr_rules;
static struct sbx_rule mrules[SBX_MAX];
static int nr_mrules;

static char *hide_paths = "";
module_param(hide_paths, charp, 0444);
MODULE_PARM_DESC(hide_paths, "Comma-separated absolute paths answered with ENOENT");

static char *mount_hide_paths = "";
module_param(mount_hide_paths, charp, 0444);
MODULE_PARM_DESC(mount_hide_paths,
                 "Comma-separated mount points removed from mountinfo/mounts output");

static bool name_eq(const char *s, size_t len, const char *want)
{
    size_t n = strlen(want);

    return s && len == n && !memcmp(s, want, n);
}

static void parse_into(const char *csv, struct sbx_rule *arr, int *count)
{
    char *buf, *cur;

    *count = 0;
    if (!csv || !*csv)
        return;
    buf = kstrdup(csv, GFP_KERNEL);
    if (!buf)
        return;

    cur = buf;
    while (cur && *cur && *count < SBX_MAX) {
        char *comma = strchr(cur, ',');
        struct sbx_rule *r;
        char *last, *prev;

        if (comma)
            *comma = '\0';
        if (*cur != '/')
            goto next;

        r = &arr[*count];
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
            (*count)++;
next:
        cur = comma ? comma + 1 : NULL;
    }
    kfree(buf);
}

static bool dentry_match(const struct dentry *d, const struct sbx_rule *arr, int n)
{
    int i;

    if (!d || !d->d_parent)
        return false;
    for (i = 0; i < n; i++) {
        const struct sbx_rule *r = &arr[i];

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

static bool dentry_hidden(const struct dentry *d)
{
    return dentry_match(d, rules, nr_rules);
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

/* ------------------------------------------------------ mountinfo row hide */
/*
 * show_mountinfo() / show_vfsmnt() append exactly one record to the seq_file
 * of /proc/<pid>/mountinfo and /proc/<pid>/mounts. When the record belongs to
 * a mount point listed in mount_hide_paths we restore m->count to its entry
 * value on return, which discards the record that was just written.
 */

struct mntview_data {
    struct seq_file *m;
    size_t saved;
    bool hide;
};

static bool slice_contains(const char *hay, size_t hlen, const char *needle, size_t nlen)
{
    size_t i;

    if (!nlen || hlen < nlen)
        return false;
    for (i = 0; i + nlen <= hlen; i++) {
        if (!memcmp(hay + i, needle, nlen))
            return true;
    }
    return false;
}

static int mntview_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct mntview_data *d = (struct mntview_data *)ri->data;
    struct seq_file *m = (struct seq_file *)regs_get_kernel_argument(regs, 0);

    d->m = m;
    d->saved = 0;
    d->hide = false;
    if (!nr_mrules || !m)
        return 0;
    d->saved = m->count;
    d->hide = true;
    return 0;
}

static int mntview_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct mntview_data *d = (struct mntview_data *)ri->data;
    const char *line;
    size_t len;
    int i;

    if (!d->hide || !d->m || !d->m->buf || d->m->count <= d->saved)
        return 0;
    line = (const char *)d->m->buf + d->saved;
    len = d->m->count - d->saved;
    for (i = 0; i < nr_mrules; i++) {
        if (!slice_contains(line, len, mrules[i].name, strlen(mrules[i].name)))
            continue;
        if (!slice_contains(line, len, mrules[i].full, strlen(mrules[i].full)))
            continue;
        d->m->count = d->saved;
        break;
    }
    return 0;
}

static struct kretprobe mountinfo_krp = {
    .kp.symbol_name = "show_mountinfo",
    .entry_handler = mntview_entry,
    .handler = mntview_ret,
    .data_size = sizeof(struct mntview_data),
    .maxactive = 64,
};

static struct kretprobe vfsmnt_krp = {
    .kp.symbol_name = "show_vfsmnt",
    .entry_handler = mntview_entry,
    .handler = mntview_ret,
    .data_size = sizeof(struct mntview_data),
    .maxactive = 64,
};

static bool open_ok, statx_ok, getattr_ok, mountinfo_ok, vfsmnt_ok;

static int __init sbx_init(void)
{
    int r;

    parse_into(hide_paths, rules, &nr_rules);
    parse_into(mount_hide_paths, mrules, &nr_mrules);
    if (!nr_rules && !nr_mrules) {
        pr_warn("strongbox_mask: no hide_paths/mount_hide_paths, nothing to do\n");
        return -EINVAL;
    }

    if (nr_rules) {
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
    }

    if (nr_mrules) {
        r = register_kretprobe(&mountinfo_krp);
        if (r)
            pr_warn("strongbox_mask: show_mountinfo probe failed: %d\n", r);
        else
            mountinfo_ok = true;

        r = register_kretprobe(&vfsmnt_krp);
        if (r)
            pr_warn("strongbox_mask: show_vfsmnt probe failed: %d\n", r);
        else
            vfsmnt_ok = true;
    }

    pr_info("strongbox_mask: open=%d statx=%d getattr=%d mountinfo=%d vfsmnt=%d rules=%d mrules=%d\n",
            open_ok, statx_ok, getattr_ok, mountinfo_ok, vfsmnt_ok,
            nr_rules, nr_mrules);
    return (open_ok || statx_ok || getattr_ok || mountinfo_ok || vfsmnt_ok) ? 0 : -ENOENT;
}

static void __exit sbx_exit(void)
{
    if (open_ok)
        unregister_kretprobe(&open_krp);
    if (statx_ok)
        unregister_kretprobe(&statx_krp);
    if (getattr_ok)
        unregister_kretprobe(&getattr_krp);
    if (mountinfo_ok)
        unregister_kretprobe(&mountinfo_krp);
    if (vfsmnt_ok)
        unregister_kretprobe(&vfsmnt_krp);
}

module_init(sbx_init);
module_exit(sbx_exit);
MODULE_LICENSE("MIT");
MODULE_DESCRIPTION("Hide selected absolute paths and mount points from every reader");
