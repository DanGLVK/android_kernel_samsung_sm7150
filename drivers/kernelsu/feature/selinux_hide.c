// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This file is a downstream extension and NOT affiliated, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

/**
 *  NOTE: this isnt the fullblown thing like upstream's where we straight up backport
 *  SELinux. This is just questionable to do when we want to support a plethora of
 *  non-standard kernels.
 *
 *  While what we are doing here is kinda improper, for most cases this should be
 *  more than enough.
 *
 *  this will hook the ff:
 *	sel_open_handle_status
 *	selinux_transaction_write
 *	selinux_setprocattr
 *	slow_avc_audit (attempt, not available upstream)
 *
 *  our goal for this one is to be self contained as much as possible
 *  with only one call from ksu's initcall.
 *
 */

// enabled by default
static bool ksu_selinux_hide_enabled __read_mostly = true;

/*
 * Hidden allow rules: allow edges added through the KSU sepol path
 * (driver rules, ksud patches, module sepolicy.rule) are recorded here;
 * the /sys/fs/selinux/access probe interface then reports them as a
 * stock policy would - denied. Enforcement (the internal avtab) is
 * untouched; this only shapes the app-visible probe view. Work is
 * identical for every access query, so there is no timing surface
 * (Duck Detector DirtySepolicy probes).
 */
#define KSU_HIDDEN_EDGES_MAX 256
struct ksu_hidden_edge {
	char src[32];
	char tgt[32];
	u16 cls;
	u32 pmask;
};
static struct ksu_hidden_edge ksu_hidden_edges[KSU_HIDDEN_EDGES_MAX];
static unsigned int ksu_hidden_edges_count;
static DEFINE_SPINLOCK(ksu_hidden_edges_lock);

bool ksu_hide_edge_add(const char *s, const char *t, u16 cls, u32 pmask)
{
	unsigned long flags;
	bool stored = false;

	if (!s || !t || !cls || !pmask)
		return false;

	spin_lock_irqsave(&ksu_hidden_edges_lock, flags);
	for (unsigned int i = 0; i < ksu_hidden_edges_count && !stored; i++) {
		struct ksu_hidden_edge *e = &ksu_hidden_edges[i];
		if (!strcmp(e->src, s) && !strcmp(e->tgt, t) && e->cls == cls && e->pmask == pmask)
			stored = true; // already recorded
	}
	if (!stored && ksu_hidden_edges_count < KSU_HIDDEN_EDGES_MAX) {
		struct ksu_hidden_edge *e = &ksu_hidden_edges[ksu_hidden_edges_count++];
		strscpy(e->src, s, sizeof(e->src));
		strscpy(e->tgt, t, sizeof(e->tgt));
		e->cls = cls;
		e->pmask = pmask;
		stored = true;
		pr_info("selinux_hide: hidden edge recorded: %s -> %s:%#x pmask %#x (%u total)\n", s, t, cls, pmask,
			ksu_hidden_edges_count);
	}
	spin_unlock_irqrestore(&ksu_hidden_edges_lock, flags);

	if (!stored)
		pr_info_ratelimited("selinux_hide: hidden edge table full, %s -> %s stays visible\n", s, t);
	return stored;
}

/*
 * selinuxfs access queries carry the class as a NUMBER (%hu) - see
 * sel_write_access() - so matching is (type token, type token, class
 * value). Returns the recorded permission bits to clear from the
 * response's allowed mask (0 = this edge is not hidden).
 */
u32 ksu_hide_edge_match(const char *s, const char *t, u16 cls)
{
	unsigned long flags;
	u32 clear = 0;

	spin_lock_irqsave(&ksu_hidden_edges_lock, flags);
	for (unsigned int i = 0; i < ksu_hidden_edges_count; i++) {
		struct ksu_hidden_edge *e = &ksu_hidden_edges[i];
		if (!strcmp(e->src, s) && !strcmp(e->tgt, t) && e->cls == cls)
			clear |= e->pmask;
	}
	spin_unlock_irqrestore(&ksu_hidden_edges_lock, flags);
	return clear;
}

// "<scontext> <tcontext> <tclass>" -> the type token of each context
static bool ksu_context_type_token(const char *ctx, char *out, size_t outsz)
{
	int field = 0;

	while (*ctx) {
		const char *start = ctx;
		while (*ctx && *ctx != ':')
			ctx++;
		size_t n = ctx - start;
		if (field == 2) {
			if (n >= outsz)
				n = outsz - 1;
			memcpy(out, start, n);
			out[n] = '\0';
			return n != 0;
		}
		if (!*ctx)
			return false;
		ctx++;
		field++;
	}
	return false;
}

/*
 * Type-lookup filter called from the native SELinux context parser
 * (security/selinux/ss/services.c, string_to_context_struct). Returning
 * true makes the parser take its unknown-type path, so a rejected KSU
 * context is indistinguishable from a truly-invalid one: identical code,
 * timing and audit. The decision is the hidden bit in type_datum tail
 * padding, set by add_type() for every type created through the KSU sepol
 * path (driver rules, ksud and module policy patches). No string-list
 * fallback here on purpose: work must be identical for hits and misses,
 * otherwise the paired-difference timing probe
 * (eltavine/Duck-Detector-Refactoring 693400fb, 9a8ee5d1, ba8ea3c4)
 * measures the difference. Design ported from tiann/KernelSU@1a73bd067.
 */
bool ksu_selinux_type_filter(const void *typdatum)
{
	// gates run on every lookup (hit or miss) so the only per-outcome
	// difference left is a single byte load - the native hash hit/miss
	// cost already exceeds it
	if (unlikely(!ksu_selinux_hide_enabled))
		return false;

	// only appuid - root (ksud/su) keeps full string visibility; system
	// daemons (uid 1000-9999) never look up KSU types anyway
	if (current_uid().val < 10000)
		return false;

	if (unlikely(!typdatum))
		return false;

	const unsigned char *bytes = typdatum;
	return (bytes[10] & 0x01) != 0;
}

// selinux_setprocattr handler
static __always_inline int ksu_hide_setprocattr_inline(const char *name, void *value, size_t size)
{
	return 0;
}

static __always_inline int ksu_hide_setxattr_inline(const char *name, void *value, size_t size)
{
	return 0;
}

// selinux_transaction_write hijack
static ssize_t (*selinux_transaction_write_fn)(struct file *file, const char __user *buf, size_t size, loff_t *pos) __read_mostly = nullptr;
static __nocfi ssize_t ksu_selinux_transaction_write(struct file *file, const char __user *buf, size_t size, loff_t *pos)
{
	if (unlikely(!ksu_selinux_hide_enabled))
		goto skip_destroy;

	if (!ksu_is_seccomp_enabled())
		goto skip_destroy;

	if (current_uid().val < 10000)
		goto skip_destroy;

#define SEL_CONTEXT 5
#define SEL_ACCESS 6
	ino_t ino = file_inode(file)->i_ino;
	if (ino != SEL_CONTEXT && ino != SEL_ACCESS)
		goto skip_destroy;

	// capture the access query before orig overwrites the transaction
	// buffer with the response
	char kbuf[128];
	size_t klen = 0;
	if (ino == SEL_ACCESS) {
		klen = (size < 128) ? size : 127;
		if (!!copy_from_user(kbuf, buf, klen))
			klen = 0;
		else
			kbuf[klen] = '\0';
	}

	ssize_t ret = selinux_transaction_write_fn(file, buf, size, pos);
	if (!(ret > 0))
		return ret;

	if (ino != SEL_ACCESS)
		return ret;

	// simple_transaction_get()
	struct simple_transaction_argresp *ar = file->private_data;
	if (!ar)
		return ret;

	uint32_t avd_allowed, ff, avd_auditallow, avd_auditdeny, avd_seqno, avd_flags;
	if (sscanf(ar->data, "%x %x %x %x %u %x", &avd_allowed, &ff, &avd_auditallow, &avd_auditdeny, &avd_seqno, &avd_flags) != 6)
		return ret;

	// hidden allow rules: the app-visible access view reports them as a
	// stock policy would - denied. Query format (sel_write_access):
	// "<scontext> <tcontext> <tclass-number>"
	if (klen) {
		char *save = kbuf;
		char *tok[3] = { nullptr, nullptr, nullptr };
		int ntok = 0;

		while (ntok < 3 && *save) {
			while (*save == ' ' || *save == '\n' || *save == '\t' || *save == '\r')
				save++;
			if (!*save)
				break;
			tok[ntok++] = save;
			while (*save && *save != ' ' && *save != '\n' && *save != '\t' && *save != '\r')
				save++;
			if (*save)
				*save++ = '\0';
		}

		u16 qcls = 0;
		if (ntok == 3 && !kstrtou16(tok[2], 10, &qcls)) {
			char s_type[32], t_type[32];
			if (ksu_context_type_token(tok[0], s_type, sizeof(s_type)) &&
			    ksu_context_type_token(tok[1], t_type, sizeof(t_type))) {
				u32 clear = ksu_hide_edge_match(s_type, t_type, qcls);
				if (clear) {
					pr_info("selinux_hide: hidden edge matched: %s -> %s cls %u, clearing %#x\n",
						s_type, t_type, qcls, clear);
					avd_allowed &= ~clear;
				}
			}
		}
	}

	if (IS_ENABLED(CONFIG_KSU_DEBUG))
		pr_info("ar->data: before: %s \n", ar->data);

	avd_seqno = 1; // simple_transaction_set()
	ar->size = scnprintf(ar->data, SIMPLE_TRANSACTION_LIMIT, "%x %x %x %x %u %x", avd_allowed, ff, avd_auditallow, avd_auditdeny, avd_seqno, avd_flags);

	if (IS_ENABLED(CONFIG_KSU_DEBUG))
		pr_info("ar->data: after: %s \n", ar->data);

	return ret;

skip_destroy:
	return selinux_transaction_write_fn(file, buf, size, pos);
}

static void ksu_init_hook_transaction_ops_write()
{
	struct path path;
	const char *selinux_context = "/sys/fs/selinux/context";

	int error = kern_path(selinux_context, LOOKUP_FOLLOW, &path);
	if (error) {
		pr_info("selinux_hide: kern_path err: %d\n", error);
		return;
	}

	pr_info("selinux_hide: kern_path %s ok!\n", selinux_context);

	if (!path.dentry)
		goto bail_out;

	if (!d_inode(path.dentry))
		goto bail_out;		

	struct file_operations *fops = (struct file_operations *)d_inode(path.dentry)->i_fop;
	if (!fops)
		goto bail_out;

	if (!fops->write)
		goto bail_out;

	pr_info("selinux_hide: found transaction_ops->write at 0x%lx \n", (uintptr_t)fops->write);
	selinux_transaction_write_fn = fops->write;

	int ret = patch_ro_slot((uintptr_t)&fops->write, (uintptr_t)ksu_selinux_transaction_write);
	pr_info("selinux_hide: transaction_ops->write hijack ret: %d\n", ret);

bail_out:
	path_put(&path);
}

// sel_open_handle_status hijack
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0) && defined(KSU_COMPAT_HAS_SELINUX_STATE)
extern struct selinux_state selinux_state;
#define ksu_selinux_kernel_status_page() selinux_kernel_status_page(&selinux_state)
#else
#define ksu_selinux_kernel_status_page() selinux_kernel_status_page()
#endif

static struct page *ksu_fake_status_page __read_mostly = nullptr;
static int ksu_prepare_fake_status_page()
{
	struct page *real_page = ksu_selinux_kernel_status_page();
	if (!real_page)
		return -ENOMEM;

	// this is the page we present
	struct page *new_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!new_page)
		return -ENOMEM;

	// we will leak one page but thats fine
	// not a leak when it is used forever :)
	struct selinux_kernel_status *real_status = page_address(real_page);
	struct selinux_kernel_status *fake_status = page_address(new_page);
    
	memcpy(fake_status, real_status, sizeof(*real_status));

	fake_status->enforcing = 1;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	fake_status->sequence = 4;
	fake_status->policyload = 1;
#else
	fake_status->sequence = 0;
	fake_status->policyload = 0;
#endif

	ksu_fake_status_page = new_page;
    
	pr_info("selinux_hide: ksu_fake_status_page ready! seq=%d\n", fake_status->sequence);
            
	return 0;
}

static int (*sel_open_handle_status_fn)(struct inode *inode, struct file *filp) __read_mostly = nullptr;
static __nocfi int ksu_sel_open_handle_status(struct inode *inode, struct file *filp)
{
	if (unlikely(!ksu_selinux_hide_enabled))
		goto orig_page;

	if (!ksu_is_seccomp_enabled())
		goto orig_page;

	if (current_uid().val < 10000)
		goto orig_page;

	assume(!!ksu_fake_status_page);
	if (unlikely(!ksu_fake_status_page))
		goto orig_page;

	filp->private_data = ksu_fake_status_page;

	pr_info("selinux_hide: sel_open_handle_status: served fake_page\n");
	return 0;

orig_page:
	return sel_open_handle_status_fn(inode, filp);
}

static void ksu_init_hook_sel_handle_status_ops_open()
{
	struct path path;
	const char *selinux_status = "/sys/fs/selinux/status";

	int error = kern_path(selinux_status, LOOKUP_FOLLOW, &path);
	if (error) {
		pr_info("selinux_hide: kern_path err: %d\n", error);
		return;
	}
	
	pr_info("selinux_hide: kern_path %s ok!\n", selinux_status);

	if (!path.dentry)
		goto bail_out;

	if (!d_inode(path.dentry))
		goto bail_out;	

	struct file_operations *fops = (struct file_operations *)d_inode(path.dentry)->i_fop;
	if (!fops)
		goto bail_out;

	if (!fops->open)
		goto bail_out;

	pr_info("selinux_hide: found sel_handle_status_ops->open at 0x%lx\n", (uintptr_t)fops->open);

	sel_open_handle_status_fn = fops->open;

	int ret = patch_ro_slot((uintptr_t)&fops->open, (uintptr_t)ksu_sel_open_handle_status);
	pr_info("selinux_hide: sel_handle_status_ops->open hijack ret: %d\n", ret);

bail_out:
	path_put(&path);
}

// init kthread
static int ksu_selinux_hide_init_thread(void *data)
{
	set_user_nice(current, 19); // low prio

wait_start:
	// in input hook got turned off means we have ksud!
	if (!*(volatile bool *)&ksu_input_hook)
		goto init_hooks;

	msleep(5000);

	goto wait_start;

init_hooks:; // apply_kernelsu_rules_fn
	const char *ksu_domain_args[] = { KERNEL_SU_DOMAIN, NULL };
	ksu_add_shit_to_list(KSU_SEPOLICY_CMD_TYPE, ksu_domain_args);

	const char *ksu_file_args[] = { KERNEL_SU_FILE, NULL };
	ksu_add_shit_to_list(KSU_SEPOLICY_CMD_TYPE, ksu_file_args);

	const char *init_adb_args[] = { "init", "adb_data_file", NULL };
	ksu_add_shit_to_list(KSU_SEPOLICY_CMD_NORMAL_PERM, init_adb_args);

	// we move this to a module instead
	// const char *adbroot_args[] = { "adbroot", NULL };
	// ksu_add_shit_to_list(KSU_SEPOLICY_CMD_TYPE, adbroot_args);

	int tries = 0;
try_again:
	if (!ksu_prepare_fake_status_page())
		goto page_ok;
		
	msleep(1000);
	tries = tries + 1;
	if (tries > 10)
		return 0;

	goto try_again;

page_ok:
#if defined(KSU_HAS_ARM64_SELINUX_HIDE)
	init_arm64_selinux_hide();
#else
	ksu_init_hook_sel_handle_status_ops_open();
	ksu_init_hook_transaction_ops_write();
#endif

	// selinux_setprocattr hook init is on lsm.
	
	// downstream/slow_avc_audit_defs.h
	ksu_init_slow_avc_audit_hook();

	return 0;
}

static int selinux_hide_feature_get(u64 *value)
{
	*value = ksu_selinux_hide_enabled ? 1 : 0;
	return 0;
}

static int selinux_hide_feature_set(u64 value)
{
	bool enable = value != 0;
	int ret = 0;

	if (enable == ksu_selinux_hide_enabled)
		return 0;

	pr_info("selinux_hide: set to %d\n", enable);

	if (enable)
		ksu_selinux_hide_enabled = true;
	else
		ksu_selinux_hide_enabled = false;

	return ret;
}

static const struct ksu_feature_handler selinux_hide_handler = {
	.feature_id = KSU_FEATURE_SELINUX_HIDE,
	.name = "selinux_hide",
	.get_handler = selinux_hide_feature_get,
	.set_handler = selinux_hide_feature_set,
};

void __init ksu_selinux_hide_init()
{
	ksu_selinux_hide_alloc_hazptr_slot();

	// we init this on a kthread
	kthread_run(ksu_selinux_hide_init_thread, NULL, "kthread");

	if (ksu_register_feature_handler(&selinux_hide_handler)) {
		pr_err("Failed to register selinux_hide feature handler\n");
	}
}

void __exit ksu_selinux_hide_exit()
{
	ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
}

