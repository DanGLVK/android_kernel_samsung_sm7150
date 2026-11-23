// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

/*
 * selinux_hide - DIRECT SOURCE INTEGRATION (no runtime hooks).
 *
 * Every entry point below is called from kernel source (this driver is
 * built in-tree), replacing the old runtime patch set (fops->write
 * patch_ro_slot, branch hooks on selinux_transaction_write/
 * simple_transaction_get, sel_write_access->security_compute_av_user,
 * sel_open_handle_status->status_page and the setprocattr/setxattr
 * security_context_to_sid_core callsites). Those carried fail-early /
 * injected-delay rejection behavior that the Duck Detector paired-difference
 * probes measure (eltavine/Duck-Detector-Refactoring 693400fb, 9a8ee5d1,
 * ba8ea3c4); the design follows tiann/KernelSU@1a73bd067.
 *
 * Entry points:
 *   security/selinux/ss/services.c  string_to_context_struct
 *                                   -> ksu_selinux_type_filter (type lookup)
 *   security/selinux/selinuxfs.c    sel_write_access
 *                                   -> ksu_selinux_access_filter
 *                                      (hidden allow edges + seqno spoof)
 *   security/selinux/selinuxfs.c    sel_open_handle_status
 *                                   -> ksu_selinux_status_page_for_current
 *   selinux/sepolicy.c              add_rule -> ksu_hide_edge_add (recording)
 *
 * The type filter MUST stay at the type lookup inside the parser: a
 * rejection after a successful parse costs more than a native unknown-type
 * rejection and the paired-difference probe would measure it.
 */

// enabled by default
static bool ksu_selinux_hide_enabled __read_mostly = true;

/*
 * Hidden allow rules: allow edges added through the KSU sepol path (driver
 * rules, ksud patches, module sepolicy.rule) are recorded here; the access
 * node then reports them as a stock policy would - denied. Enforcement
 * (the internal avtab) is untouched; this only shapes the app-visible
 * probe view. Class is the numeric class value (sel_write_access reads
 * "%s %s %hu"); pmask is the rule's permission bit mask.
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

static u32 ksu_hide_edge_match(const char *s, const char *t, u16 cls)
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

// the type token is the third ':'-separated field of a context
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
 * Called from sel_write_access() after security_compute_av_user(): the
 * access seqno is spoofed unconditionally (matches the retired branch
 * hook) and the permission bits of hidden allow edges are cleared, so the
 * app-visible access view answers as a stock policy would. The work is
 * identical for every access query - no timing surface.
 */
void ksu_selinux_access_filter(struct av_decision *avd, const char *scon,
			       const char *tcon, u16 tclass)
{
	avd->seqno = 1;

	if (unlikely(!ksu_selinux_hide_enabled))
		return;

	// only appuid - root (ksud/su) keeps the real view
	if (current_uid().val < 10000)
		return;

	char s_type[32], t_type[32];
	if (!ksu_context_type_token(scon, s_type, sizeof(s_type)) ||
	    !ksu_context_type_token(tcon, t_type, sizeof(t_type)))
		return;

	u32 clear = ksu_hide_edge_match(s_type, t_type, tclass);
	if (clear) {
		pr_info("selinux_hide: hidden edge matched: %s -> %s cls %u, clearing %#x\n", s_type, t_type, tclass,
			clear);
		avd->allowed &= ~clear;
	}
}

/*
 * Type-lookup filter called from the native SELinux context parser
 * (security/selinux/ss/services.c, string_to_context_struct). Returning
 * true makes the parser take its unknown-type path, so a rejected KSU
 * context is indistinguishable from a truly-invalid one: identical code,
 * timing and audit. The decision is the hidden bit in type_datum tail
 * padding, set by add_type() for every type created through the KSU sepol
 * path. This filter MUST stay at the type lookup: a rejection moved after
 * a successful parse costs more than a native unknown-type rejection and
 * the paired-difference probe measures the difference.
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

// selinux_setprocattr / selinux_inode_setxattr handlers: pass-through since
// the destroy retirement - hidden types are rejected by the native parser
// (ksu_selinux_type_filter) with stock timing. Kept wired so the LSM slot
// patching machinery is undisturbed.
static __always_inline int ksu_hide_setprocattr_inline(const char *name, void *value, size_t size)
{
	return 0;
}

static __always_inline int ksu_hide_setxattr_inline(const char *name, void *value, size_t size)
{
	return 0;
}

// fake status page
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

	// we will leak one page but thats fine
	// not a leak when it is used forever :)
	struct page *new_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!new_page)
		return -ENOMEM;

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

/*
 * Called from sel_open_handle_status(): app-uid tasks get the fake page
 * (enforcing=1, frozen counters), everyone else the real one.
 */
struct page *ksu_selinux_status_page_for_current(void)
{
	if (unlikely(!ksu_selinux_hide_enabled))
		return nullptr;

	if (!ksu_is_seccomp_enabled())
		return nullptr;

	if (current_uid().val < 10000)
		return nullptr;

	return ksu_fake_status_page;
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

init_hooks:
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
	// the selinuxfs entry points are source-integrated (selinuxfs.c) -
	// no runtime hooks to install here.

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
