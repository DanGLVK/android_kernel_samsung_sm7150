// SPDX-License-Identifier: GPL-2.0-only

#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE

#include <linux/types.h>

void ksu_selinux_hide_init();
void ksu_selinux_hide_exit();

// called from security/selinux/ss/services.c (string_to_context_struct type
// lookup); true => native unknown-type path for KSU-hidden contexts.
// typdatum: the found type_datum (or NULL) - its tail-padding bit marks
// types created through the KSU sepol path (set by add_type()).
bool ksu_selinux_type_filter(const void *typdatum);

// called from security/selinux/selinuxfs.c sel_write_access(): shapes the
// app-visible access view - access seqno spoofed to 1 and the permission
// bits of hidden allow edges cleared from avd->allowed. scon/tcon are the
// raw query context strings; tclass is the numeric class from the query.
void ksu_selinux_access_filter(struct av_decision *avd, const char *scon,
			       const char *tcon, u16 tclass);

// called from security/selinux/selinuxfs.c sel_open_handle_status(): returns
// the fake status page for app-uid tasks, NULL to keep the real page.
struct page;
struct page *ksu_selinux_status_page_for_current(void);

// called from selinux/sepolicy.c add_rule(): records an allow edge added
// through the KSU sepol path (driver rules, ksud patches, module
// sepolicy.rule) - the app-visible access view then reports it as a stock
// policy would (denied). Enforcement (the internal avtab) is untouched.
bool ksu_hide_edge_add(const char *s, const char *t, u16 cls, u32 pmask);

static int sepol_expected_argc(u32 cmd);

#endif
