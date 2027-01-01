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

/* Timing equalization: corrupt the TYPE field first char ("u:r:;su:s0")
 * instead of the user field, so stock security_context_to_sid() performs
 * the same searches as an untracked invalid context (user hit, role hit,
 * type miss) instead of failing after one search. Bounded by size, stops
 * at NUL/newline; falls back to str[1]=';' if no usable 2nd colon. */
static inline int ksu_corrupt_context_type(char *str, size_t size)
{
	size_t i;
	int colons = 0;
	if (!str || size < 2)
		return -1;
	for (i = 0; i < size; i++) {
		char c = str[i];
		if (c == '\0' || c == '\n')
			break;
		if (c != ':')
			continue;
		colons++;
		if (colons == 2) {
			if (i + 1 < size && str[i + 1] != ':' &&
			    str[i + 1] != '\0' && str[i + 1] != '\n' &&
			    str[i + 1] != ' ') {
				str[i + 1] = ';';
				return (int)(i + 1);
			}
			break;
		}
	}
	if (size > 1)
		str[1] = ';';
	return -1;
}

/* v3: overwrite the whole TYPE token with the placebo pattern
 * "inv" repeated ("ksu" -> "inv", "ksu_file" -> "invivinv").
 * Stock then walks the IDENTICAL hash bucket/chain as the
 * untracked placebo -- no ';' first-char detour, no extra burn
 * needed on kernel-buffer paths. Only used where the buffer is a
 * writable kernel copy (setprocattr/setxattr values). The
 * user-buffer paths keep ksu_corrupt_context_type + burn below. */
static inline int ksu_corrupt_context_type_inv(char *str, size_t size)
{
	static const char inv_pat[3] = { 'i', 'n', 'v' };
	size_t i;
	int colons = 0;
	if (!str || size < 2)
		return -1;
	for (i = 0; i < size; i++) {
		char c = str[i];
		if (c == '\0' || c == '\n')
			break;
		if (c != ':')
			continue;
		colons++;
		if (colons == 2) {
			size_t j;
			if (i + 1 >= size)
				break;
			for (j = i + 1; j < size; j++) {
				char t = str[j];
				if (t == ':' || t == '\0' || t == '\n')
					break;
				str[j] = inv_pat[(j - i - 1) % 3];
			}
			return (int)(i + 1);
		}
	}
	if (size > 1)
		str[1] = ';';
	return -1;
}

/* Timing calibration v3 (measured on device, tkx eror -> eror2):
 *  - 0 searches (orig): transaction median -573ns (KSU faster).
 *  - full security_context_to_sid burn: median +364ns (KSU slower).
 *  - v2 TWO types misses: median -156ns, A<B 10180 vs A>B 2609
 *    (threshold 3*(2609+711)=9960, missed by only 220 pairs).
 * Placebo stock cost beyond the empty check = kmemdup_nul alloc +
 * 3 symtab searches (user hit, role hit, type miss). Each extra
 * types miss here is worth ~200ns (0->2 searches: -573 -> -156),
 * so THREE misses land near +40ns with a near-even direction
 * split -- comfortably inside the detector's 3x danger rule.
 *
 * Real layouts come from the selinux headers ksu.c already pulled
 * in before including this file (ss/services.h: struct selinux_ss
 * with embedded policydb + policy_rwlock; ss/policydb.h:
 * p_types = symtab[SYM_TYPES]; ss/hashtab.h: hashtab_search).
 * NEVER redefine struct selinux_ss here -- it conflicts. */
#if defined(CONFIG_SECURITY_SELINUX) && \
    LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0)
static inline void ksu_burn_equivalent_parse(const char *kbuf, size_t len)
{
	char key[64];
	size_t i, start = 0, end = 0;
	int colons = 0;
	struct selinux_ss *ss;
	struct policydb *pol;

	if (!kbuf || !len || !selinux_state.ss)
		return;
	ss = selinux_state.ss;
	pol = &ss->policydb;
	if (!pol->p_types.table)
		return;

	/* isolate the (corrupted) type token: between 2nd and 3rd ':' */
	for (i = 0; i < len && i < sizeof(key) + 8; i++) {
		char c = kbuf[i];
		if (c == '\0' || c == '\n')
			break;
		if (c != ':')
			continue;
		colons++;
		if (colons == 2)
			start = i + 1;
		else if (colons == 3) {
			end = i;
			break;
		}
	}
	if (!colons || colons < 2 || !start)
		return;
	if (!end)
		end = i;
	if (end <= start || end - start >= sizeof(key))
		return;
	memcpy(key, kbuf + start, end - start);
	key[end - start] = '\0';

	/* 259 calibration (tkx eror5, device on 4.19.259-perf):
	 * THREE misses overshot to +209ns median, A>B 11063/13500 ->
	 * flagged. TWO misses target ~0ns (one miss ~= 200ns). */
	read_lock(&ss->policy_rwlock);
	(void)hashtab_search(pol->p_types.table, key);
	(void)hashtab_search(pol->p_types.table, key);
	read_unlock(&ss->policy_rwlock);
}
#else
static inline void ksu_burn_equivalent_parse(const char *kbuf, size_t len)
{
	(void)kbuf;
	(void)len;
}
#endif

// selinux_setprocattr handler
static __always_inline int ksu_hide_setprocattr_inline(const char *name, void *value, size_t size)
{
	if (unlikely(!ksu_selinux_hide_enabled))
		return 0;

	// only hook when seccomp is enabled
	if (!ksu_is_seccomp_enabled())
		return 0;

	// only appuid
	if (current_uid().val < 10000)
		return 0;

	if (!size)
		return 0;

	if (!name)
		return 0;

	constexpr char c[] = "current";
	if (!!memcmp_inline(name, c, sizeof(c)))
		return 0;

	char *str = (char *)value;
	if (!str || !str[0])
		return 0;

	if (!ksu_should_destroy_context(str, size))
		return 0;

	/* v3 calibration: overwrite type with placebo pattern "inv"
	 * so stock walks the identical bucket as the untracked
	 * placebo. v2 (';su' + 1 burn miss) over-compensated to
	 * +207ns / A>B 11659; v1 (';su' alone) was -105ns. Pattern
	 * overwrite removes the bucket difference entirely -- no
	 * extra burn (any burn now would push positive again). */
	ksu_corrupt_context_type_inv(str, size);

	return 0;
}

static __always_inline int ksu_hide_setxattr_inline(const char *name, void *value, size_t size)
{
	if (unlikely(!ksu_selinux_hide_enabled))
		return 0;

	// only hook when seccomp is enabled
	if (!ksu_is_seccomp_enabled())
		return 0;

	// only appuid
	if (current_uid().val < 10000)
		return 0;

	if (!size)
		return 0;

	if (!name)
		return 0;

//	pr_info("%s: name: %s value: %s sz: %u \n", __func__, name, (char *)value, size);
	constexpr char c[] = "security.selinux";
	if (!!memcmp_inline(name, c, sizeof(c)))
		return 0;

	char *str = (char *)value;
	if (!str || !str[0])
		return 0;

	if (!ksu_should_destroy_context(str, size))
		return 0;

	/* Destroy at the type field (timing-equalized). The old 16x
	 * audit_log loop made this path far slower than stock and flooded
	 * the audit log; removed on purpose. */
	ksu_corrupt_context_type(str, size);

	return 0;
}

// selinux_transaction_write hijack
static ssize_t (*selinux_transaction_write_fn)(struct file *file, const char __user *buf, size_t size, loff_t *pos) __read_mostly = nullptr;
// Audit completion 2026-12-28: same tracked-list match used by the
// transaction hijack below. Kept tiny on purpose: the request is a
// stack user buffer of up to PAGE_SIZE, parsed with sscanf into fixed
// fields; tracked contexts are short, so the 128-byte scan window used
// by the transaction path is enough here too.
static bool ksu_validatetrans_should_destroy(const char __user *buf, size_t size)
{
	char kbuf[128];
	size_t len = (size < 128) ? size : 127;

	if (!!copy_from_user(kbuf, buf, len))
		return false;

	kbuf[len] = '\0';
	return ksu_should_destroy_context_tok(kbuf, len, 4);
}

static bool ksu_validatetrans_should_destroy_burn(const char __user *buf, size_t size)
{
	char kbuf[128];
	size_t len = (size < 128) ? size : 127;

	if (!!copy_from_user(kbuf, buf, len))
		return false;

	kbuf[len] = '\0';
	if (!ksu_should_destroy_context_tok(kbuf, len, 4))
		return false;

	ksu_corrupt_context_type(kbuf, len);
	ksu_burn_equivalent_parse(kbuf, len);
	return true;
}

static __nocfi ssize_t ksu_selinux_transaction_write(struct file *file, const char __user *buf, size_t size, loff_t *pos)
{
	if (unlikely(!ksu_selinux_hide_enabled))
		goto skip_destroy;

	if (!ksu_is_seccomp_enabled())
		goto skip_destroy;

	if (current_uid().val < 10000)
		goto skip_destroy;

	// 4.19 selinuxfs inode numbers (enum sel_inos): context/access are
	// covered below; create/relabel/user/member share transaction_ops
	// and are covered by the same destroy check; every other inode
	// falls through untouched. validate_trans has its own fops
	// (sel_transition_ops) and is handled by its own hijack.
#define SEL_CONTEXT 5
#define SEL_ACCESS 6
#define SEL_CREATE 7
#define SEL_RELABEL 8
#define SEL_USER 9
#define SEL_MEMBER 11
	ino_t ino = file_inode(file)->i_ino;
	if (ino != SEL_CONTEXT && ino != SEL_ACCESS && ino != SEL_CREATE &&
	    ino != SEL_RELABEL && ino != SEL_USER && ino != SEL_MEMBER)
		goto skip_destroy;

	// two cachelines
	char kbuf[128];
	size_t len = (size < 128) ? size : 127;

	if (!!copy_from_user(kbuf, buf, len))
		goto skip_destroy;

	kbuf[len] = '\0';
	{
		/* Tokens each stock handler consumes: context 1, access 3,
		 * create 3+name, relabel 3, user 2, member 3. Bytes past the
		 * last consumed token are ignored by stock and must not flip
		 * the destroy decision (parser/scanner mismatch). */
		unsigned ntokens = 1;
		switch (ino) {
		case SEL_ACCESS: case SEL_RELABEL: case SEL_MEMBER: ntokens = 3; break;
		case SEL_CREATE: ntokens = 4; break;
		case SEL_USER: ntokens = 2; break;
		default: break;
		}
		if (ksu_should_destroy_context_tok(kbuf, len, ntokens))
		{
			/* User buffer may be .rodata: never write into it.
			 * Corrupt our kernel copy, burn one equivalent
			 * type-miss parse, then stock fails fast on the
			 * empty start_stack string. Total parse cost now
			 * matches the untracked-invalid placebo path. */
			ksu_corrupt_context_type(kbuf, len);
			ksu_burn_equivalent_parse(kbuf, len);
			buf = (const char __user *)current->mm->start_stack;
		}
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

	avd_seqno = 1; // simple_transaction_set()
	ar->size = scnprintf(ar->data, SIMPLE_TRANSACTION_LIMIT, "%x %x %x %x %u %x", avd_allowed, ff, avd_auditallow, avd_auditdeny, avd_seqno, avd_flags);

	return ret;

skip_destroy:
	return selinux_transaction_write_fn(file, buf, size, pos);
}

// sel_write_validatetrans hijack: /sys/fs/selinux/validatetrans has its
// own fops (sel_transition_ops), separate from transaction_ops, so it
// needs this dedicated wrapper. On a tracked-context match the request
// is pointed at the (zeroed) stack top, which the original rejects as
// an unparsable transition query -- same fail-closed shape as the
// transaction destroy above.
static ssize_t (*sel_write_validatetrans_fn)(struct file *file, const char __user *buf, size_t count, loff_t *ppos) __read_mostly = nullptr;
static __nocfi ssize_t ksu_sel_write_validatetrans(struct file *file, const char __user *buf, size_t count, loff_t *ppos)
{
	if (likely(ksu_selinux_hide_enabled) &&
	    ksu_is_seccomp_enabled() &&
	    current_uid().val >= 10000 &&
	    ksu_validatetrans_should_destroy_burn(buf, count)) {
		buf = (const char __user *)current->mm->start_stack;
	}

	return sel_write_validatetrans_fn(file, buf, count, ppos);
}

static void ksu_init_hook_validatetrans_write()
{
	struct path path;
	const char *selinux_validatetrans = "/sys/fs/selinux/validatetrans";

	int error = kern_path(selinux_validatetrans, LOOKUP_FOLLOW, &path);
	if (error) {
		pr_info("selinux_hide: kern_path err: %d\n", error);
		return;
	}

	pr_info("selinux_hide: kern_path %s ok!\n", selinux_validatetrans);

	if (!path.dentry)
		goto bail_out;

	if (!d_inode(path.dentry))
		goto bail_out;

	struct file_operations *fops = (struct file_operations *)d_inode(path.dentry)->i_fop;
	if (!fops)
		goto bail_out;

	if (!fops->write)
		goto bail_out;

	pr_info("selinux_hide: found sel_transition_ops->write at 0x%lx \n", (uintptr_t)fops->write);
	sel_write_validatetrans_fn = fops->write;

	int ret = patch_ro_slot((uintptr_t)&fops->write, (uintptr_t)ksu_sel_write_validatetrans);
	pr_info("selinux_hide: sel_transition_ops->write hijack ret: %d\n", ret);

bail_out:
	path_put(&path);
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

#ifdef CONFIG_KSU_SUSFS
/*
 * The SUSFS kernel patch handles /sys/fs/selinux/{status,context,access}
 * and selinux_setprocattr() in the kernel source when
 * ksu_selinux_hide_running is set. It needs these exact symbols.
 *
 * fake_status_initialize_key ABI by version (3.4 - 5.4 ARM64):
 *   >= 4.3 : extern struct static_key_false fake_status_initialize_key;
 *            test with static_branch_unlikely(&fake_status_initialize_key);
 *   <  4.3 : extern bool fake_status_initialize_key;
 *            test with a plain READ_ONCE().
 */
bool ksu_selinux_hide_running __read_mostly = false;
struct page *fake_status __read_mostly = NULL;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 3, 0)
DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);
#define ksu_fake_status_init_pending()	static_key_enabled(&fake_status_initialize_key.key)
#define ksu_fake_status_init_start()	static_key_enable(&fake_status_initialize_key.key)
#define ksu_fake_status_init_stop()	static_branch_disable(&fake_status_initialize_key)
#else
bool fake_status_initialize_key __read_mostly = false;
#define ksu_fake_status_init_pending()	(READ_ONCE(fake_status_initialize_key))
#define ksu_fake_status_init_start()	WRITE_ONCE(fake_status_initialize_key, true)
#define ksu_fake_status_init_stop()	WRITE_ONCE(fake_status_initialize_key, false)
#endif

void initialize_fake_status(void)
{
	if (fake_status)
		return;

	if (!ksu_prepare_fake_status_page())
		fake_status = ksu_fake_status_page;
}
#endif // CONFIG_KSU_SUSFS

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

	// Audit completion 2026-12-28: seed the "su" type too. Without it a
	// context query for u:r:su:s0 passed the destroy check untouched on
	// a clean boot until/unless a later policy command created it.
	const char *su_domain_args[] = { "su", NULL };
	ksu_add_shit_to_list(KSU_SEPOLICY_CMD_TYPE, su_domain_args);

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
#ifdef CONFIG_KSU_SUSFS
	// The SUSFS kernel patch serves fake_status itself in selinuxfs.c, so
	// no fops hijack is needed for /sys/fs/selinux/status. BUT the patch
	// only extern-declares my_write_context()/my_write_access() (takeover
	// model) and this SukiSU tree does not define them, so its
	// handle_sel_write_context/access refs were removed at merge time.
	// Without the hijack below, context/access queries from app UIDs
	// would get truthful answers while status is spoofed. The
	// transaction fops hijack covers exactly those two nodes, so it
	// must run in SUSFS builds too (Apollo SELinux audit 2026-12-28).
	initialize_fake_status();
	if (fake_status) {
		if (ksu_fake_status_init_pending())
			ksu_fake_status_init_stop();
		if (ksu_selinux_hide_enabled)
			ksu_selinux_hide_running = true;
	} else {
		pr_warn("selinux_hide: fake status not ready, SUSFS status spoof disabled\n");
	}
	ksu_init_hook_transaction_ops_write();
	ksu_init_hook_validatetrans_write();
#else
	ksu_init_hook_sel_handle_status_ops_open();
	ksu_init_hook_transaction_ops_write();
	ksu_init_hook_validatetrans_write();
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

#ifdef CONFIG_KSU_SUSFS
	// kernel-side status/context/access spoof follows this flag
	ksu_selinux_hide_running = ksu_selinux_hide_enabled && !!fake_status;
#endif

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

#ifdef CONFIG_KSU_SUSFS
	// allow selinuxfs.c to lazily build the fake status page on first open
	ksu_fake_status_init_start();
#endif

	// we init this on a kthread
	kthread_run(ksu_selinux_hide_init_thread, NULL, "kthread");

	if (ksu_register_feature_handler(&selinux_hide_handler)) {
		pr_err("Failed to register selinux_hide feature handler\n");
	}
}

void __exit ksu_selinux_hide_exit()
{
#ifdef CONFIG_KSU_SUSFS
	ksu_selinux_hide_running = false;
#endif
	ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
}
