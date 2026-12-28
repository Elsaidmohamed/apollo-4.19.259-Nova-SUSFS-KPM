/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * kpm_hide — KPM module: comprehensive root/Zygisk hiding layer
 * for Apollo 4.19.259 (ROOT252 + SukiSU Nova + SUSFS v2.3.0 + KPM).
 *
 * Additive layer OVER the in-kernel SUSFS/SukiSU hiding (SUS_PATH,
 * SUS_MOUNT, SUS_KSTAT, OPEN_REDIRECT, SUS_MAP, selinux_hide).
 * Acts ONLY on unprivileged app processes that are NOT granted root
 * by SukiSU: UID >= 10000 AND __ksu_is_allow_uid(uid)==false.
 * Root shell, ksud, manager and system (UID<10000) pass through.
 *
 * Coverage (app-visible surfaces):
 *  1. openat/faccessat/newfstatat/readlinkat/execve/execveat:
 *     known root/Zygisk artifacts outside the SUSFS list -> ENOENT
 *     (execve -> ENOENT as well, so `which su` style probes fail).
 *  2. getxattr/listxattr on hidden paths -> ENODATA.
 *  3. getdents64: dirent64 entries matching the hide-name list are
 *     compacted out of the user buffer in place.
 *  4. process_vm_readv / ptrace(PEEK*) from an app against another
 *     process -> EPERM (blocks cross-process memory snooping used
 *     by some detectors to read a root helper's memory).
 *  5. init_module/finit_module/delete_module from app UID -> EPERM.
 *  6. uname: "test-keys" scrubbed from release/version fields.
 *
 * Safety: hook_wrap chains only; missing symbols skip that hook;
 * bounded user copies (512B); no allocation in hook context.
 *
 * Offsets (verified vs out/vmlinux disassembly of SELinuxFix2):
 *  task_struct->cred = 1728 (0x6c0), cred->uid = 4
 *  (CONFIG_DEBUG_CREDENTIALS off: atomic usage then uid).
 * Re-derive both if you rebuild with a different config.
 */

#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <uapi/asm-generic/unistd.h>
#include <linux/uaccess.h>
#include <syscall.h>
#include <linux/string.h>
#include <kputils.h>
#include <asm/current.h>
#include <hook.h>
#include <kallsyms.h>
#include <log.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>

#ifndef __NR_newfstatat
#define __NR_newfstatat 79
#endif

KPM_NAME("kpm_hide");
KPM_VERSION("1.3.0");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("Elsaidmohamed");
KPM_DESCRIPTION("Comprehensive root/Zygisk hiding for unprivileged apps (additive layer over SUSFS).");

#define TASK_CRED_OFF 1728
#define CRED_UID_OFF 4
#define HIDE_ENOENT 2
#define HIDE_ENODATA 61
#define HIDE_EPERM 1
#define HIDE_EINVAL 22

/* Native Root probes (Duck Detector style):
 * - KernelSU/SukiSU legacy prctl probe: prctl(option=0xDEADBEEF, cmd, ...)
 * - ksu_driver install probe: reboot(0xDEADBEEF, 0xCAFEBABE, cmd, arg)
 *   and SUSFS variant reboot(0xDEADBEEF, SUSFS_MAGIC, cmd, arg).
 * - ksu_driver fd ioctl probes: KSU_IOCTL_* all use _IOC('K', nr).
 * Apps must see these as if the root driver were absent. */
#define KSU_PRCTL_MAGIC 0xDEADBEEFUL
#define KSU_REBOOT_MAGIC1 0xDEADBEEF
#define KSU_REBOOT_MAGIC2 0xCAFEBABE
#define SUSFS_REBOOT_MAGIC 0x53555346 /* 'SUSF' */

typedef unsigned long (*copy_from_user_fn)(void *to, const void __user *from, unsigned long n);
static copy_from_user_fn kf_copy_from_user;
static int hide_copy_from_user(void *to, const void __user *from, int n)
{
    if (!kf_copy_from_user)
        return -1;
    return kf_copy_from_user(to, from, (unsigned long)n) != 0 ? -1 : 0;
}

typedef bool (*is_allow_uid_t)(unsigned int uid);
static is_allow_uid_t kf_is_allow_uid;

/* Resolved via symbol_lookup_name (KP export), NOT via the
 * kallsyms_lookup_name function pointer: HMA++ (working reference)
 * never imports kallsyms_lookup_name directly. */
extern unsigned long symbol_lookup_name(const char *name);

static int hide_uid_gate(void)
{
    void *task = current;
    void *cred;
    unsigned int uid;
    if (!task)
        return 0;
    cred = *(void **)((char *)task + TASK_CRED_OFF);
    if (!cred)
        return 0;
    uid = *(unsigned int *)((char *)cred + CRED_UID_OFF);
    if (uid < 10000)
        return 0;
    if (kf_is_allow_uid && kf_is_allow_uid(uid))
        return 0;
    return 1;
}

/* paths (prefix, '/' boundary) hidden from apps */
static const char *const hide_paths[] = {
    "/data/adb", "/data/magisk", "/cache/magisk", "/dev/magisk",
    "/magisk", "/data/sukisu", "/data/ksu", "/data/local/ksu",
    "/data/local/magisk", "/sbin/.magisk", "/dev/.magisk",
    "/system/xbin/su", "/system/bin/su", "/system/sbin/su",
    "/su/bin/su", "/su/xbin/su", "/sbin/su", "/vendor/bin/su",
    "/system/framework/XposedBridge.jar", "/data/misc/lspd",
    "/data/local/lspd", "/system/lib64/libriru.so",
    "/system/lib/libriru.so", "/system/lib64/libzygisk.so",
    "/dev/zygisk", "/data/zygisk", "/dev/.zygisk", "/data/adb/.zygisk",
    "/data/unencrypted/magisk", "/data/media/0/Magisk",
    "/sdcard/Magisk", "/storage/emulated/0/Magisk",
    "/dev/kpatch", "/data/local/apatch", "/dev/apatch", "/proc/kpatch",
    "/data/adb/tricky_store", "/data/adb/playintegrityfix",
    "/data/adb/modules_update", "/data/adb/post-fs-data.d",
    "/data/adb/service.d", "/data/adb/modules/.zn", "/data/adb/.zn",
    "/dev/.zn", "/data/data/com.topjohnwu.magisk",
    "/data/data/com.sukisu.nova", "/data/data/me.weishu.kernelsu",
    "/data/data/moe.shizuku.privileged.api",
    "/sys/module/sukisu", "/sys/module/kernelsu", "/sys/module/magisk",
    "/sys/module/zygisk", "/data/adb/lspatch", "/data/local/tmp/lspatch",
    "/data/adb/ksud", "/data/adb/kpatch", "/data/adb/apd",
    "/data/adb/apatch", "/dev/sukisu", "/proc/sukisu",
    "/data/sukisu-nova", "/data/adb/suki", "/data/adb/sukisu-nova",
    "/data/adb/sukisu_ultra", "/data/local/sukisu",
    "/data/adb/ksu.db", "/data/adb/sukisu.db", "/data/adb/magisk.db",
    "/data/adb/magisk.img", "/data/adb/magisk",
    "/data/system/nyazygisk", "/data/system/zygisk",
    "/data/adb/nyazygisk", "/dev/nyazygisk",
    "/data/system/cn.geektang.privacyspace.vgysaBdCkiqP8hlEl8zH",
    "/data/data/com.parallelc.micts", "/data/data/com.omarea.vtools",
    /* Native Root runtime residue: /data/local/tmp metadata drift,
     * root-manager staging files, ksud/magisk leftovers. */
    "/data/local/tmp/.magisk", "/data/local/tmp/magisk",
    "/data/local/tmp/ksu", "/data/local/tmp/sukisu",
    "/data/local/tmp/ksud", "/data/local/tmp/zygisk",
    "/data/local/tmp/.zn", "/data/local/tmp/lspatch",
    "/data/local/tmp/tricky_store", "/data/local/tmp/busybox",
    "/data/adb/ksu", "/data/adb/sukisu",
    "/proc/self/maps", "/proc/self/smaps",
    "/dev/ksu", "/dev/ksu_driver", "/dev/.ksu",
    NULL,
};

/* bare names hidden in directory listings (getdents64) */
static const char *const hide_names[] = {
    "magisk", "magiskinit", "magiskpolicy", "magiskboot", "magiskhide",
    "magiskd", "magisk.db", "magisk.img", "busybox",
    "su", "daemonsu", "Superuser.apk", "supersu",
    "kernelsu", "ksud", "sukisu", "suki", "ksu", "apatch", "apd",
    "kpatch", "kpimg", "kptools",
    "zygisk", "zygisksu", "rezygisk", "neozygisk", "shamiko",
    "riru", "libriru.so", "libzygisk.so", "zygiskd", "zn-daemon",
    "lspd", "lsposed", "lspatch", "XposedBridge.jar",
    "tricky_store", "playintegrityfix", "keybox.xml",
    "nbzygisk", "zygisk_next", "zygisknext",
    "nyazygisk", "nya_zygisk", "nyazygiskd",
    "cn.geektang.privacyspace.vgysaBdCkiqP8hlEl8zH",
    "com.parallelc.micts", "com.omarea.vtools",
    /* Native Root: root-process / manager residue names in listings */
    "ksu_driver", "ksud64", "magiskd64", "zygiskd64",
    ".magisk", ".sukisu", ".ksu",
    "modules_update", "modules_update.img", "post-fs-data.d", "service.d",
    NULL,
};

static int path_is_hidden(const char *p)
{
    int i;
    for (i = 0; hide_paths[i]; i++) {
        const char *pat = hide_paths[i];
        int n = 0;
        while (pat[n] && p[n] == pat[n])
            n++;
        if (!pat[n] && (p[n] == '\0' || p[n] == '/'))
            return 1;
    }
    return 0;
}

static int name_is_hidden(const char *name)
{
    int i;
    for (i = 0; hide_names[i]; i++) {
        if (strcmp(name, hide_names[i]) == 0)
            return 1;
    }
    return 0;
}

static int read_path_arg(void *args, int idx, char *buf, int sz)
{
    const char __user *up = (const char __user *)(uintptr_t)syscall_argn(args, idx);
    long r;
    if (!up)
        return -1;
    r = compat_strncpy_from_user(buf, up, sz);
    if (r < 0)
        return -1;
    buf[sz - 1] = '\0';
    return (int)r;
}

static void deny_path(hook_fargs4_t *args, int idx, long err)
{
    char buf[512];
    if (!hide_uid_gate())
        return;
    if (read_path_arg(args, idx, buf, sizeof(buf)) < 0)
        return;
    if (path_is_hidden(buf)) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(long)-err;
    }
}

static void before_openat(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    deny_path(args, 1, HIDE_ENOENT);
}

static void before_faccessat(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    deny_path(args, 1, HIDE_ENOENT);
}

static void before_newfstatat(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    deny_path(args, 1, HIDE_ENOENT);
}

static void before_readlinkat(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    deny_path(args, 1, HIDE_ENOENT);
}

static void before_execve(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    deny_path(args, 0, HIDE_ENOENT);
}

static void before_xattr(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    deny_path(args, 0, HIDE_ENODATA);
}

static void before_module_op(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    if (!hide_uid_gate())
        return;
    args->skip_origin = 1;
    args->ret = (uint64_t)(long)-HIDE_EPERM;
}

static void before_process_vm_readv(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    if (!hide_uid_gate())
        return;
    /* arg0 = pid; deny cross-process reads by apps entirely */
    if ((long)syscall_argn(args, 0) > 0) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(long)-HIDE_EPERM;
    }
}

static void before_ptrace(hook_fargs4_t *args, void *udata)
{
    long request;
    (void)udata;
    if (!hide_uid_gate())
        return;
    request = (long)syscall_argn(args, 0);
    /* PTRACE_PEEKTEXT=1, PEEKDATA=2, PEEKUSER=3, CONT=7, ATTACH=16 */
    if (request == 1 || request == 2 || request == 3 ||
        request == 7 || request == 16) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(long)-HIDE_EPERM;
    }
}

/* --- Native Root: driver-interface probes --- */
static void before_prctl(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    if (!hide_uid_gate())
        return;
    /* arg0 = prctl option; KernelSU probe uses 0xDEADBEEF as option. */
    if ((unsigned long)syscall_argn(args, 0) == KSU_PRCTL_MAGIC) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(long)-HIDE_EINVAL;
    }
}

static void before_reboot_probe(hook_fargs4_t *args, void *udata)
{
    (void)udata;
    if (!hide_uid_gate())
        return;
    /* arg0 = magic1, arg1 = magic2: ksu_driver install / SUSFS channel.
     * Never let an app reach it; a stock kernel would reject the magic. */
    if ((int)syscall_argn(args, 0) == KSU_REBOOT_MAGIC1 &&
        ((int)syscall_argn(args, 1) == KSU_REBOOT_MAGIC2 ||
         (int)syscall_argn(args, 1) == (int)SUSFS_REBOOT_MAGIC)) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(long)-HIDE_EINVAL;
    }
}

static void before_ioctl_ksu(hook_fargs4_t *args, void *udata)
{
    unsigned long req;
    (void)udata;
    if (!hide_uid_gate())
        return;
    /* arg1 = request; KSU ioctls are _IOC(dir,'K',nr,size):
     * bits 8..15 hold the type 'K' (0x4B). */
    req = (unsigned long)syscall_argn(args, 1);
    if (((req >> 8) & 0xffUL) == 0x4BUL) {
        args->skip_origin = 1;
        args->ret = (uint64_t)(long)-HIDE_EINVAL;
    }
}

/* Scrub root strings from a user buffer read() chunk (proc/cgroup/maps).
 * Replaces matches with 'x' bytes of equal length so offsets/lengths
 * stay valid; only runs on chunks that contain a known marker. */
static const char *const scrub_words[] = {
    "magisk", "zygisk", "kernelsu", "sukisu", "ksud",
    "riru", "lsposed", "shamiko", "nyazygisk",
    "cn.geektang.privacyspace", "com.topjohnwu.magisk",
    "com.sukisu.nova", "me.weishu.kernelsu",
    NULL,
};

static int buf_contains(const char *buf, long len, const char *word)
{
    long wl = 0;
    long i;
    while (word[wl])
        wl++;
    if (wl <= 0 || len < wl)
        return 0;
    for (i = 0; i + wl <= len; i++) {
        long j;
        for (j = 0; j < wl; j++) {
            if (buf[i + j] != word[j])
                break;
        }
        if (j == wl)
            return 1;
    }
    return 0;
}

static void scrub_buf(char *buf, long len)
{
    int w;
    for (w = 0; scrub_words[w]; w++) {
        const char *word = scrub_words[w];
        long wl = 0;
        long i;
        while (word[wl])
            wl++;
        for (i = 0; i + wl <= len; i++) {
            long j;
            for (j = 0; j < wl; j++) {
                if (buf[i + j] != word[j])
                    break;
            }
            if (j == wl) {
                for (j = 0; j < wl; j++)
                    buf[i + j] = 'x';
            }
        }
    }
}

static int chunk_has_marker(const char *buf, long len)
{
    int w;
    for (w = 0; scrub_words[w]; w++) {
        if (buf_contains(buf, len, scrub_words[w]))
            return 1;
    }
    return 0;
}

/* read/pread64 after-hook: scrub root strings (cgroup leakage,
 * proc status/cgroup/maps self-process IOC, kernel-string leaks).
 * Bounded to 4KB chunks; longer reads pass through untouched chunks. */
static void after_read_scrub(hook_fargs4_t *args, void *udata)
{
    long nread;
    char __user *ubuf;
    unsigned long count;
    long done;
    (void)udata;
    if (!hide_uid_gate())
        return;
    nread = (long)args->ret;
    if (nread <= 0)
        return;
    ubuf = (char __user *)(uintptr_t)syscall_argn(args, 1);
    count = (unsigned long)syscall_argn(args, 2);
    if (!ubuf || count == 0 || (unsigned long)nread > count)
        return;
    done = 0;
    while (done < nread) {
        char chunk[4096];
        long want = nread - done;
        if (want > (long)sizeof(chunk))
            want = (long)sizeof(chunk);
        if (hide_copy_from_user(chunk, ubuf + done, (int)want) != 0)
            return;
        if (chunk_has_marker(chunk, want)) {
            scrub_buf(chunk, want);
            if (compat_copy_to_user(ubuf + done, chunk, (unsigned long)want) != 0)
                return;
        }
        done += want;
    }
}

/* getdents64 after-hook: compact out hidden dirent64 entries.
 * struct linux_dirent64 { u64 ino; s64 off; u16 reclen; u8 type; char name[]; }
 */
struct hide_dirent64 {
    uint64_t ino;
    int64_t off;
    uint16_t reclen;
    uint8_t type;
    char name[1];
};

static void after_getdents64(hook_fargs4_t *args, void *udata)
{
    long nread;
    char __user *ubuf;
    unsigned int count;
    long pos;
    long outpos;
    (void)udata;
    if (!hide_uid_gate())
        return;
    nread = (long)args->ret;
    if (nread <= 0)
        return;
    ubuf = (char __user *)(uintptr_t)syscall_argn(args, 1);
    count = (unsigned int)syscall_argn(args, 2);
    if (!ubuf || (long)count < nread)
        return;

    outpos = 0;
    pos = 0;
    while (pos + 19 <= nread) {
        struct hide_dirent64 hdr;
        char namebuf[256];
        unsigned int reclen;
        if (hide_copy_from_user(&hdr, ubuf + pos, 19) != 0)
            return;
        reclen = hdr.reclen;
        if (reclen < 19 || pos + (long)reclen > nread)
            break;
        if (hide_copy_from_user(namebuf, ubuf + pos + 19,
                                  sizeof(namebuf) - 1) != 0)
            break;
        namebuf[sizeof(namebuf) - 1] = '\0';
        if (!name_is_hidden(namebuf)) {
            if (outpos != pos) {
                /* shift this entry down */
                char tmp[1024];
                unsigned int chunk = reclen;
                if (chunk > sizeof(tmp))
                    chunk = sizeof(tmp);
                if (hide_copy_from_user(tmp, ubuf + pos, chunk) != 0)
                    return;
                if (compat_copy_to_user(ubuf + outpos, tmp, chunk) != 0)
                    return;
            }
            outpos += reclen;
        }
        pos += reclen;
    }
    if (outpos != nread)
        args->ret = (uint64_t)outpos;
}

/* uname after-hook: scrub "test-keys" leftovers (SUSFS spoofs most;
 * this is belt-and-braces on the user copy). struct new_utsname is
 * 6 x 65-byte fields; release=field2 (offset 65), version=field3 (130). */
static void after_uname(hook_fargs4_t *args, void *udata)
{
    char __user *up;
    char field[65];
    int off;
    (void)udata;
    if (!hide_uid_gate())
        return;
    if ((long)args->ret != 0)
        return;
    up = (char __user *)(uintptr_t)syscall_argn(args, 0);
    if (!up)
        return;
    for (off = 65; off <= 130; off += 65) {
        if (hide_copy_from_user(field, up + off, (int)sizeof(field) - 1) != 0)
            continue;
        field[sizeof(field) - 1] = '\0';
        if (kf_strstr(field, "test-keys") != NULL ||
            kf_strstr(field, "test_keys") != NULL) {
            /* zero the field in user memory */
            char zero[65];
            kf_memset(zero, 0, sizeof(zero));
            compat_copy_to_user(up + off, zero, sizeof(zero));
        }
    }
}

static int hooked;
static long hide_init(const char *args, const char *event, void *__user reserved)
{
    hook_err_t err;
    (void)args;
    (void)event;
    (void)reserved;

    /* Resolve kernel helpers through symbol_lookup_name only.
     * Failures here must NOT abort init: hooks still install. */
    kf_copy_from_user = (copy_from_user_fn)symbol_lookup_name("__arch_copy_from_user");
    kf_is_allow_uid = (is_allow_uid_t)symbol_lookup_name("__ksu_is_allow_uid");
    pr_info("kpm_hide init, allow_uid=%llx\n", (uint64_t)kf_is_allow_uid);

    /* Use hook_syscalln/unhook_syscalln exactly like the working
     * reference HMA++: dispatcher-aware, falls back internally. */
    err = hook_syscalln(__NR_openat, 4, before_openat, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_faccessat, 3, before_faccessat, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_newfstatat, 4, before_newfstatat, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_readlinkat, 3, before_readlinkat, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_execve, 3, before_execve, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_getxattr, 4, before_xattr, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_listxattr, 3, before_xattr, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_getdents64, 3, NULL, after_getdents64, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_process_vm_readv, 6, before_process_vm_readv, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_ptrace, 4, before_ptrace, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_init_module, 3, before_module_op, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_finit_module, 3, before_module_op, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_delete_module, 2, before_module_op, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_uname, 1, NULL, after_uname, NULL);
    if (!err) hooked++;
    /* Native Root driver probes */
    err = hook_syscalln(__NR_prctl, 5, before_prctl, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_reboot, 4, before_reboot_probe, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_ioctl, 3, before_ioctl_ksu, NULL, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_read, 3, NULL, after_read_scrub, NULL);
    if (!err) hooked++;
    err = hook_syscalln(__NR_pread64, 4, NULL, after_read_scrub, NULL);
    if (!err) hooked++;

    pr_info("kpm_hide: %d syscall hooks installed\n", hooked);
    return 0;
}

static long hide_ctl0(const char *args, char *__user out_msg, int outlen)
{
    char msg[64];
    (void)args;
    snprintf(msg, sizeof(msg), "kpm_hide hooks=%d", hooked);
    if (out_msg && outlen > 0)
        compat_copy_to_user(out_msg, msg, sizeof(msg) < (unsigned int)outlen ? sizeof(msg) : (unsigned int)outlen);
    return 0;
}

static long hide_exit(void *__user reserved)
{
    (void)reserved;
    unhook_syscalln(__NR_openat, before_openat, NULL);
    unhook_syscalln(__NR_faccessat, before_faccessat, NULL);
    unhook_syscalln(__NR_newfstatat, before_newfstatat, NULL);
    unhook_syscalln(__NR_readlinkat, before_readlinkat, NULL);
    unhook_syscalln(__NR_execve, before_execve, NULL);
    unhook_syscalln(__NR_getxattr, before_xattr, NULL);
    unhook_syscalln(__NR_listxattr, before_xattr, NULL);
    unhook_syscalln(__NR_getdents64, NULL, after_getdents64);
    unhook_syscalln(__NR_process_vm_readv, before_process_vm_readv, NULL);
    unhook_syscalln(__NR_ptrace, before_ptrace, NULL);
    unhook_syscalln(__NR_init_module, before_module_op, NULL);
    unhook_syscalln(__NR_finit_module, before_module_op, NULL);
    unhook_syscalln(__NR_delete_module, before_module_op, NULL);
    unhook_syscalln(__NR_uname, NULL, after_uname);
    unhook_syscalln(__NR_prctl, before_prctl, NULL);
    unhook_syscalln(__NR_reboot, before_reboot_probe, NULL);
    unhook_syscalln(__NR_ioctl, before_ioctl_ksu, NULL);
    unhook_syscalln(__NR_read, NULL, after_read_scrub);
    unhook_syscalln(__NR_pread64, NULL, after_read_scrub);
    pr_info("kpm_hide exit\n");
    return 0;
}

KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
