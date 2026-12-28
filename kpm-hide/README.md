# kpm_hide — KPM comprehensive hiding module (Apollo 4.19.259)

Additive KPM layer **over** the in-kernel SUSFS v2.3.0 + SukiSU Nova hiding
(SUS_PATH / SUS_MOUNT / SUS_KSTAT / OPEN_REDIRECT / SUS_MAP / selinux_hide).
It only affects unprivileged apps that are **not** granted root in SukiSU
(UID ≥ 10000 and `__ksu_is_allow_uid(uid)==false`). Root shell, ksud, the
SukiSU manager and system processes are never touched.

## What it hides (14 syscall hooks)

| Surface | Behaviour for apps |
|---|---|
| `openat`, `faccessat`, `newfstatat`, `readlinkat`, `execve` | known root/Zygisk artifacts → `ENOENT` |
| `getxattr`, `listxattr` on hidden paths | `ENODATA` |
| `getdents64` | hidden dirent64 entries compacted out of the listing |
| `process_vm_readv`, `ptrace` PEEK/ATTACH/CONT | `EPERM` (no cross-process snooping) |
| `init_module` / `finit_module` / `delete_module` | `EPERM` |
| `uname` | `test-keys` scrubbed (SUSFS already spoofs; belt-and-braces) |

Hidden paths include `/data/adb`, Magisk/SukiSU/KernelSU/APatch leftovers,
`/sbin/su` family, Zygisk dirs (`zygisksu`, `rezygisk`, `neozygisk`,
`shamiko`, `nbzygisk`, `zygisk_next`), LSPosed/Riru, TrickyStore,
PlayIntegrityFix, `/sys/module/{sukisu,kernelsu,magisk,zygisk}`, manager
data dirs, and more. Hidden listing names include `magisk`, `ksud`,
`sukisu`, `zygisk`, `shamiko`, `lspd`, `kpatch`, `busybox`, `su`, etc.

## Build

```bash
make KP_DIR=/path/to/kp-build TARGET_COMPILE=aarch64-linux-gnu-
# produces kpm_hide.kpm (19 KB, aarch64 relocatable ELF)
```

Requires the same KernelPatch header tree used to build `kpimg`
(`SukiSU_KernelPatch_patch` fork). Offsets `task_struct->cred=1728`,
`cred->uid=4` were verified against the SELinuxFix2 `vmlinux`
disassembly — re-derive them if you rebuild the kernel with a
different config.

## Install (on device, as root)

Option A — SukiSU manager: KPM page → load `kpm_hide.kpm`.

Option B — terminal:

```sh
cp kpm_hide.kpm /data/adb/kpm/kpm_hide.kpm
ksud kpm load /data/adb/kpm/kpm_hide.kpm
ksud kpm list        # kpm_hide should appear
```

Option C — auto-load at boot: copy `load-kpm-hide.sh` to
`/data/adb/service.d/load-kpm-hide.sh` (chmod 755) with
`kpm_hide.kpm` next to it or in `/data/adb/kpm/`.

Verify: `ksud kpm info kpm_hide` / control0 returns `kpm_hide hooks=14`.

## Unload

```sh
ksud kpm unload kpm_hide
```

## Honest limits

- This closes *kernel-visible* surfaces for non-root apps. It cannot
  hide what apps read from Java framework APIs (PackageManager,
  Build fields, SELinux `status` page already handled in-kernel),
  Play Integrity verdicts, or hardware-backed attestation. Use
  TrickyStore/PlayIntegrityFix modules for those.
- Apps granted root in SukiSU still see everything (by design).
- Always test `ksud kpm list` and a known detector app after loading;
  unload immediately if anything misbehaves (`ksud kpm unload kpm_hide`).
