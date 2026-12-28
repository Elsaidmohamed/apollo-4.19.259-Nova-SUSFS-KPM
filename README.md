# Apollo 4.19.259 — SukiSU Nova + SUSFS v2.3.0 + KPM (SELinuxFix2)

Xiaomi Mi 10T (Apollo) Linux 4.19.259 kernel (ROOT252 / Immensity-X tree) with SukiSU Nova v3.0.0 + SUSFS v2.3.0 (Non-GKI, 4.19 port) + KPM (KernelPatch) integrated.

**This repository now contains only the latest device-verified build.** The previous upload was fully replaced on 2026-12-28 at the owner's request: source updated to commits `105c8192046e` (SUSFS+KPM merge), `8759bc41a0e7` (SELinux context/access fix) and `1641d3a9f202` (SELinux hiding completion), and the GitHub Release was recreated with assets from that exact build only. No old assets remain.

Booted and tested on device: SUSFS, KPM, ADB root, LSM hooks, SELinux Enforcing, NyaZygisk, Camera and Wi-Fi working.

## Release (flash this)

Latest release assets (see Releases tab):

- `IMMENSITY-X-APOLLO-SukiSU-Nova-v3.0.0-4.19.259-ROOT252-SUSFS-v2.3.0-KPM-Patched-SELinuxFix2.zip` — AnyKernel3 flashable zip (MIUI payload; `kernels/miui/Image` is the KernelPatch-patched SELinuxFix2 image). Flash on a MIUI-based ROM.
- `Image.patched` — the KernelPatch-patched kernel image inside the zip.
- `vmlinux` — unstripped vmlinux of this build.
- `out.tar.gz` — full `out/` directory of this build for incremental rebuilds.

## Build (incremental, no clean)

Restore `out/` from the release asset, place `apollo-susfs-kpm.config` at `out/.config`, then run `./build.sh` (Clang/LLVM/LLD 14.0.6, `KSU_VERSION=30007`, `KSU_VERSION_FULL=v3.0.0-sukisu-nova`). Do not run `make clean`/`mrproper` and do not delete `out/`. Full details, conflict resolutions, KPM patching and the superkey are documented in `REPORT.md` / `REPORT.txt`; SELinux audit and fixes are in `SELINUX-AUDIT-2026-12-28.md`, `SELINUX-FIX-REPORT.md` and `SELINUX-COMPLETION-APPENDIX.md`. KernelPatch sources are in `kernelpatch/`; SUSFS/KernelSU patches are in `patches/`.
