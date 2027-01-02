#!/usr/bin/env bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Same toolchain as this tree's build.sh: system LLVM 14 (clang-14 / ld.lld-14).
# Install on Debian/Ubuntu: sudo apt-get install -y clang-14 lld-14
# Host tools first so generic cross `as` (if a cross binutils is on PATH)
# can never leak arm64 -EL into host compiles (same guard as 315 build).
mkdir -p "$HOME/work/hostbin"
for t in as ld ar nm objcopy objdump strip ranlib gcc g++; do
  ln -sf "/usr/bin/$t" "$HOME/work/hostbin/$t" 2>/dev/null || true
done
mkdir -p "$HOME/llvm14bin"
for t in ar nm objcopy objdump strip ranlib readelf; do
  ln -sf "/usr/bin/llvm-$t-14" "$HOME/llvm14bin/llvm-$t" 2>/dev/null || true
done
export PATH="$HOME/work/hostbin:$HOME/llvm14bin:/usr/local/bin:/usr/bin:/bin"
unset AS CC LD AR NM OBJCOPY OBJDUMP STRIP HOSTCC HOSTCXX HOSTLD CFLAGS LDFLAGS LLVM14_COMPAT TINFO5_LIB
export KCONFIG_NOSILENTUPDATE=1
# --- Settings Kernel version fix (same as 315 1.0.1) ---
# Clean release without trailing + ...
export KERNELRELEASE_OVERRIDE="${KERNELRELEASE_OVERRIDE:-4.19.259-perf}"
# ... and a short 246-style compiler banner (Proton/LLVM14 nested-paren URL
# banners make MIUI Settings show "Unavailable"). mkcompile_h honours these.
export KBUILD_COMPILER_STRING="${KBUILD_COMPILER_STRING:-Ubuntu clang version 18.1.3 (1ubuntu1)}"
export KBUILD_LINKER_STRING="${KBUILD_LINKER_STRING:-Ubuntu LLD 18.1.3}"
OUT_DIR="${ROOT_DIR}/out"
mkdir -p "${OUT_DIR}"
MAKE_ARGS=(-C "${ROOT_DIR}" "O=${OUT_DIR}" "KERNELRELEASE_OVERRIDE=${KERNELRELEASE_OVERRIDE}" ARCH=arm64 SUBARCH=arm64 CC=clang-14 HOSTCC=clang-14 HOSTCXX=clang++-14 LD=ld.lld-14 LLVM=-14 KSU_VERSION=30007 KSU_VERSION_FULL=v3.0.0-sukisu-nova)
if [[ ! -f "${OUT_DIR}/.config" ]]; then
  if [[ -f "${ROOT_DIR}/apollo-susfs-kpm.config" ]]; then
    cp "${ROOT_DIR}/apollo-susfs-kpm.config" "${OUT_DIR}/.config"
  else
    make "${MAKE_ARGS[@]}" apollo_defconfig
  fi
fi
"${ROOT_DIR}/scripts/kconfig/merge_config.sh" -m -O "${OUT_DIR}" "${OUT_DIR}/.config" "${ROOT_DIR}/root-options.fragment"
make "${MAKE_ARGS[@]}" olddefconfig
scripts/config --file "${OUT_DIR}/.config" \
  --set-str STATIC_USERMODEHELPER_PATH /system/bin/micd \
  -e PERF_CRITICAL_RT_TASK -e SF_BINDER -e OVERLAY_FS -d DEBUG_FS \
  -e MIGT -e MIGT_ENERGY_MODEL -e MIHW -e PACKAGE_RUNTIME_INFO -e BINDER_OPT \
  -e KPERFEVENTS -e MILLET -e PERF_HUMANTASK -d LTO_CLANG -d LOCALVERSION_AUTO \
  -e XIAOMI_MIUI -d MI_MEMORY_SYSFS -e TASK_DELAY_ACCT -e MIUI_ZRAM_MEMORY_TRACKING \
  -d MODULE_SIG -e MI_FRAGMENTION
# External memory (MMC/SDHCI-MSM) = stock Apollo ROM setting (user order
# 2027-01-02: "شغلها"). Stock157 has CONFIG_MMC=y + CONFIG_MMC_SDHCI_MSM=y;
# the 259 tree shipped with MMC off. Apollo has no SD slot (internal UFS is
# a separate driver, untouched), so this only aligns the config with stock.
scripts/config --file "${OUT_DIR}/.config" \
  -e MMC -e MMC_BLOCK -e MMC_SDHCI -e MMC_SDHCI_IO_ACCESSORS \
  -e MMC_SDHCI_PLTFM -e MMC_SDHCI_MSM -e MMC_CQHCI -e MMC_CQHCI_CRYPTO \
  -e MMC_CQHCI_CRYPTO_QTI -e MMC_TEST \
  --set-val MMC_BLOCK_MINORS 32 -e MMC_BLOCK_DEFERRED_RESUME
make "${MAKE_ARGS[@]}" olddefconfig
grep -q '^CONFIG_ARCH_KONA=y$' "${OUT_DIR}/.config"
grep -q '^CONFIG_SECURITY_SELINUX=y$' "${OUT_DIR}/.config"
grep -q '^CONFIG_KSU=y$' "${OUT_DIR}/.config"
grep -q '^CONFIG_KSU_SUSFS=y$' "${OUT_DIR}/.config"
grep -q '^CONFIG_KPM=y$' "${OUT_DIR}/.config"
grep -q '^CONFIG_MMC=y$' "${OUT_DIR}/.config"
grep -q '^CONFIG_MMC_SDHCI_MSM=y$' "${OUT_DIR}/.config"
# VDSO offsets header race guard: signal.c needs vdso_offset_sigtramp from
# include/generated/vdso-offsets.h, generated from vdso.so.dbg. Under -j the
# header target can lag the signal.o compile. Pre-generate it if missing.
if [[ ! -f "${OUT_DIR}/include/generated/vdso-offsets.h" && -f "${OUT_DIR}/arch/arm64/kernel/vdso/vdso.so.dbg" ]]; then
  mkdir -p "${OUT_DIR}/include/generated"
  (llvm-nm-14 "${OUT_DIR}/arch/arm64/kernel/vdso/vdso.so.dbg" | "${ROOT_DIR}/arch/arm64/kernel/vdso/gen_vdso_offsets.sh" | LC_ALL=C sort > "${OUT_DIR}/include/generated/vdso-offsets.h") || true
fi
# kernel/Makefile embeds build-input/apollo_stock_boot.config into
# config_data.gz (IKCONFIG). This MUST be the stock config extracted from
# the original boot image (IKCONFIG=y, no CONFIG_KSU) so /proc/config.gz
# matches the stock fingerprint for VINTF and the Android System boot
# message stays gone. Never fall back to the rooted full config.
if [[ ! -f "${ROOT_DIR}/build-input/apollo_stock_boot.config" ]]; then
  if [[ -f "${ROOT_DIR}/apollo_stock_boot.config" ]]; then
    mkdir -p "${ROOT_DIR}/build-input"
    cp "${ROOT_DIR}/apollo_stock_boot.config" "${ROOT_DIR}/build-input/apollo_stock_boot.config"
  else
    echo "ERROR: stock IKCONFIG missing (build-input/apollo_stock_boot.config)" >&2
    exit 1
  fi
fi
make "${MAKE_ARGS[@]}" -j"${JOBS:-6}" Image dtbs dtbo.img
echo "259 build done: ${OUT_DIR}/arch/arm64/boot/Image"
