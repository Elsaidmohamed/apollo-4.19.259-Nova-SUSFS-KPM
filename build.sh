#!/bin/bash
cd "${KERNEL_SRC:-.}"
export PATH="${LLVM14_COMPAT:-$HOME/llvm14-compat}:$PATH"
export LD_LIBRARY_PATH="${TINFO5_LIB:-}:$LD_LIBRARY_PATH"
export KCONFIG_NOSILENTUPDATE=1
echo "BUILD START $(date -Is)"
echo "clang: $(clang-14 --version | head -1)"
make -j6 O=out ARCH=arm64 \
  CC=clang-14 HOSTCC=clang-14 HOSTCXX=clang++-14 \
  LD=ld.lld-14 LLVM=-14 \
  KSU_VERSION=30007 \
  KSU_VERSION_FULL=v3.0.0-sukisu-nova \
  Image 2>&1 | tee ./build.log
echo "BUILD_EXIT=${PIPESTATUS[0]} $(date -Is)"
