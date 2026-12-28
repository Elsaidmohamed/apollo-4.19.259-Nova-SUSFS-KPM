# Build kpm_hide.kpm against KernelPatch headers (same tree used for kpimg).
# Usage:
#   make KP_DIR=/home/ubuntu/root252-work/kp-build \
#        TARGET_COMPILE=aarch64-linux-gnu-
ifndef TARGET_COMPILE
TARGET_COMPILE ?= aarch64-linux-gnu-
endif
ifndef KP_DIR
KP_DIR ?= ../kp-build
endif

CC = $(TARGET_COMPILE)gcc

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

# Same flags as kpimg build (kernel/Makefile): bare-metal, no stack protector/PIC.
# -fno-asynchronous-unwind-tables -fno-unwind-tables: match working HMA++ reference
# (no .eh_frame / .rela.eh_frame / R_AARCH64_PREL32 in the shipped .kpm).
CFLAGS := -Wall -fno-common -fno-builtin -fno-stack-protector -fno-pic -fno-pie \
          -fno-asynchronous-unwind-tables -fno-unwind-tables \
          -mcmodel=small -std=gnu11 -nostdinc -mgeneral-regs-only -ffixed-x18 \
          -DANDROID -O2

objs := kpm_hide.o

all: kpm_hide.kpm

kpm_hide.kpm: $(objs)
	$(CC) -r -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -c -o $@ $<

.PHONY: clean
clean:
	rm -rf *.kpm *.o
