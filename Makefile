LLVM_MINGW ?= /opt/llvm-mingw
CC := $(LLVM_MINGW)/bin/armv7-w64-mingw32-clang
OBJDUMP := llvm-objdump
NTOSKRNL_LIB := $(LLVM_MINGW)/armv7-w64-mingw32/lib/libntoskrnl.a

DIST := dist
DRIVER_OUT := $(DIST)/rt81_a32_enabler.sys
PROBE_OUT := $(DIST)/rt81_a32_probe.exe

.PHONY: all clean audit

all: $(DRIVER_OUT) $(PROBE_OUT) audit

$(DIST):
	mkdir -p $(DIST)

$(DRIVER_OUT): driver/rt81_a32_enabler.c driver/rt81_a32_enabler.h | $(DIST)
	$(CC) \
	  -O2 -mcpu=cortex-a9 -mno-implicit-float -fno-tree-vectorize \
	  -Wall -Wextra -Werror -ffreestanding -fno-builtin -fno-stack-protector \
	  -nostdlib -nodefaultlibs -s \
	  -Wl,--subsystem,native -Wl,--entry,DriverEntry \
	  -Wl,--dynamicbase -Wl,--nxcompat \
	  -Wl,--image-base,0x10000 \
	  -Wl,--major-os-version,6 -Wl,--minor-os-version,3 \
	  -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,3 \
	  -Wl,--exclude-all-symbols \
	  -o $@ driver/rt81_a32_enabler.c $(NTOSKRNL_LIB)
	python3 scripts/fix_pe_checksum.py $@

$(PROBE_OUT): probe/rt81_a32_probe.c driver/rt81_a32_enabler.h | $(DIST)
	$(CC) \
	  -O2 -mcpu=cortex-a9 -D_WIN32_WINNT=0x0603 -Wall -Wextra \
	  -Wl,--dynamicbase -Wl,--nxcompat \
	  -o $@ probe/rt81_a32_probe.c

audit: $(DRIVER_OUT)
	@if $(OBJDUMP) -d $(DRIVER_OUT) | grep -qiE '\b(v[a-z]+|sdiv|udiv)\b'; then \
	  echo "ERROR: Forbidden VFP/NEON/div instruction found in $(DRIVER_OUT)!"; \
	  exit 1; \
	else \
	  echo "OK: Zero VFP/NEON/div instructions in $(DRIVER_OUT)"; \
	fi

clean:
	rm -rf $(DIST)
