LLVM_MINGW ?= /opt/llvm-mingw
CC := $(LLVM_MINGW)/bin/armv7-w64-mingw32-clang
OBJDUMP := $(LLVM_MINGW)/bin/llvm-objdump
NTOSKRNL_LIB := $(LLVM_MINGW)/armv7-w64-mingw32/lib/libntoskrnl.a

DIST := dist
DRIVER_OUT := $(DIST)/canchan.sys
PROBE_OUT := $(DIST)/canchan_probe.exe
CTL_OUT := $(DIST)/canchan_ctl.bat

.PHONY: all clean audit

all: $(DRIVER_OUT) $(PROBE_OUT) $(CTL_OUT) audit

$(DIST):
	mkdir -p $(DIST)

$(DRIVER_OUT): driver/canchan.c driver/canchan.h | $(DIST)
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
	  -o $@ driver/canchan.c $(NTOSKRNL_LIB)
	python3 scripts/fix_pe_checksum.py $@

$(PROBE_OUT): probe/canchan_probe.c driver/canchan.h | $(DIST)
	$(CC) \
	  -O2 -mcpu=cortex-a9 -D_WIN32_WINNT=0x0603 -Wall -Wextra \
	  -Wl,--dynamicbase -Wl,--nxcompat \
	  -o $@ probe/canchan_probe.c

$(CTL_OUT): scripts/canchan_ctl.bat | $(DIST)
	cp $< $@

audit: $(DRIVER_OUT) $(CTL_OUT)
	@if $(OBJDUMP) -d $(DRIVER_OUT) | grep -qiE '\b(v[a-z]+|sdiv|udiv)\b'; then \
	  echo "ERROR: Forbidden VFP/NEON/div instruction found in $(DRIVER_OUT)!"; \
	  exit 1; \
	else \
	  echo "OK: Zero VFP/NEON/div instructions in $(DRIVER_OUT)"; \
	fi
	@python3 -c 'import sys; d=open(sys.argv[1],"rb").read(); s=d.replace(b"\r\n",b""); assert b"\r\n" in d and b"\n" not in s and b"\r" not in s, "Non-CRLF line ending found in "+sys.argv[1]; print("OK: Strict CRLF verified in", sys.argv[1])' $(CTL_OUT)

clean:
	rm -rf $(DIST)
