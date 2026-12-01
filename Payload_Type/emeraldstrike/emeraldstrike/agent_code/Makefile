NAME   := emeraldstrike

CCACHE := $(shell command -v ccache 2>/dev/null)
CCX64  := $(CCACHE) clang -target x86_64-w64-mingw32
NASM64 := nasm
nasm64 := $(NASM64)

# v2 implant: a normal x64 PE DLL, -nostdlib (manually mapped DLLs never run
# CRT init), relocations preserved for reflective loading. Entry DllMain.
# The RDI stage-0 bootstrap (src/loader) compiles separately from P2 on.
DEFINES ?=

CFLAGS := -Os -nostdlib -fno-asynchronous-unwind-tables -std=c++20
CFLAGS += -fno-ident -fpack-struct=8 -w -mno-sse -fno-jump-tables
CFLAGS += -masm=intel -fno-exceptions -fno-rtti -fms-extensions -Iinclude
CFLAGS += -fno-builtin -fno-stack-protector $(DEFINES)

# Force .reloc emission - reflective loaders crash without it.
RELOC_ANCHOR := -Wl,--dynamicbase,--export-all-symbols

SRC := $(wildcard src/core/*.cc) $(wildcard src/transport/*.cc) $(wildcard src/commands/*.cc) $(wildcard src/evasion/*.cc) $(wildcard src/bof/*.cc) $(wildcard src/pivot/*.cc)
OBJS := $(addprefix bin/obj/,$(notdir $(SRC:%.cc=%.obj)))

# Detect mingw-w64 C++ headers for cross-compilation
GCC_X64_CXX := $(wildcard /usr/lib/gcc/x86_64-w64-mingw32/*/include/c++)
ifneq ($(GCC_X64_CXX),)
  GCC_X64_DIR := $(firstword $(GCC_X64_CXX))
  INC := -isystem $(GCC_X64_DIR) -isystem $(GCC_X64_DIR)/x86_64-w64-mingw32
endif

# MSYS2/Windows sysroot detection
MSYS2_X64_HDR := $(wildcard C:/msys64/mingw64/include/windows.h)
MSYS2_X64_CXX := $(wildcard C:/msys64/mingw64/include/c++/*)
ifneq ($(MSYS2_X64_HDR),)
  ifeq ($(INC),)
    INC := --sysroot=C:/msys64/mingw64
    ifneq ($(MSYS2_X64_CXX),)
      INC += -isystem $(firstword $(MSYS2_X64_CXX)) -isystem $(firstword $(MSYS2_X64_CXX))/x86_64-w64-mingw32
    endif
  endif
endif

all: dll-x64

dll-x64: $(OBJS)
	@ echo "compiling emeraldstrike x64 DLL"
	@ mkdir -p bin
	@ rm -f bin/obj/rdi_*.obj bin/obj/emeraldstrike.rdi.x64.exe
	@ $(nasm64) -f win64 -o bin/obj/ghost_spoof.x64.obj src/evasion/ghost_spoof.x64.asm
	@ $(CCX64) bin/obj/*.obj -o bin/$(NAME).x64.dll -shared $(CFLAGS) $(INC) \
	  -Wl,-s,--enable-stdcall-fixup,-e,DllMain,--exclude-all-symbols,-Map=bin/$(NAME).x64.map
	@ strip --strip-all --remove-section=.comment --remove-section=.note.GNU-stack bin/$(NAME).x64.dll

bin/obj/%.obj:
	@ mkdir -p bin/obj
	@ echo "-> compiling $*"
	@ $(CCX64) -o $@ -c $(firstword $(wildcard src/*/$*.cc)) $(CFLAGS) $(INC)

# ── RDI stage-0 bootstrap (P2 W1) ────────────────────────────────────────────
# Self-contained PIC C++ + nasm win64 entry stub, linked at image base 0 with
# scripts/linker_rdi.ld (SINGLE .text), then objcopy --dump-section .text.
# NO -masm=intel here: rdi_main's inline asm stubs are AT&T. -nostdlib gives
# no ___chkstk_ms, so rdi_entry.asm carries the probe-page routine itself.
# Flag set mirrors the proven v1-arc builder command line (builder_v1arc.py).
RDI_CFLAGS := -Os -nostdlib -fno-asynchronous-unwind-tables -fno-ident
RDI_CFLAGS += -fno-builtin -s -w -std=c++20 -fno-exceptions
RDI_CFLAGS += -fno-stack-protector -fno-function-sections
RDI_CFLAGS += -fno-zero-initialized-in-bss -fpack-struct=8 -mno-sse
RDI_CFLAGS += -fms-extensions -fno-jump-tables $(DEFINES)

rdi-x64:
	@ echo "compiling emeraldstrike x64 RDI bootstrap"
	@ mkdir -p bin/obj
	@ nasm -f win64 -o bin/obj/rdi_entry.obj src/loader/rdi_entry.asm
	@ clang -target x86_64-w64-mingw32 src/loader/rdi_main.cc \
	  -o bin/obj/rdi_main.obj -c $(RDI_CFLAGS) -Iinclude
	@ clang -target x86_64-w64-mingw32 bin/obj/rdi_main.obj bin/obj/rdi_entry.obj \
	  -o bin/es_rdi.x64.exe -nostdlib \
	  -Wl,-Tscripts/linker_rdi.ld,--image-base,0,-e,_rdi_entry,-s
	@ objcopy --dump-section .text=bin/es_rdi.x64.bin bin/es_rdi.x64.exe
	@ echo "rdi bootstrap: bin/es_rdi.x64.bin"

clean:
	@ rm -f bin/obj/*.obj bin/*.dll bin/*.map bin/*.exe bin/*.bin

.PHONY: all dll-x64 rdi-x64 clean
