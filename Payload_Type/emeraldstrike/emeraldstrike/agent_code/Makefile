NAME   := emeraldstrike

CCACHE := $(shell command -v ccache 2>/dev/null)
CCX64  := $(CCACHE) clang -target x86_64-w64-mingw32
ASMCC  := nasm

# ── DLL mode (the only agent format) ────────────────────────────────────────
# Proper PE DLL for reflective loading (RDI bootstrap / UDRL). Relocations
# preserved; the loader maps sections and applies IMAGE_BASE_RELOCATION.
# The flat PIC blob mode is retired (rdll-rearchitecture, Nov 2026).
DLLCFLAGS := -Os -nostdlib -fno-asynchronous-unwind-tables -std=c++20
DLLCFLAGS += -fno-ident -fpack-struct=8 -w -mno-sse -fno-jump-tables
DLLCFLAGS += -masm=intel -fno-exceptions -fms-extensions -Iinclude
DLLCFLAGS += -fno-builtin $(DEFINES)

# Detect mingw-w64 C++ headers for cross-compilation (x64 only)
GCC_X64_CXX := $(wildcard /usr/lib/gcc/x86_64-w64-mingw32/*/include/c++)
ifneq ($(GCC_X64_CXX),)
  GCC_X64_DIR := $(firstword $(GCC_X64_CXX))
  CFLAGS_X64_INC := -isystem $(GCC_X64_DIR) -isystem $(GCC_X64_DIR)/x86_64-w64-mingw32
endif

# MSYS2/Windows sysroot detection
MSYS2_X64_HDR := $(wildcard C:/msys64/mingw64/include/windows.h)
MSYS2_X64_CXX := $(wildcard C:/msys64/mingw64/include/c++/*)
ifneq ($(MSYS2_X64_HDR),)
  ifeq ($(CFLAGS_X64_INC),)
    CFLAGS_X64_INC := --sysroot=C:/msys64/mingw64
    ifneq ($(MSYS2_X64_CXX),)
      CFLAGS_X64_INC += -isystem $(firstword $(MSYS2_X64_CXX)) -isystem $(firstword $(MSYS2_X64_CXX))/x86_64-w64-mingw32
    endif
  endif
endif

DEFINES ?=

# src/loader/rdi_main.cc is the stage-0 bootstrap - compiled separately by the
# builder with its own linker script (image-base 0), never linked into the DLL.
SRC := $(wildcard src/*.cc) $(wildcard src/commands/*.cc) $(wildcard src/transport/*.cc) $(filter-out src/evasion/clr_bootstrap.cc src/evasion/bof_bootstrap.cc src/loader/rdi_main.cc, $(wildcard src/evasion/*.cc))

# Object list MUST come after SRC (immediate expansion).
DLLOBJS64 := $(SRC:%.cc=%.dll64.obj)

all: dll-x64

dll-x64: $(DLLOBJS64) nasm64
	@ echo "compiling x64 DLL for reflective loading"
	@ $(CCX64) bin/obj/*.dll64.obj bin/obj/ghost_spoof.x64.obj -o bin/$(NAME).x64.dll -shared $(DLLCFLAGS) $(CFLAGS_X64_INC) \
	  -Wl,-s,--enable-stdcall-fixup,-e,DllMain,--exclude-all-symbols,-Map=bin/$(NAME).x64.map
	@ strip --strip-all --remove-section=.comment --remove-section=.note.GNU-stack bin/$(NAME).x64.dll

%.dll64.obj: %.cc
	@ echo "-> compiling $< to $(notdir $@) [DLL]"
	@ mkdir -p bin/obj
	@ $(CCX64) -o bin/obj/$(notdir $@) -c $< $(DLLCFLAGS) $(CFLAGS_X64_INC)

nasm64:
	@ mkdir -p bin/obj
	@ $(ASMCC) -f win64 src/asm/ghost_spoof.x64.asm -o bin/obj/ghost_spoof.x64.obj

clean:
	@ rm -f bin/obj/*.obj bin/*.exe bin/*.bin bin/*.dll bin/*.map

.PHONY: all dll-x64 nasm64 clean
