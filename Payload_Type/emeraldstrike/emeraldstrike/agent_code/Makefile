NAME   := emeraldstrike

CCACHE := $(shell command -v ccache 2>/dev/null)
CCX64  := $(CCACHE) clang -target x86_64-w64-mingw32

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

SRC := $(wildcard src/core/*.cc) $(wildcard src/transport/*.cc) $(wildcard src/commands/*.cc) $(wildcard src/evasion/*.cc)
OBJS := $(SRC:%.cc=%.obj)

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
	@ $(CCX64) bin/obj/*.obj -o bin/$(NAME).x64.dll -shared $(CFLAGS) $(INC) \
	  -Wl,-s,--enable-stdcall-fixup,-e,DllMain,--exclude-all-symbols,-Map=bin/$(NAME).x64.map
	@ strip --strip-all --remove-section=.comment --remove-section=.note.GNU-stack bin/$(NAME).x64.dll

%.obj: %.cc
	@ echo "-> compiling $<"
	@ mkdir -p bin/obj
	@ $(CCX64) -o bin/obj/$(notdir $@) -c $< $(CFLAGS) $(INC)

clean:
	@ rm -f bin/obj/*.obj bin/*.dll bin/*.map

.PHONY: all dll-x64 clean
