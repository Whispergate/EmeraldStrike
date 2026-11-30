#ifndef EMERALDSTRIKE_BOF_LOADER_H
#define EMERALDSTRIKE_BOF_LOADER_H

// P3 W-A: classic COFF BOF loader + classic Beacon API callbacks
// (src/bof/coff_loader.cc, src/bof/bof_api.cc). Contract source:
// docs/specs-v2/P3-execution-stack.md ("Classic COFF loader") and
// docs/specs-v2/reference-notes/bof-pe-contract.md section 3 (bof-vs
// template facts: DFR MODULE$Function symbols, classic beacon.h API
// surface, CS bof_pack argument encoding - big-endian z/Z/i/s/b).
//
// Consumed by src/commands/cmd_inline_execute.cc only (W-A is
// inline-only; fork_and-run is rejected until the W-B fork loader).

#include "common.h"
#include "package.h"

// ── Output capture (bof_api.cc) ────────────────────────────────────────────
// BeaconOutput/BeaconPrintf append to inst->BofOutput (INSTANCE field,
// common.h). The command resets before the run, transfers the captured
// bytes into its PPACKAGE after go() returns, then resets again (frees).

// Free any captured output, clear the CALLBACK_ERROR flag, zero counters.
VOID bof_capture_reset(PINSTANCE inst);

// TRUE if any BeaconOutput/BeaconPrintf used CALLBACK_ERROR (0x0d) since
// the last bof_capture_reset.
BOOL bof_capture_had_error(void);

// Append raw bytes to the capture buffer (grows via es_realloc).
// Returns FALSE on allocation failure.
BOOL bof_capture_append(PINSTANCE inst, const char* data, int len);

// ── Classic Beacon API resolution (bof_api.cc) ─────────────────────────────
// Resolve a Beacon API / CRT-thunk name (WITHOUT any "__imp_" prefix).
// Returns the callback for the W-A implemented set (data, format, output,
// toWideChar, IsAdmin) and a generic failure stub (returns 0 - NEVER a
// null pointer) for the documented-unimplemented set (spawn/inject,
// syscalls, datastore, KV, Gate, Information, Download, token ops).
// Returns NULL only for names outside the classic beacon.h surface, so
// the loader can fail loudly with the offending symbol name.
PVOID bof_api_resolve(const char* name);

// ── COFF loader (coff_loader.cc) ─────────────────────────────────────────────
// Link + execute one x64 COFF object in-process, on the calling thread:
// parse -> allocate image RW (es_malloc) -> copy sections -> resolve
// externals into an internal slot table -> apply AMD64 relocations ->
// VirtualProtect RX (zero RWX at every instant) -> call go(args, len) ->
// es_free. Returns 0 on success. On failure appends a
// "failed at step N (name), GLE=..." message to response (is_error TRUE)
// and returns the step code (1..9).
DWORD bof_execute_coff(PINSTANCE inst, BYTE* coff, DWORD coff_len,
                       BYTE* packed_args, DWORD packed_len,
                       PPACKAGE response);

// ── BOF-PE loader (pe_loader.cc, W-B) ────────────────────────────────────────
// Map + execute one fully linked x64 PE (BOF-PE, NetSPI contract) in-process
// on the tasking thread: preferred-base VirtualAlloc RW -> headers/sections
// (.discard* and BSS skipped) -> base relocs only when the base moved ->
// imports (beacon.dll names intercepted through bof_api_resolve straight
// into the IAT; BeaconInvokeStandalone -> NULL; real DLLs LoadLibraryA +
// GetProcAddress with one-level forwarder follow-through) -> exec sections
// flip PAGE_EXECUTE_READ (zero RWX) -> RtlAddFunctionTable -> TLS callbacks
// -> FIRST export called as go(packed, len) -> cleanup.
// Returns 0 on success; on failure appends a step-coded message to the
// response (is_error TRUE) and returns the step code (1..9).
DWORD bof_execute_pe(PINSTANCE inst, BYTE* pe, DWORD pe_len,
                     BYTE* packed_args, DWORD packed_len,
                     PPACKAGE response);

#endif // EMERALDSTRIKE_BOF_LOADER_H
