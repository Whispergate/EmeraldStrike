# P4 — Evasion suite + remaining command port + azure_blob + sleep masks

Locked in PLAN.md. All contracts follow the v1 reference implementation
(docs/specs-v2/v1-reference) — this is a PORT wave, not a redesign. The v2
config template (templates/config.h.j2) already carries every gate the v1
evasion suite reads: INCLUDE_GUARDRAIL_*, CALLSTACK_SPOOF_MODE,
SLEEP_MASK_TYPE, INJECT_* technique enums, INCLUDE_EVASION_* — and
common.h already declares BEACON_INFO. Nothing new is invented.

## Waves (serialized on shared registry files, same rule as P3)

- P4-A  Sleep + evasion core: port src/evasion/{sleep.cc (the sleep-mask
  engine: none/default heap-XOR/hellshall variants),
  callstack_spoof.cc, guardrails.cc, hellshall.cc} + include/evasion/
  {sleepmask.h, callstack_spoof.h, hellshall.h, guardrails.h}. Wire the
  core do_sleep through the selected SLEEP_MASK_TYPE; guardrails run at
  agent init (pre-sleep delay, anti-debug, domain/sandbox/emulation
  checks per INCLUDE_GUARDRAIL_*). Gate: container compile with every
  evasion flag on + live sleep-mask roundtrip (heap XOR observed via a
  stored item before/after sleep — content intact, memory encrypted
  between polls is proven by code review only; the live gate proves
  functional sleep + callback cadence).
- P4-B  Injection techniques: port injection.cc (dispatcher) +
  injection_{hellshall,section,cascade,custom}.cc; the INJECTION_TECHNIQUE
  config gate selects at build time (v2 has crt + apc already).
  Gate: shinject with each technique against a sacrificial process.
- P4-C  Module stomp/shift + BeaconGate engine: port module_stomp.cc,
  module_shift.cc, beacon_gate.cc (the runtime engine behind the
  W-D4 beacon_gate toggle). Gate: module shift live (own image moved,
  agent still checks in), beacon_gate enabled shows hooks armed.
- P4-D  Remaining command port, batch 1 (file/process/enum - ~36
  commands): arp blockdlls clipboard config cp curl dns domaininfo
  drivers env find grep kill localgroup mv netstat ping portscan procinfo
  psgrep pwd quser rm route run execute services share software stat
  tasks timestomp tree uac uptime wget whoami windowlist mkdir ppid
  spawnto spawn inject. Registry lines scripted from a manifest (v1
  dispatch order), translator schemas ALREADY present in v2 translator
  (the big dict covers them). Gate: container compile with all of batch
  1 selected + live smoke round (ps/whoami/curl against the mock).
- P4-E  Remaining command port, batch 2 (lateral/execution - ~12):
  dcomexec psexec psexec_psh winrm wmiexec screenshot powerpick
  spooftest + the fork-and-run mode-B stubs (bof_bootstrap.cc,
  clr_bootstrap.cc - the builder-embedded PIC stubs that make
  fork_and_run_int=1 work for inline_execute and execute_assembly).
  Gate: powerpick (unmanaged PowerShell) live against the mock.
- P4-F  azure_blob transport: port v1 src/transport/azure_blob.cc to the
  v2 transport interface (config already carries azure_endpoint/
  azure_container/azure_sas + AZURE_BLOB_TRANSPORT gate).
  Gate: callback against a local Azurite-class blob endpoint (or mock
  shim) with the same tasking round-trip as HTTP.

## Out of P4 scope (P5)

- Real-server T2 sweep (full Mythic), agent-side Mythic file-registry
  chunked fetch (register_file/assembly GetFile), data-store by-name
  resolution in inline_execute/execute_assembly (needs a wire extension;
  spec'd separately when scheduled).
- Kit sleepmask COFF interop (the in-agent Ekko/timer option lands in
  P4-A's sleep engine; the COFF-kit bridge is P5 - it needs the Mythic
  payload-kit flow).

## Status

- P4-A: IN PROGRESS
