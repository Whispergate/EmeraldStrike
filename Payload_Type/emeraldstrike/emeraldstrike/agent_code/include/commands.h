#pragma once
// P1a core command handlers. Signatures follow the v1 dispatch contract:
// each handler parses its params from PPARSER in the exact order the
// translator _CMD_SCHEMAS defines (docs/specs-v2/wire-contract.md) and
// appends results to PPACKAGE. New commands append here — never reorder
// existing entries (wire order is frozen).

#include "common.h"
#include "parser.h"
#include "package.h"

#ifdef INCLUDE_CMD_SHELL
VOID cmd_shell(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_LS
VOID cmd_ls(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CD
VOID cmd_cd(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CAT
VOID cmd_cat(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_UPLOAD
VOID cmd_upload(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_DOWNLOAD
VOID cmd_download(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SLEEP
VOID cmd_sleep(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_EXIT
VOID cmd_exit(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_GETUID
VOID cmd_getuid(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_PS
VOID cmd_ps(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_LINK
VOID cmd_link(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_UNLINK
VOID cmd_unlink(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SHINJECT
VOID cmd_shinject(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_MIGRATE
VOID cmd_migrate(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_INLINE_EXECUTE
VOID cmd_inline_execute(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_EXECUTE_BOFPE
VOID cmd_execute_bofpe(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
// W-D1 CS-parity: token commands + argue (CS per-program semantics).
// argue_lookup is the consult API for process-spawning commands.
#ifdef INCLUDE_CMD_ARGUE
VOID   cmd_argue(PINSTANCE inst, PPARSER args, PPACKAGE response);
char*  argue_lookup(PINSTANCE inst, const char* cmdline);
#endif
#ifdef INCLUDE_CMD_MAKE_TOKEN
VOID cmd_make_token(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_STEAL_TOKEN
VOID cmd_steal_token(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_REV2SELF
VOID cmd_rev2self(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_GETPRIVS
VOID cmd_getprivs(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_TOKEN_STORE
VOID cmd_token_store(PINSTANCE inst, PPARSER args, PPACKAGE response);
// called by make_token/steal_token when they are compiled in together
int  token_store_add(PINSTANCE inst, HANDLE token, DWORD pid);
#endif
#ifdef INCLUDE_CMD_DLLINJECT
VOID cmd_dllinject(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
// W-D4 CS-parity housekeeping
#ifdef INCLUDE_CMD_BEACON_GATE
VOID cmd_beacon_gate(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CHECKIN
VOID cmd_checkin(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_DATA_STORE
VOID cmd_data_store(PINSTANCE inst, PPARSER args, PPACKAGE response);
// consult API: inline_execute/execute_assembly resolve stored items by name
BYTE* es_store_get(PINSTANCE inst, const char* name, DWORD* out_len);
#endif
#ifdef INCLUDE_CMD_EXECUTE_ASSEMBLY
// W-C: dual-mode CLR execution (fork_and_run_int 1 = CS-style fork-and-run
// via the CLR bootstrap stub, 0 = in-process AppDomain host)
VOID cmd_execute_assembly(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif

// ── P4-D batch 1 (file/process/enum commands) ──────────────────────────────
// Prototypes mirror v1 include/commands.h; all gate_* helpers are visible
// through common.h (which includes evasion/beacon_gate_impl.h).
#ifdef INCLUDE_CMD_PWD
VOID cmd_pwd(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_WHOAMI
VOID cmd_whoami(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_KILL
VOID cmd_kill(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CP
VOID cmd_cp(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_MV
VOID cmd_mv(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_RM
VOID cmd_rm(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_MKDIR
VOID cmd_mkdir(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_INJECT
VOID cmd_inject(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CONFIG
VOID cmd_config(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#if defined(INCLUDE_CMD_SPAWNTO_X64) || defined(INCLUDE_CMD_SPAWNTO_X86)
// one translation unit (cmd_spawnto.cc) exports both arch handlers
VOID cmd_spawnto_x64(PINSTANCE inst, PPARSER args, PPACKAGE response);
VOID cmd_spawnto_x86(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SPAWN
VOID cmd_spawn(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_RUN
VOID cmd_run(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_EXECUTE
VOID cmd_execute(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_PPID
VOID cmd_ppid(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_BLOCKDLLS
VOID cmd_blockdlls(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_ENV
VOID cmd_env(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_DRIVERS
VOID cmd_drivers(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_TASKS
VOID cmd_tasks(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SERVICES
VOID cmd_services(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SOFTWARE
VOID cmd_software(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_NETSTAT
VOID cmd_netstat(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_ARP
VOID cmd_arp(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_ROUTE
VOID cmd_route(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_LOCALGROUP
VOID cmd_localgroup(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SHARE
VOID cmd_share(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_DOMAININFO
VOID cmd_domaininfo(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_UAC
VOID cmd_uac(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_WINDOWLIST
VOID cmd_windowlist(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_UPTIME
VOID cmd_uptime(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_QUSER
VOID cmd_quser(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_FIND
VOID cmd_find(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_GREP
VOID cmd_grep(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_TREE
VOID cmd_tree(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_STAT
VOID cmd_stat(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_TIMESTOMP
VOID cmd_timestomp(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_WGET
VOID cmd_wget(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_PSGREP
VOID cmd_psgrep(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_PROCINFO
VOID cmd_procinfo(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CLIPBOARD
VOID cmd_clipboard(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_PING
VOID cmd_ping(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_DNS
VOID cmd_dns(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_PORTSCAN
VOID cmd_portscan(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_CURL
VOID cmd_curl(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif

// ── P4-E batch 2 (lateral movement / execution / CLR / spoof verification) ──
#ifdef INCLUDE_CMD_POWERPICK
VOID cmd_powerpick(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SCREENSHOT
VOID cmd_screenshot(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_DCOMEXEC
VOID cmd_dcomexec(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_PSEXEC
VOID cmd_psexec(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_PSEXEC_PSH
VOID cmd_psexec_psh(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_WINRM
VOID cmd_winrm(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_WMIEXEC
VOID cmd_wmiexec(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#ifdef INCLUDE_CMD_SPOOF_TEST
#ifdef INCLUDE_EVASION_CALLSTACK_SPOOF
VOID cmd_spooftest(PINSTANCE inst, PPARSER args, PPACKAGE response);
#endif
#endif
