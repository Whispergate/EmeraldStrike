# Xenon (MythicAgents/Xenon) — v4 RDLL-First Pattern Notes

Reference distillation for EmeraldStrike v2. Source repo (READ-ONLY): `D:/CyberSecurity/SharedDisk/MALDEV/Mythic Development/Agents/Xenon`.
All paths below are relative to repo root unless absolute. Every fact cites its source file. Items not verifiable from the tree are marked **UNKNOWN**.

Repo layout facts:
- `README.md` — agent overview; explicitly states "not opsec safe", UDRLs are "based on Crystal Palace", compatible with CS Process Inject Kits, uses `forge` for BOF modules/SharpCollections (README feature list; no forge integration found in tree — **UNKNOWN how forge is wired, likely Wiki-side**).
- `agent_capabilities.json` — market manifest: os Windows, languages C, features `file chunking/file browser/p2p/socks` + custom `bofs/execute assembly/inline assembly/Process Inject Kit/UDRL`, payload_output `exe/dll/shellcode`, architectures `x86_64`, c2 `httpx/smb/tcp`, `mythic_version: "3.4.22"` (**STALE** — the Python uses the v4 `mythic_container` package; treat minimum supported Mythic as UNKNOWN), `agent_version: "0.0.7"`.
- `C2_Profiles/` and `documentation-c2/` are empty (no bundled c2_profiles code; Xenon relies on external MythicC2Profiles packages: httpx, smb, tcp, websocket — `README.md`, `builder.py:21`).
- No `c2_functions/` directory exists in the Python package. Browser scripts live at `Payload_Type/xenon/xenon/mythic/browser_scripts/` (`ls_new.js`, `ps_new.js`).

---

## 1. V4.0 Mythic API Patterns (Python)

### 1.1 Container startup
`Payload_Type/xenon/main.py` (entire file, 9 lines):
```python
#import websocket.mythic.c2_functions.websocket
import mythic_container
import asyncio
from xenon.mythic import *
from translator.translator import *
mythic_container.mythic_service.start_and_run_forever()
```
- v4 pattern: import the agent package (which registers command classes) + the translator, then `mythic_container.mythic_service.start_and_run_forever()`.
- Translator and payload type run in the SAME container/process (`main.py` imports both).

### 1.2 PayloadType declaration
Source: `Payload_Type/xenon/xenon/mythic/agent_functions/builder.py` (class `XenonAgent(PayloadType)`, from `mythic_container.PayloadBuilder import *`):
- Class attributes: `name="xenon"`, `file_extension="exe"`, `author`, `supported_os=[SupportedOS.Windows]`, `wrapper=False`, `wrapped_payloads=[]`, `note` (contains version string "v0.0.7"), `supports_dynamic_loading=True`.
- `c2_profiles=["httpx","smb","tcp","websocket"]`.
- `mythic_encrypts=True` — Mythic performs C2↔container crypto; translator `generate_keys` is commented out as unused (`translator/translator.py:21-26`).
- `translation_container="XenonTranslator"` — links the agent to its TranslationContainer by name.
- Path attrs: `agent_path = pathlib.Path(".") / "xenon" / "mythic"`, `agent_code_path = pathlib.Path(".") / "xenon" / "agent_code"`, `agent_icon_path`/`dark_mode_agent_icon_path` (SVG).
- `build_steps = [BuildStep(step_name=..., step_description=...)] × 4`: "Gathering Files", "Configuring Post-Ex", "Installing Modules", "Compiling" — reported live via `SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(PayloadUUID=self.uuid, StepName=..., StepStdout=..., StepSuccess=...))`.
- No `build_metadata` field is set on `BuildResponse`; the v4 response contract used is: `resp.payload` (bytes), `resp.build_message`, `resp.build_stdout`, `resp.build_stderr`, `resp.updated_filename`, `resp.status = BuildStatus.Success|Error` (`builder.py:700-745`).
- The agent name "xenon" + package dir `xenon/` (from `agent_path`) is how v4 maps the PayloadType to its command modules.

### 1.3 Command auto-registration
Source: `Payload_Type/xenon/xenon/mythic/__init__.py` (entire mechanism):
```python
modules = glob.glob(f"{searchPath}")          # agent_functions/*.py
invalidate_caches()
for x in modules:
    if not x.endswith("__init__.py") and x[-3:] == ".py":
        module = import_module(f"{__name__}.agent_functions." + Path(x).stem)
        for el in dir(module):
            if "__" not in el:
                globals()[el] = getattr(module, el)
```
- One `*.py` per command in `agent_functions/`; every `CommandBase` subclass is found by glob-import, no manual registry.
- A second, simpler glob exists at `agent_functions/__init__.py` (only sets `__all__`; the `mythic/__init__.py` loader is the active one).

### 1.4 Command base classes
- Plain commands subclass `CommandBase` (`mythic_container.MythicCommandBase`), e.g. `pwd.py`.
- BOF/COFF-dependent commands subclass `CoffCommandBase` defined in `agent_functions/utils/bof_utilities.py:28`:
```python
class CoffCommandBase(CommandBase):
    completion_functions = {"coff_completion_callback": default_coff_completion_callback}
```
- `default_coff_completion_callback` merges all subtask responses into the parent task's response and marks it completed (`bof_utilities.py:15-26`).

### 1.5 V4 exemplar command — FULL FILE
Source: `Payload_Type/xenon/xenon/mythic/agent_functions/pwd.py` (verbatim, complete):
```python
from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *


class PwdArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = []

    async def parse_arguments(self):
        if len(self.command_line) > 0:
            raise ValueError("Pwd command takes no parameters.")
        
class PwdCommand(CommandBase):
    cmd = "pwd"
    needs_admin = False
    help_cmd = "pwd"
    description = "Show present working directory"
    version = 1
    author = "@c0rnbread"
    attackmapping = []
    argument_class = PwdArguments
    attributes = CommandAttributes(
        builtin=False,
        supported_os=[ SupportedOS.Windows ],
        suggested_command=True
    )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID,
            Success=True,
        )
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        resp = PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
        return resp
```
Contract observed across richer commands (`execute_assembly.py`, `inline_execute.py`, `inline_execute_assembly.py`):
- `CommandParameter(name, cli_name, display_name, type=ParameterType.…, dynamic_query_function=…, parameter_group_info=[ParameterGroupInfo(required=, group_name=, ui_position=)], default_value=, choices=, typedarray_parse_function=…)`.
- Optional `async parse_arguments()` (string CLI → args via `self.add_arg`) and `async parse_dictionary()` (whitelist-filtered dict load).
- `attributes = CommandAttributes(builtin=, dependencies=[…], supported_os=[…], suggested_command=, alias=True)` — `dependencies` enforces required sibling commands; `alias=True` on script_only wrappers.
- `script_only = True` marks pure-Python orchestrator commands that never reach the agent binary (e.g. `execute_assembly`, `execute_dll`, `inline_execute_assembly`) — the actual agent work is issued as a subtask via `SendMythicRPCTaskCreateSubtask(MythicRPCTaskCreateSubtaskMessage(taskData.Task.ID, CommandName=…, SubtaskCallbackFunction="coff_completion_callback", Params=json.dumps({...}), Token=taskData.Task.TokenID))`.
- `ParameterType.TypedArray` + `typedarray_parse_function` for BOF args (see §3.3).
- `attackmapping = ["T1620"]` (ATT&CK mapping attr on inline_execute_assembly).

### 1.6 Build parameters pattern
Source: `builder.py:24-100`:
- `BuildParameter(name, parameter_type=BuildParameterType.{Boolean|ChooseOne|String|File}, group_name=, default_value=, choices=[…], description=, format_string=, randomize=True, hide_conditions=[HideCondition(name=…, operand=HideConditionOperand.NotEQ, value=…)])` — `hide_conditions` gives conditional UI (e.g. `dll_export_function` only when `output_type == "dll"`; `udrl_file` only when `custom_udrl == True`).
- Xenon's params: `debug` (Bool), `output_type` (ChooseOne exe|dll|shellcode), `spawnto_process` (String, default `svchost.exe`), `dll_export_function` (String, default `DllRegisterServer`), `custom_udrl` (Bool), `udrl_file` (File), `custom_postex_udrl` (Bool), `postex_udrl_file` (File). A `default_pipename` param (regex `[a-z0-9]{8}-…`, `randomize=True`) is commented out — pipe name now handled by the postex stub flow (`builder.py:40-47, 246-263`).

### 1.7 C2 profile parameter ingestion (in build())
Source: `builder.py:126-231`:
- Iterates `self.c2info`, takes the FIRST profile then `break` — **one transport per payload build** (`builder.py:155-217`).
- `c2.get_c2profile()['name']` selects transport; `c2.get_parameters_dict()` fills a flat `Config` dict.
- Encryption: any param value that is a dict containing `'enc_key'` → sets `Config['encryption']=True` and `Config['aes_key']=val['enc_key']` (base64 AES key from Mythic).
- `raw_c2_config` (httpx malleable profile) is a Mythic file id fetched via `SendMythicRPCFileGetContent`, parsed as JSON, falling back to TOML (`toml.loads`).
- Websocket validation: only `tasking_type == "Push"` allowed, else build error (`builder.py:220-228`).

### 1.8 Dockerfile
Source: `Payload_Type/xenon/Dockerfile` (verbatim, complete):
```dockerfile
FROM itsafeaturemythic/mythic_python_base:latest

# Install C build tools
RUN apt-get update && apt-get install -y \
    build-essential \
    mingw-w64 \
    nasm \
    make \
    openjdk-17-jdk

RUN python3 -m pip install toml donut-shellcode

WORKDIR /Mythic/

COPY [".", "."]

CMD ["python3", "main.py"]
```
Facts: base image `itsafeaturemythic/mythic_python_base:latest` (**no mythic_container version pinned anywhere in the repo — UNKNOWN target version; inferred v4.x from imports**). Toolchain: mingw-w64 cross-compiler, nasm, make, OpenJDK 17 (required to run the Crystal Palace linker `crystalpalace.jar`, `Loader/crystal-linker/`). Python extras `toml`, `donut-shellcode` (donut usage not found in tree — **UNKNOWN, possibly legacy**).

---

## 2. RDLL-First Architecture

### 2.1 agent_code layout
Source: `Payload_Type/xenon/xenon/agent_code/` tree:
- `Src/` — core runtime (Xenon.c, main.c, Task.c, Package.c, Parser.c, Crypto.c, Checkin.c, Sleep.c, Inject.c, Spawn.c, Strategy.c, Transform.c, Network.c, BeaconCompatibility.c, Identity.c, Aes.c, hmac_sha256.c, sha256.c, Utils.c) + `Src/Tasks/` per-command handlers (Agent, AsyncBof, AsyncStub, Download, Exit, FileSystem, InjectShellcode, InlineExecute, Link, Process, Shell, Socks, Token, Tunnel, Upload).
- `Include/` — mirrors Src, plus `Config.h` (build template), `Task.h` (opcode table), `Xenon.h` (instance struct), `BeaconCompatibility.h` (BOF API), `Transport{Http,Smb,Tcp,Websocket}.h`, `Sleep.h`, `Package.h`, `Parser.h`, `Checkin.h`, `Inject.h`, `Spawn.h`, `Strategy.h`, `Transform.h`, `Crypto.h`, `Aes.h`, `Identity.h`, `Utils.h`, `Debug.h`, `Network.h`, `hmac_sha256.h`, `sha256.h`, `Tasks/*.h`.
- `Loader/` — RDLL + kits (below).
- `Modules/` — operator-facing BOFs/post-ex DLLs with per-module Makefiles (`keylogger/`, `usermon/`, `remote-exec/{wmi,winrm,scshell}/`, `inline-ea/`, `execute-assembly-dll/`, `powerchell/`) and prebuilt artifacts in `Modules/bin/` (e.g. `inline-ea.x64.o`, `execute_assembly.x64.dll`, `mimikatz.x64.exe`, `powerchell.x64.dll`, `keylogger.x64.o`, `usermon.x64.o`, `remote-exec-*.x64.o`).
- `stub/` — postex named-pipe PIC stub (below).
- `utils/` — `custom_hash.py` (BOF symbol hash helper), `hash_coff_funcs.py`.
- `Makefile` — build pipeline.

### 2.2 One source tree, three outputs
Source: `agent_code/Makefile` (complete):
```make
CC = x86_64-w64-mingw32-gcc
CFLAGS = -Wall -w -Os -s -IInclude
LFLAGS = -liphlpapi -lnetapi32 -lwininet -lwinhttp -lws2_32
DFLAGS = -D_DEBUG
SRC_FILES := Src/*.c Src/Tasks/*.c
all: exe dll shellcode
exe:  artifact_x64.exe       # gcc … -D_EXE -mwindows
dll:  artifact_x64.dll       # gcc … -shared -D_DLL
shellcode: artifact_x64.sc.dll  # gcc … -shared -D_SHELLCODE
debug_exe / debug_dll / debug_shellcode: same + $(DFLAGS)
```
- **Shellcode output is a DLL** (`artifact_x64.sc.dll`), later converted to PIC by the RDLL linker — the agent is a normal DLL everywhere; RDLL is a packaging step, not a code constraint.
- Target selection in `builder.py:583-605`: `make exe|debug_exe|dll|debug_dll|shellcode|debug_shellcode`; output filenames `artifact_x64[.exe|.dll|.sc.dll]` (+`-debug`).

### 2.3 Entry contract
Source: `agent_code/Src/main.c` (complete file):
- `_EXE`: `WinMain` → `XenonMain()`.
- `_DLL` (no `_SHELLCODE`): `DllMain` on `DLL_PROCESS_ATTACH` → `CreateThread(XenonMain)` (async, DllMain returns immediately); debug builds `AllocConsole()` + freopen stdout. Exports `DLL_EXPORT_FUNC` (default `DllRegisterServer`, overridable via Config.h) as an infinite `Sleep(24h)` loop so `rundll32 xenon.dll,DllRegisterServer` keeps the host process alive.
- `_SHELLCODE`: `DllMain` on `DLL_PROCESS_ATTACH` calls `XenonMain()` **directly, on loader's thread** (synchronous — the RDLL's `go()` blocks while the agent runs).
- Note the RDLL calls `DllMain` a second time with `reason=0x4, lpReserved=&go` (CS "call it twice for Beacon" convention, `Loader/default/src/loader.c:41`); Xenon's DllMain ignores non-ATTACH reasons — harmless no-op.

### 2.4 Instance/state model (globals)
Source: `agent_code/Src/Xenon.c`, `Include/Xenon.h`:
- Raw build-time config: `SEC_DATA BYTE AgentConfig[] = S_AGENT_CONFIG;` — stamped hex string macro placed in `.data` (`SEC_DATA` = `__attribute__((section(".data")))`, `Include/Utils.h:18`). At boot `XenonConfigure()` parses it with `ParserNew/ParserStringCopy/ParserGetInt32/ParserGetByte` and immediately `RtlSecureZeroMemory(AgentConfig, sizeof(AgentConfig))` — config is wiped from `.data` after first parse (`Xenon.c:42-43`).
- All runtime state lives in ONE instance struct `CONFIG_XENON` (Xenon.h:39-142) — stack-allocated in `XenonMain()` (`CONFIG_XENON xenon = {0}; xenonConfig = &xenon;`), so per-load instance state is a normal stack frame, and the module's mutable globals are just `xenonConfig` (a pointer) plus a few file-static helpers. Transport fields are `#if defined(<T>_TRANSPORT)`-conditional members; command queues (`DownloadQueue`, `UploadQueue`, `SocksConnections`, `RportfwdListeners`) exist only under `INCLUDE_CMD_*`.
- Because the image is a position-relocated normal DLL, no special globals handling is needed — the loader applies `IMAGE_REL_BASED_DIR64/HIGHLOW/HIGH/LOW` relocations (`Loader/default/src/loaddll.c:41-86`).
- `XenonMain()` sequence: srand(time) → `XenonConfigure()` → `SleepInit()` → (optional) `AsyncBofInitialize()` → `CheckinSend()` → infinite `TaskRoutine()` loop (`Xenon.c:249-294`). Agent UUID is updated post-checkin via `XenonUpdateUuid` (`Task.c:320-344`).

### 2.5 Config stamping flow (template)
Source: `Include/Config.h`, `builder.py:315-553`:
- `Config.h` is a template with placeholders: `%C2_PROFILE%` → `#define HTTPX_TRANSPORT|SMB_TRANSPORT|TCP_TRANSPORT|WEBSOCKET_TRANSPORT`; `%S_AGENT_CONFIG%` → hex-escaped byte string; `%S_GET_USERAGENT%`/`%S_POST_USERAGENT%`; `%S_DLL_EXPORT_FUNC%`; `%S_C2_GET_CLIENT%`/`%S_C2_POST_CLIENT%`/`%S_C2_GET_SERVER%`/`%S_C2_POST_SERVER%` (malleable transforms); `%S_C2_INCLUDED_CMDS%` → one `#define INCLUDE_CMD_<NAME>` line per operator-selected command.
- The build copies `agent_code` into `tempfile.TemporaryDirectory(suffix=self.uuid)` (`copy_tree`), then does in-place `content.replace()` on `Include/Config.h` in the temp copy; the pristine tree is never mutated (`builder.py:242-243, 445-458`).
- Command filter: `included_commands = [f"INCLUDE_CMD_{x.upper()}" for x in self.commands.get_commands() if not x.startswith("sa_")]` — `sa_*` (script-assisted?) commands never compile in (`builder.py:536`, comment credits Hannibal agent's pattern).
- `#if defined(_MANUAL)` block at top of Config.h holds hardcoded dev values for building outside Mythic with `-D_MANUAL`.
- `S_AGENT_CONFIG` serialization order (big-endian, from `mythic/utils/packer.py` `serialize_string`=UINT32 BE len + UTF-8, `serialize_int`=UINT32 BE, `serialize_bool`=1 byte):
  1. `payload_uuid` (string, **no** size prefix — `pack_size=False`, agent reads fixed 36 bytes)
  2. `encryption` (bool); if true `aes_key` (string)
  3. `callback_interval` (int), `callback_jitter` (int)
  4. httpx only: `proxyEnabled` (bool) + [proxy_host, proxy_user, proxy_pass]; `domain_rotation` mapped {round-robin:0, fail-over:1, random:2}; `failover_threshold`
  5. `spawnto_process` (string)
  6. httpx only: host count (int) + per host {hostname(string), port(int, default 80/443 by scheme), ssl(bool)}
  7. smb only: random 32-bit P2P ID, `\\.\pipe\<pipename>` (string)
  8. tcp only: random 32-bit P2P ID, bind address `"0.0.0.0"` (string), port (int)
  9. websocket only: hostname, port, ssl, endpoint, user_agent, domain_front (all from ws:// or wss:// `callback_host`)
- C-side mirror parse: `XenonConfigure()` (`Src/Xenon.c:29-245`) reads exactly this order under matching `#ifdef`s; SMB/TCP link IDs are re-mixed with `GetCurrentProcessId() ^ GetTickCount() ^ RandomInt32` for runtime uniqueness.

### 2.6 RDLL loader (Crystal Palace)
Directory `agent_code/Loader/`:
- `crystal-linker/` — `cpl` script + `crystalpalace.jar` (Java), install/completion scripts. Invocation contract used by builder: `./cpl link <loader.spec> <input.dll> <out.bin> [%ARGFILE='<args file>'`]` (`builder.py:672`, `utils/crystal_utilities.py:63`).
- `default/` — agent UDRL for shellcode output: `src/loader.c` + `src/loaddll.c` (full PE loader: ParseDLL/LoadSections/ProcessRelocations/ProcessImports/EntryPoint, based on Stephen Fewer's ReflectiveLoader, `src/loaderdefs.h:29-34`) + `src/tcg.h` + `loader.spec` + `Makefile`. `loader.c` defines `char _DLL_[0] __attribute__((section("dll")))` as the linked-DLL anchor, `go()` allocates RWX via `KERNEL32$VirtualAlloc`, maps+relocs+imports the DLL, then calls entry point twice: `entry_point(dll_dst, DLL_PROCESS_ATTACH, NULL)` and `entry_point((HINSTANCE)go, 0x4, NULL)` (`Loader/default/src/loader.c:8-42`). A `resolve(DWORD mod_hash, DWORD func_hash)` ror13-hash resolver is exported for `dfr` (`loader.c:44-48`).
- `default/loader.spec` (verbatim):
  ```
  x64:
      load "bin/loader.x64.o"        # read the loader COFF
          make pic +gofirst          # PIC, go() first
          dfr "resolve" "ror13"      # deferred-API resolution via ror13
          mergelib "../libtcg.x64.zip" # merge shared lib
          push $DLL
          link "dll"
          export
  ```
- `default/Makefile`: `x86_64-w64-mingw32-gcc -DWIN_X64 -shared -Wall -Wno-pointer-arith -c src/loader.c -o bin/loader.x64.o` — loader is a mingw **COFF object**, converted to PIC by cpl.
- `post-ex/` — same skeleton; `loader.spec` additionally bakes operator args into a second section:
  ```
  # DLL Args from File
  load %ARGFILE
      preplen
      link "dll_args"
  ```
  (`Loader/post-ex/loader.spec`) — the post-ex PIC exposes the DLL + its argument blob to the loaded module (read by `Modules/execute-assembly-dll/src/main.c`).
- `inject-kits/` — CS-compatible fork-and-run BOFs (§3.5): `inject_spawn.c` / `inject_explicit.c` compiled to `bin/inject_{spawn,explicit}.x64.o` (`Makefile`: `-DWIN_X64 -Wall -c`), entries `gox86`/`gox64`.
- `libtcg.x64.zip` — shared library merged into every loader (`mergelib`).

### 2.7 Build-time UDRL gating
Source: `builder.py:268-304, 624-697`:
- Agent shellcode: if `custom_udrl` → operator zip written to `Loader/custom/`, extracted, `make` run there, spec linked; else `Loader/default/`. Custom UDRL "Must be based on Crystal Palace" (BuildParameter description).
- Post-ex kit: `custom_postex_udrl` + `postex_udrl_file` → per-payload dir `Loader/postex_<payload_uuid>` in the **source tree** (not the temp copy; note this writes into the repo checkout at build time, `builder.py:270-285`), unzipped and `make`d. At command time, `convert_postex_dll_to_pic` resolves the callback's `RegisteredPayloadUUID` and prefers `postex_<uuid>` over `Loader/post-ex` (`utils/crystal_utilities.py:24-39`).

### 2.8 stub/ (postex named-pipe stub)
Source: `agent_code/stub/`:
- `set_pipe.c`: hash-resolved (djb2 5381) `CreateFileA`/`SetStdHandle` stub that redirects a spawned process's stdio to the postex named pipe; compiled `x86_64-w64-mingw32-gcc-win32 -nostdlib -ffunction-sections -fno-ident -fno-asynchronous-unwind-tables -Os` with entry `-Wl,-e,AlignRSP`, `objcopy -O binary --only-section=.text --only-section=.rdata` → `stub.bin`, then `patch_size.py` patches the `BBBBBBBB` placeholder with a little-endian length dword (`stub/Makefile`, `stub/patch_size.py`).
- **Current wiring: the stub build in `builder.py` is fully commented out (§246-263) and `compile_postex_named_pipe_stub` in `agent_global_settings.py:98` exists but its callers are not visible in the tree — whether the stub is actively used in the current build flow is UNKNOWN/legacy.** A prebuilt `stub.bin` ships in the tree.

---

## 3. Command / Module Organization

### 3.1 Registration & dispatch contract
- Python side: one file per command (§1.3); Mythic `dependencies` attr enforces co-required commands at tasking time (e.g. `execute_assembly` → `dependencies=["inline_execute","inject_shellcode"]`, `execute_assembly.py:166`).
- C side: static opcode table in `Include/Task.h` (`STATUS_CMD 0x37 … EXIT_CMD 0x80`, response types `NORMAL_RESP 0xCA … RPORTFWD_RESP 0xCF`, special message bytes `DOWNLOAD_INIT 0x02 … PROCESS_BROWSER 0x0B`) → `TaskDispatch()` mega-switch in `Src/Task.c:34-313`, each case wrapped in `#ifdef INCLUDE_CMD_<NAME>` so unselected commands compile out entirely.
- Task framing (agent-side parse, `Task.c:352-394`): `[BYTE 0xA2][UINT32 task_count]{ [UINT32 total_size][BYTE cmd_id][36B task_uuid][params…] }`, per-task sub-parser handed to `TaskDispatch(cmd, uuid, &taskParser)`.
- Output contract: handlers build `PPackage` (`PackageInit/PackageAddString/…`) and call `PackageComplete(taskUuid, pkg)`, `PackageUpdate` (0x97), or `PackageError(taskUuid, errCode)` with codes `ERROR_MYTHIC_DOWNLOAD 1111 / UPLOAD 1112 / BOF 1113 / LINK_NOT_FOUND 1114 / LINK_CONNECT_TIMEOUT 1115` (`Include/Task.h:9-13`, `Src/Package.c` — queue-based, Talon-derived per header comment).

### 3.2 inline_execute (BOF) — end-to-end
Files: `agent_functions/inline_execute.py`, `Src/Tasks/InlineExecute.c`, `Include/Tasks/InlineExecute.h`, `Include/BeaconCompatibility.h`.
- Args: `bof_name` (ChooseOne, dynamic query of previously uploaded `.o` files) | `bof_file` (File, group "New"), `bof_entrypoint` (default "go"), `bof_arguments` = `ParameterType.TypedArray` with `choices=["int16","int32","string","wchar","base64"]` and `typedarray_parse_function` accepting `-s/-i/-z/-Z/-b` aliases (`inline_execute.py:63-141`).
- `create_go_tasking` fetches BOF bytes via RPC, base64s them into a synthetic `bof_data` arg, removes `bof_file`/`bof_entrypoint` ("Hardcoded in Agent for now") (`inline_execute.py:230-247`).
- Translator packs task params in fixed order `["bof_arguments","bof_data"]` (`translator/task_formatter.py:88-90`); `bof_arguments` (list) → `pack_typed_list()` producing CS-style Beacon argument buffer (short=2B BE, uint32=4B BE, string=len-prefixed, wchar=UTF-16BE len-prefixed, base64→bytes as string) via the `Packer` in `translator/utils.py` (`translator/parameter_packer.py:121-173`); `bof_data` base64-decoded then length-prefixed (`parameter_packer.py:84-89`).
- Agent: `InlineExecute()` parses `UINT32 nbArg`, then `BofArgs` (string) then `BofData` (string), re-applies impersonation token (`IdentityImpersonateToken`), runs `RunCOFF(BofData, &bofLen, "go", BofArgs, argLen)`, then collects output via `BeaconGetOutputData(&OutSize)` (global BeaconOutput buffer) and `PackageComplete` (`InlineExecute.c:475-537`).
- COFF loader (in same file): maps sections into per-section `VirtualAlloc` RWX, resolves symbols — internal (`Beacon`, `GetProcAddress`, `GetModuleHandleA`, `toWideChar`, `LoadLibraryA`, `FreeLibrary`) via `custom_hash`-keyed `InternalFunctions` table; external `lib$func@` symbols via `LoadLibraryA` + `GetProcAddress` (with an optional EAT-walking `CoffPeGetProcAddress` that follows forwarders, `InlineExecute.c:52-144`); handles `ADDR64/ADDR32NB/REL32` relocations; `go(char* args, UINT32 datalen)` called with the packed arg buffer; sections freed on completion (`RunCOFF`, `InlineExecute.c:451-464`). Reference credit in-file: Ap3x/COFF-Loader.

### 3.3 inline_execute_assembly
File: `agent_functions/inline_execute_assembly.py` (script_only, `alias=True`, `dependencies=["inline_execute"]`).
- Pattern: resolve assembly file (groups "Default" via file search / "New Assembly" via upload), fetch bytes, `upload_module_if_missing("inline-ea.x64.o", taskData)` from `Modules/bin`, then subtask:
```python
arguments = [["bytes", asm.hex()], ["int32", len(asm)], ["wchar", assembly_arguments],
             ["int32", patch_exit], ["int32", amsi], ["int32", etw]]
SendMythicRPCTaskCreateSubtask(..., CommandName="inline_execute", SubtaskCallbackFunction="coff_completion_callback",
    Params=json.dumps({"bof_name": "inline-ea.x64.o", "bof_arguments": arguments}), Token=taskData.Task.TokenID)
```
(`inline_execute_assembly.py:263-314`). BOF credit: EricEsquivel/Inline-EA. Output capture = inline_execute's BeaconOutput path (in-proc, no fork).

### 3.4 execute_assembly (fork-and-run)
Files: `agent_functions/execute_assembly.py`, `agent_functions/execute_dll.py`, `utils/crystal_utilities.py`, `Src/Tasks/InjectShellcode.c`, `Src/Inject.c`, `Modules/execute-assembly-dll/`.
Chain (all script_only orchestration; README's "remote processes" = the spawned sacrificial `spawnto` process):
1. `execute_assembly` resolves the assembly, ensures `execute_assembly.x64.dll` module is uploaded (`Modules/bin/execute_assembly.x64.dll` — the Inline-EA post-ex DLL built by `Modules/execute-assembly-dll/Makefile` with a stub `libmscoree.a`).
2. Packs DLL args **little-endian on the wire to the module**: `struct.pack("<I", assembly_len) + assembly_bytes + struct.pack("<I", args_len) + args_utf16le + "\x00\x00"`; base64s into `dll_arguments_encoded` (`execute_assembly.py:258-261`).
3. Subtasks `execute_dll` with `{"dll_name":…, "dll_arguments_encoded":…}` (`execute_assembly.py:264-275`).
4. `execute_dll` → `convert_postex_dll_to_pic(file_id, dll_arguments, dll_arguments_encoded, agent_uuid)` which writes the DLL and args to temp files and runs `./cpl link <postex loader.spec> <tmp.dll> <out.x64.bin> %ARGFILE='<args file>'` — the post-ex loader bakes args into the `dll_args` section (`crystal_utilities.py:8-87`, `Loader/post-ex/loader.spec`), then subtasks `inject_shellcode` with `{"shellcode_file": <new Mythic file id, DeleteAfterFetch=True>, "method": "default"}` (`execute_dll.py:214-245`).
5. Agent `InjectShellcode()` (`Src/Tasks/InjectShellcode.c`): parses `[count][pipename string][shellcode bytes][inject-kit BOF]` (skipping an 8-byte "typed array header" on the two byte-blob params), calls `InjectShellcodeViaKit(pipename, sc, scLen, kitBof, kitLen, &out, &outLen)`.
6. `InjectShellcodeViaKit` (`Src/Inject.c:10-90+`): `InitNamedPipe` (postex output pipe), packs kit args `[short ignoreToken][int32 len][bytes shellcode]` (length-prefixed), `RunCOFF(kit, "gox64", …)`, waits on the pipe event (10 s), `ReadNamedPipe` for the module's stdout, plus `BeaconGetOutputData` for kit BOF output.
7. `inject_spawn.c` kit BOF: parses `ignoreToken` + PIC bytes, `BeaconSpawnTemporaryProcess` (spawnto from config), `BeaconInjectTemporaryProcess`, `BeaconCleanupProcess` — i.e. CS process-inject-kit API (`Loader/inject-kits/inject_spawn.c:16-59`). Custom kits are registered per-callback via `register_process_inject_kit` and tracked in the `PROCESS_INJECT_KIT` global (`utils/agent_global_settings.py:6-120`).

### 3.5 Other fork-and-run / async patterns
- `execute_dll` alone = the generic "run DLL as PIC" fork-and-run (used by `powerchell`, `mimikatz` flows per `Modules/bin`).
- Async BOFs: `async_execute` (0x5A) runs a BOF on a background thread with a job registry keyed by Mythic task UUID; `jobs` (0x5C) lists, `jobkill` (0x5B) signals `BeaconGetStopJobEvent()`; output streams as 0x97 task updates until 0x95 (`Src/Tasks/AsyncBof.c`, `Include/BeaconCompatibility.h:82-85`, `translator/BINARY_FORMAT.md:102-109`). Wakeup contract: `BeaconWakeup()` → `AsyncBofSignalWakeup()` → SetEvent + `SleepWake()` APC + websocket inbound event (`AsyncBof.c:40-55`). `usermon`/`keylogger` are `async_execute` wrappers over `Modules/bin/{usermon,keylogger}.x64.o`.
- Beacon compat API surface (BOF-facing): BeaconDataParse/Int/Short/Length/Extract, BeaconFormat*, BeaconPrintf/Output, BeaconUseToken/RevertToken/IsAdmin, BeaconGetSpawnTo, BeaconSpawnTemporaryProcess, BeaconInjectProcess, BeaconInjectTemporaryProcess, BeaconCleanupProcess, BeaconGetOutputData, BeaconWakeup, BeaconGetStopJobEvent, Beacon{,Un}RegisterThreadCallback (`Include/BeaconCompatibility.h:40-87`).

---

## 4. Transports

- **One transport per build**: a single `#define <NAME>_TRANSPORT` in Config.h (§2.5); every transport-aware code path is `#ifdef`-gated. Builder takes the first selected C2 profile and breaks (`builder.py:155-217`).
- Files: `Src/TransportHttp.c` (543 ln), `Src/TransportSmb.c` (294 ln), `Src/TransportTcp.c` (240 ln), `Src/TransportWebsocket.c` (715 ln) + matching headers.
- **httpx**: WinINet/WinHTTP based (`LFLAGS -lwininet -lwinhttp -lws2_32`; `gInternetOpen` globals, `TransportHttp.c:1-50`; header credits kyxiaxiang/Beacon_Source). Malleable C2 from `raw_c2_config` is serialized into four Config.h macros and replayed by `Src/Transform.c` (`mythic/utils/packer.py:47-160`: transform opcode map `none..netbiosu 0x0-0xF`, client packs URIs/headers/params/transforms + message location+name last; server transforms reversed).
- **smb**: named-pipe server based on Havoc's TransportSmb.c (in-file credit); `SmbSend` prepends `xenonConfig->SmbId` (UINT32 link id) before the package bytes (`TransportSmb.c:22-46`).
- **tcp**: bind socket on configured `0.0.0.0:port`; `TcpSend` prepends `TcpId` (`TransportTcp.c:23-46`).
- **websocket**: winhttp WebSocket upgrade (`WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET`), **push-only** (builder rejects Poll), reconnect+recheckin on drop, inbound queue drained in `TaskRoutine` (`TransportWebsocket.c:1-60`, `Src/Task.c:469-520`).
- **P2P / pivot**: `LINKS` linked list per parent agent (`Include/Xenon.h:27-37`: TaskUuid, LinkId, LinkType (1=SMB,2=TCP per `Tasks/Link.h:11-12`), AgentId, PipeName, hPipe, LinkSocket, Connected, Next). `link` (LINK_CMD 0x90) connects to child pipe/socket, sends P2P checkin; `LinkPush()` drains child messages and re-wraps them as Mythic `delegates` (`Src/Tasks/Link.c`, `Src/Task.c:537-541`). P2P wire: `LINK_ADD 0x05 / LINK_MSG 0x06 / LINK_REMOVE 0x07`, messages base64'd inside `p2p_resp` params (`Include/Task.h:23-31`, `translator/BINARY_FORMAT.md:197-204`). Both endpoints remix link IDs at start (§2.5). SMB/TCP transports use a fixed `Sleep(500)` loop instead of jittered sleep (`Src/Sleep.c:101-113`).
- Egress loop shape (`TaskRoutine`, `Src/Task.c:401-599`): drain async BOF output → `PackageSendAll` (transport-specific receive: httpx returns parser; smb/tcp receive+`ParserDecrypt`; ws drains pushed frames) → `TaskProcess` → `LinkPush` / `DownloadPush` / `SocksPush` / `RportfwdPush` → transport-specific wait (jittered `SleepWithJitter` vs websocket INFINITE inbound wait with 100 ms local pump when tunnels active).

---

## 5. Sleep-mask / Evasion

- **No sleep-mask implementation in agent code.** Obfuscation during sleep is delegated to Crystal Palace loader hooks: `SleepIdle()` always routes through `KERNEL32$SleepEx(…, TRUE)` "so Crystal Palace loaders can addhook it" (`Src/Sleep.c:58-66`).
- `SleepInit()` allocates a 16-byte **untracked RWX** `VirtualAlloc` APC stub containing a single `RET` (0xC3) and duplicates the current thread handle with `THREAD_SET_CONTEXT`; comment: "Sleep-mask XOR's the mapped image during SleepEx. The APC must live in untracked VirtualAlloc so it is safe if it runs while the DLL is still encrypted (inside the hooked wait)" (`Src/Sleep.c:14-40`). `SleepWake()` queues that APC to interrupt the alertable sleep (used by `BeaconWakeup`).
- Evasion is therefore **entirely operator-gated at build time** via the UDRL/post-ex-kit build params (§2.7) and at task time via module flags (`--amsi` clr.dll patch, `--etw` EAT hook of `advapi32!EventWrite`, `--patchexit` `System.Environment.Exit` — `inline_execute_assembly.py:66-108`; the execute-assembly post-ex DLL ships `libmscoree.a` for AMSI patching, `Modules/execute-assembly-dll/`).
- No other evasion modules/toggles exist in-tree; README: "makes no claims about evasion… default configuration will not be OPSEC safe" (`README.md`).

---

## 6. Wire Format (translator container)

### 6.1 Container wiring
- `XenonTranslator(TranslationContainer)` in `Payload_Type/xenon/translator/translator.py`, name `"XenonTranslator"`, registered by `translation_container = "XenonTranslator"` on the PayloadType (`builder.py:23`) and started from the same `main.py`.
- `translate_to_c2_format` (C2→agent): dispatches on Mythic `action`: `checkin` → `checkin_to_agent_format` (`0xA1 + 36B uuid + 0x01`); `get_tasking`/`post_response` (or any msg carrying tasks/responses/delegates/socks/rpfwd) → `get_responses_to_agent_format` (`translator/commands_from_c2.py:16-66`).
- `translate_from_c2_format` (agent→C2): first byte `0xA1` = agent checkin → `checkin_to_mythic_format` (JSON: ips[], os, user, host, domain (UTF-16), process_name, pid, uuid, architecture, external_ip, integrity_level 0-4); `0xA2` → `post_response_handler` (splits into task responses, delegates/edges, socks, rpfwd) (`translator/translator.py:84-111`, `commands_from_implant.py`).
- Module set: `tlv_packer.py` (TlvPacker, all big-endian), `parameter_packer.py`, `task_formatter.py`, `commands_from_c2.py`, `commands_from_implant.py`, `utils.py` (Packer for CS-style BOF arg packing + opcode map `get_operator_command`).
- Full spec is committed at `translator/BINARY_FORMAT.md` — authoritative; key facts below.

### 6.2 Framing facts (verified against code)
- All integers **big-endian** (`tlv_packer.py`, agent `Parser.c` uses `BYTESWAP32/64`).
- Message types: `CHECKIN 0xA1`, `GET_TASKING 0xA2`, `POST_RESPONSE 0xA3`, `TASK_RESPONSE 0xA4` (`Include/Task.h:18-21`).
- Task format: `UINT32 total_size | BYTE command_id | BYTES[36] task_uuid | UINT32 parameter_count | (UINT32 size + BYTES data)*` (`task_formatter.py:33-100`, `BINARY_FORMAT.md:59-89`).
- Parameter typing is **implicit**: str→string, bool→1 byte, int→UINT32, bytes/list→len-prefixed blob; `chunk_data`/`bof_data`/`data` (socks) are base64-decoded before packing (`parameter_packer.py:62-118`); list params → `pack_typed_list` CS-style BOF buffer (§3.2).
- Task response (agent→C2): `0xA4 | 36B uuid | UINT32 output_size | output | BYTE status` with status `0x95 complete / 0x97 update / 0x99 error(+UINT32 error_code)` (`BINARY_FORMAT.md:115-124`); async BOFs stream 0x97 then 0x95 (§3.5).
- Dedicated agent→C2 message types with their own framing: file browser 0x09 (TLV entries incl. FILETIME → converted to Unix ms by translator), process browser 0x0B (TSV `name\tppid\tpid\tarch\tuser\tsession`, `update_deleted: true`), socks 0x08, rpfwd 0x0A (`BINARY_FORMAT.md:126-315`; browser scripts `ls_new.js`/`ps_new.js` consume the raw sides).
- Check-in request (agent→C2, after outer UUID): `UINT32 ip_count | UINT32 ips | String os | BYTE arch (0x64/0x86) | String host | String user | WString domain (UTF-16) | UINT32 pid | String procname | String ext_ip | BYTE integrity_level` (`commands_from_implant.py:8-95`, `BINARY_FORMAT.md:23-45`; built by `Src/Checkin.c`).
- Opcode map for tasking: `get_operator_command` in `translator/utils.py` maps Mythic command names → the `*_CMD` bytes in `Include/Task.h` (e.g. inline_execute 0x53, kill 0x59, async_execute 0x5A, jobkill 0x5B, jobs 0x5C, getuid 0x70, link 0x90, exit 0x80).

### 6.3 Encryption (agent ↔ Mythic over the wire)
Source: `Src/Crypto.c:90-170, 180-260`, `builder.py:162-171`:
- `mythic_encrypts=True`: Mythic hands the agent's translator a base64 AES-256 key via the C2 profile `enc_key` param; stamped into `S_AGENT_CONFIG` and parsed into `xenonConfig->aesKey`.
- Package encryption framing: `36-byte plaintext payload UUID || 16-byte random IV || AES-256-CBC(PKCS7-padded body) || HMAC-SHA256(IV+ciphertext, key)`. The 36-byte UUID prefix is deliberately unencrypted (Mythic/translator must route it); note `hmac_sha256(pAesKey, sizeof(pAesKey), …)` passes the pointer size (8) not the key size (32) — a **latent bug worth not replicating** (`Crypto.c:131-135`).
- P2P (smb/tcp) frames carry the link id in the clear before the encrypted package (§4).

---

## 7. Uncertainties / Contradictions (do not guess beyond this)
- `mythic_container` / base image versions unpinned; `agent_capabilities.json` still says `mythic_version 3.4.22` while code is v4 `mythic_container` — minimum supported server **UNKNOWN**.
- `donut-shellcode` pip dependency unused in visible code — **UNKNOWN**.
- `forge` (BOF library) mentioned in README but absent from the tree — **UNKNOWN** (likely operator-side/Wiki).
- Postex named-pipe `stub/` build is commented out of `builder.py`; prebuilt `stub.bin` ships — active use **UNKNOWN**.
- `EXECUTE_ASSEMBLY_CMD 0x54` is commented out in `Task.h:50` — execute_assembly has no direct agent opcode; it is purely a subtask chain (§3.4).
- `Loader/postex_<uuid>` custom-kit dirs are written into the persistent `agent_code_path` (not the temp build dir) — intentional per-code, but a multi-build-shared-filesystem hazard worth avoiding in EmeraldStrike (`builder.py:268-285`).
- `cat` command: `CAT_CMD 0x46` defined with "TODO: Might not do" and no dispatch case — **absent**.
- HMAC key-length bug (§6.3) — replicate the framing, not the bug.
