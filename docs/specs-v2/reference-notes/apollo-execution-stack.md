# Apollo Execution Stack — Reference Notes (assembly / PE / COFF / injection)

Reference distillation for EmeraldStrike v2. Facts + contracts only, each with a source path.
Base source tree: `D:/CyberSecurity/SharedDisk/MALDEV/Mythic Development/Agents/Apollo/Payload_Type/apollo/apollo`
(abbreviated below as `APOLLO/` = that root). Read-only; nothing modified.

---

## 1. EXECUTE_ASSEMBLY END-TO-END

### 1.1 Mythic side (`APOLLO/mythic/agent_functions/execute_assembly.py`)

- Command class `ExecuteAssemblyCommand` (`cmd = "execute_assembly"`, `version = 3`, `attackmapping = ["T1547"]`), attributes: `dependencies=["register_file"]`, `builtin=False`, `supported_os=[SupportedOS.Windows]` (execute_assembly.py:104-119).
- Parameters (`ExecuteAssemblyArguments.args`, execute_assembly.py:18-62):
  - `assembly_name` — `ParameterType.ChooseOne`, populated by `dynamic_query_function=self.get_files`; required in group `Default`.
  - `assembly_file` — `ParameterType.File`; required in group `New Assembly` (upload inline with the task).
  - `assembly_arguments` — `ParameterType.String`, optional, present in both groups.
  - `parameter_group_info=[ParameterGroupInfo(required=..., group_name=..., ui_position=...)]` on every parameter — the v3/v4 pattern for UI grouping.
- `get_files()` (execute_assembly.py:64-85): `SendMythicRPCFileSearch(MythicRPCFileSearchMessage(CallbackID=..., LimitByCallback=False, Filename=""))`, then filters to **unique filenames ending in `.exe`**. Choices are filenames, not file IDs.
- `parse_arguments()` (execute_assembly.py:87-101): if command line starts with `{` → `load_args_from_json_string`; else split on first space: `assembly_name` + `assembly_arguments`.
- `create_go_tasking()` flow (execute_assembly.py:150-222):
  1. If parameter group `New Assembly`: resolve uploaded file by `AgentFileID` via `SendMythicRPCFileSearch`, set `assembly_name` from its `Filename`, remove `assembly_file` arg, add `assembly_id` = `AgentFileId`.
  2. If group `Default`: search Mythic by `Filename` (`MaxResults=1`), add `assembly_id` = `AgentFileId`. So the agent is sent a **file UUID, not bytes**, in the tasking args.
  3. `taskData.args.add_arg("pipe_name", str(uuid4()))` — a per-task random GUID named-pipe name.
  4. If `EXEECUTE_ASSEMBLY_PATH` (`C:\Mythic\Apollo\srv\ExecuteAssembly.exe` on Windows, `/srv/ExecuteAssembly.exe` otherwise) does not exist → `build_exeasm()` (execute_assembly.py:121-148): copies `agent_code_path` into a temp dir, runs `dotnet build -c release -p:DebugType=None -p:DebugSymbols=false -p:Platform=x64` on `ExecuteAssembly/ExecuteAssembly.csproj`, copies output to the srv path. Status updates via `SendMythicRPCTaskUpdate`.
  5. `donut.create(file=EXEECUTE_ASSEMBLY_PATH, params=pipe_name)` — the ExecuteAssembly stub EXE is donut-packed into shellcode with the pipe name as its **parameter** (becomes `args[0]` of the stub's Main).
  6. Shellcode registered with `SendMythicRPCFileCreate(..., DeleteAfterFetch=True)` → `loader_stub_id` arg.
- Net tasking contract to the agent (execute_assembly.py + agent_code deserializer): `{pipe_name, assembly_name, assembly_id, assembly_arguments, loader_stub_id}` — see `[DataMember]` struct `ExecuteAssemblyParameters` (`APOLLO/agent_code/Tasks/execute_assembly.cs:47-59`).

### 1.2 Agent side (`APOLLO/agent_code/Tasks/execute_assembly.cs`)

- Fetch order: `_agent.GetFileManager().GetFileFromStore(AssemblyName)` (in-memory encrypted store) → else `GetFile(taskID, AssemblyId)` from Mythic → on success `AddFileToStore` (execute_assembly.cs:172-183). Then fetch `loader_stub_id` shellcode via `GetFile` (execute_assembly.cs:185-188).
- Spawn: `_agent.GetProcessManager().GetStartupInfo(IntPtr.Size == 8)` → `NewProcess(info.Application, info.Arguments, true)` — sacrificial process from configured **spawnto**; `startSuspended: true` (execute_assembly.cs:190-191). Emits `Artifact.ProcessCreate` mythic message (execute_assembly.cs:205-216).
- Inject: `proc.Inject(exeAsmPic)` — routes through `InjectionManager.CreateInstance(code, pid)` with the **currently selected technique**; emits `Artifact.ProcessInject(pid, GetCurrentTechnique().Name)` (execute_assembly.cs:218-231).
- IPC: `AsyncNamedPipeClient("127.0.0.1", parameters.PipeName)`; on connect sends `IPCCommandArguments { ByteData = assemblyBytes, StringData = assemblyArguments }` chunked via `_serializer.SerializeIPCMessage` (execute_assembly.cs:233-257).
- Output capture: pipe messages appended to `ThreadSafeList<string> _assemblyOutput`; a flush task polls every 2 s, `string.Join("", _assemblyOutput.Flush())` → partial (non-final) task responses, so output streams while running (execute_assembly.cs:108-146).
- Teardown: pipe disconnect / completion → cancellation; sacrificial process killed and `Artifact.ProcessKill` emitted (execute_assembly.cs:275-280).
- **No CLR bootstrap in the agent itself** — the injected donut stub performs the CLR hosting inside the sacrificial process (see 1.3).
- **AMSI/ETW: no patching found anywhere in the execute_assembly path** (`grep -rniE "amsi|etw"` over `agent_code/Tasks`, `ExecuteAssembly/`, `ExecutePE/` returns nothing relevant). The only AMSI/ETW handling in Apollo is a **build-time** donut option: `shellcode_bypass` BuildParameter (`choices` incl. "Continue on fail", `APOLLO/mythic/agent_functions/builder.py:194-205`, description "Donut shellcode AMSI/WLDP/ETW Bypass options"), which applies to the **payload build**, not to execute_assembly stubs (`donut.create(file=..., params=...)` passes no bypass options — execute_assembly.py:208-210). Donut's internal defaults for that call: UNKNOWN.

### 1.3 Sacrificial-process stub (`APOLLO/agent_code/ExecuteAssembly/Program.cs`)

- Donut shellcode runs `Main(string[] args)`; `args[0]` = pipe name; exactly one arg required (Program.cs:48-55).
- Hosts `AsyncNamedPipeServer(_namedPipeName, instances: 1, BUF_OUT: IPC.SEND_SIZE, BUF_IN: IPC.RECV_SIZE)` (Program.cs:83).
- On receiving `IPCCommandArguments`: **swaps `Console.Out`/`Console.Error` for `EventableStringWriter`s** whose `BufferWritten` event enqueues UTF-8 bytes back over the pipe (Program.cs:93-131, 175-187) — this is the whole output-capture mechanism.
- Loads the assembly: `Assembly.Load(command.ByteData)`; then **Costura support**: reflectively invokes `Costura.AssemblyLoader.Attach()` if the target embeds Costura (Program.cs:108-114).
- Invokes `asm.EntryPoint.Invoke(null, new object[] { ParseCommandLine(command.StringData) })` — `ParseCommandLine` uses `CommandLineToArgvW` (Program.cs:143-173).
- CLR bootstrap itself = donut's position-independent .NET loader (stub generated by donut) + in-proc `Assembly.Load`. No custom ICLRRuntimeHost code in the stub.

---

## 2. INLINE_ASSEMBLY vs EXECUTE_ASSEMBLY

| Aspect | execute_assembly | inline_assembly |
|---|---|---|
| Execution location | Spawned sacrificial process (spawnto), donut stub injected via current technique | In-process, inside a **disposable AppDomain** in the agent process |
| Loader shipped | `ExecuteAssembly.exe` → donut shellcode (`loader_stub_id`, `DeleteAfterFetch=True`) | `ApolloInterop.dll` registered once per container process (`interop_id`, `DeleteAfterFetch=False`, cached in module-global `INTEROP_FILE_ID`) |
| Mythic side | execute_assembly.py (see §1) | `APOLLO/mythic/agent_functions/inline_assembly.py` |
| Cross-boundary transfer | Named pipe (`pipe_name` UUID), `IPCCommandArguments` | `AppDomain.SetData("str", args)`, `Console.SetOut/SetError` to an `EventableStringWriter` wired via reflection |
| Cleanup | Kill sacrificial process | `AppDomain.Unload(isolationDomain)` (inline_assembly.cs:354-357) |
| Output | pipe → `ThreadSafeList` flush loop | cross-AppDomain delegate appends to static `_output`; sender task diffs `lastOutLen` each second (inline_assembly.cs:74-114) |

Facts (`APOLLO/mythic/agent_functions/inline_assembly.py` + `APOLLO/agent_code/Tasks/inline_assembly.cs`):

- `InlineAssemblyCommand` (`version = 3`, author `@thiagomayllart`), same 3 params/groups as execute_assembly; tasking adds `interop_id` (inline_assembly.py:101-193). `build_interop()` dotnet-builds `ApolloInterop/ApolloInterop.csproj` on demand (inline_assembly.py:118-130).
- No `pipe_name`, no `loader_stub_id` in the agent contract — struct is `{assembly_name, assembly_arguments, assembly_id, interop_id}` (inline_assembly.cs:31-41).
- CLR bootstrap: AppDomain created with `AppDomain.CreateDomain(Guid.NewGuid().ToString())`; thread principal set from the agent's **current impersonation identity** (`SetThreadPrincipal(new WindowsPrincipal(impersonationIdentity))`, inline_assembly.cs:256-257).
- Loader trick: a `CrossAppDomainDelegate` (`ActivateLoader`) is invoked via `isolationDomain.DoCallBack(sleeve)` where `sleeve`'s `_methodPtrAux` is **patched in memory** (VirtualProtect + mov rax/`jmp rax` stub: bytes `48 b8 <ptr> ff e0`) to redirect the benign `Console.Beep` delegate to `ActivateLoader` (inline_assembly.cs:280-324).
- `ActivateLoader` (inline_assembly.cs:360-443): reflects `ApolloInterop.Classes.IO.EventableStringWriter` + `StringDataEventArgs.Data` out of the loaded interop assembly, hooks `BufferWritten`, sets `Console.Out/Error`, invokes Costura `Attach()`, then `EntryPoint.Invoke(null, new object[] { str })` for every loaded non-mscorlib/non-Apollo assembly.
- Dependencies are loaded into the domain with `isolationDomain.Load(dependency)` guarded by try/catch per dependency (inline_assembly.cs:260-271).
- Kill path uses `Thread.Abort()` on the assembly thread (inline_assembly.cs:148-154) — .NET Framework-only technique.
- Output lock: agent-global `_agent.AcquireOutputLock()`/`ReleaseOutputLock()` serializes inline assemblies (inline_assembly.cs:172, 243).

---

## 3. EXECUTE_PE

### 3.1 Mythic side (`APOLLO/mythic/agent_functions/execute_pe.py`)

- Same shape as execute_assembly: `pe_name` (ChooseOne, `.exe` filter), `pe_file` (File, group `New PE`), `pe_arguments` (String) (execute_pe.py:23-69). Tasking adds `pipe_name` (uuid4), `loader_stub_id`, `pe_id` (`PE_VARNAME = "pe_id"`), and `commandline` (execute_pe.py:20, 161, 304-315).
- Stub build: `build_exepe()` dotnet-builds `ExecutePE/ExecutePE.csproj` → `ExecutePE.exe` in srv dir (execute_pe.py:121-147).
- Shellcode conversion: invokes the **donut CLI binary** (`agent_code/donut.exe` on Windows, `donut` otherwise) as `donut -i <ExecutePE.exe> -p "<pipe_name>"` in a temp cwd, reads `loader.bin` (`C:\Mythic\Apollo\temp\loader.bin` / `/tmp/loader.bin`), registers with `DeleteAfterFetch=True` (execute_pe.py:166-235). Note: unlike execute_assembly, this uses the donut **binary**, not the python module.
- Built-in PE shortcuts: `pe_name == "mimikatz.exe"` and `"printspoofer.exe"` are served from `agent_code/mimikatz_x64.exe` / `agent_code/PrintSpoofer_x64.exe`, registered once and cached in module globals `MIMIKATZ_FILE_ID` / `PRINTSPOOFER_FILE_ID` (`DeleteAfterFetch=False`) (execute_pe.py:251-290).
- Command line contract: `commandline = f'"{imageName}" {arguments}'` — quoted image name + raw args passed to the agent as a single string (execute_pe.py:304-315). (`taskData.args.remove_arg("arguments")` at execute_pe.py:317 removes a nonexistent arg — harmless no-op if it errors is UNKNOWN; observed as-is.)

### 3.2 Agent side (`APOLLO/agent_code/Tasks/execute_pe.cs`)

- Identical architecture to execute_assembly: fetch PE bytes (store-first, then Mythic by `pe_id`), fetch loader stub shellcode, spawn spawnto sacrificial process (`startSuspended: true`), `proc.Inject(exePEPic)` via current injection technique, `Artifact.ProcessCreate`/`Artifact.ProcessInject` artifacts, connect `AsyncNamedPipeClient` to `pipe_name` (execute_pe.cs:148-253).
- Sends `ExecutePEIPCMessage { Executable = peBytes, ImageName = PEName, CommandLine = commandline }` (execute_pe.cs:228-233).
- Exit-code handling: after pipe disconnect, if process exit code != 0 and != `STILL_ACTIVE (0x103)` → response status "error" with the exit code printed; else "[*] Process exited" (execute_pe.cs:267-285). Process killed + `Artifact.ProcessKill` (execute_pe.cs:267-273).

### 3.3 PE loading technique (`APOLLO/agent_code/ExecutePE/RunPE.cs` + `ExecutePE/Program.cs`)

**Manual mapping — not hollowing, not module stomping.** `PERunner.MemoryPE` is a full in-process PE manual mapper executed inside the donut-loaded `ExecutePE.exe` stub:

- Parses DOS/NT headers, both PE32 and PE32+ (`OPTIONAL_HEADER32_MAGIC 0x10B` / `0x20B`) (RunPE.cs:1234-1290).
- `VirtualAlloc` at the **preferred `ImageBase`** (`MEM_COMMIT|MEM_RESERVE`, `PAGE_READWRITE`); falls back to any address; on fallback applies **relocations** (`ProcessRelocations`, `IMAGE_REL_BASED_DIR64` etc.) (RunPE.cs:1291-1339, reloc constants RunPE.cs:838-845).
- Copies headers + sections (`SizeOfRawData` bytes to `VirtualAddress`) (RunPE.cs:1341-1360).
- `ProcessImports()` (RunPE.cs:1604-1700): walks import descriptors, **`LoadLibrary(dllName)`** per imported DLL, resolves by name or ordinal via `GetProcAddress`/`GetProcAddressByOrdinal`, writes the IAT. No load-minimization: full DLL loads.
- x64 exception support: `RtlAddFunctionTable(.pdata, Size/12, base)` so SEH/x64 unwind works (RunPE.cs:1376-1390).
- Command line spoofing, both layers (RunPE.cs `SetupCommandLine`, ~1458-1500):
  1. **API hooking** — inline patches (`VirtualProtect` + E9 rel32 / FF25 abs jmp) on `GetCommandLineW`/`GetCommandLineA` in kernel32/kernelbase so the mapped PE sees the fake command line (RunPE.cs:17-180 `CommandLineHooking`).
  2. **PEB modification** — pins the custom command line string and swaps the PEB `ProcessParameters` pointer (NtQueryInformationProcess `ProcessBasicInformation`) (RunPE.cs:1483+).
- Anti-exit: `ExitInterceptor.ApplyExitFunctionPatches()` patches `TerminateProcess`, `ExitProcess` (kernelbase preferred over kernel32), `NtTerminateProcess`, and `CorExitProcess` (mscoree if present) to redirect to `ExitThread`, so a running PE returns instead of killing the host stub (RunPE.cs:358-620; applied in ExecutePE/Program.cs:100-104, removed at :147).
- Execution: `CreateThread(NULL, 0, _entryPoint, _baseAddress, 0, ...)` — **entry point invoked with the image base as the single parameter** (classic PE convention), `WaitForSingleObject`, returns thread exit code (RunPE.cs:1408-1460). Stub wraps this in `ThreadPool.QueueUserWorkItem` + `ManualResetEvent` (Program.cs:114-146).
- Output capture: `StdHandleRedirector(OnBufferWrite)` redirects stdout/stderr handles; buffers flow back over the named pipe exactly like execute_assembly (ExecutePE/Program.cs:96, 173-187).
- Arch check: stub refuses to run if `IntPtr.Size != 8` — **x64 payload only for the ExecutePE stub** (ExecutePE/Program.cs:74-77). MemoryPE itself parses 32-bit PEs (UNKNOWN whether a PE32 binary can actually execute inside the x64 stub — parser supports it, execution path untested here).
- 32-bit loader variant: `ExecutePE.Standalone` project exists (`agent_code/ExecutePE.Standalone/`) — contents not reviewed: UNKNOWN.

---

## 4. INJECTION TECHNIQUE FRAMEWORK

### 4.1 Registry and selection (`APOLLO/agent_code/Injection/InjectionManager.cs`)

- `InjectionManager : IInjectionManager` holds `Type _currentTechnique = typeof(Techniques.CreateRemoteThread.CreateRemoteThread)` — **default technique is CreateRemoteThread** (InjectionManager.cs:13).
- Technique discovery: reflection over `Assembly.GetExecutingAssembly().GetTypes()`, anything in namespace `Injection.Techniques.*`, public+class+visible → dictionary keyed by short name (InjectionManager.cs:18-28).
- API: `CreateInstance(byte[] code, int pid)` / `CreateInstance(byte[] code, IntPtr hProcess)` (Activator with `(agent, code, pid|hProcess)` ctor), `GetCurrentTechnique()`, `GetTechniques()` (string[]), `SetTechnique(string)` (false if unknown), `LoadTechnique(byte[] assembly, string name)` — **techniques are runtime-loadable .NET assemblies** via `Assembly.Load` (InjectionManager.cs:31-79).
- Base class: `abstract class InjectionTechnique : IInjectionTechnique` with ctors `(IAgent, byte[] code, int pid)` (OpenProcess MAXIMUM_ALLOWED) and `(IAgent, byte[] code, IntPtr hProcess)` (DuplicateHandle), `abstract bool Inject(string arguments = "")` (`APOLLO/agent_code/ApolloInterop/Classes/Core/InjectionTechnique.cs:9-81`; `APOLLO/agent_code/ApolloInterop/Interfaces/IInjectionTechnique.cs:5`).

### 4.2 Built-in techniques (`APOLLO/agent_code/Injection/Techniques/`)

- `CreateRemoteThread.CreateRemoteThread` — VirtualAllocEx / WriteProcessMemory / VirtualProtectEx / CreateRemoteThread, all resolved via `_agent.GetApi().GetLibraryFunction<T>(Library.KERNEL32, "...")` (delegate-based dynamic resolution, not P/Invoke) (CreateRemoteThread.cs:8-58).
- `EarlyBird.QueueUserAPC` — VirtualAllocEx/WriteProcessMemory + QueueUserAPC on a **newly spawned suspended process's** main thread + ResumeThread (EarlyBird/QueueUserAPC.cs:13+).
- `Syscall_x64.NtCreateThreadEx` — direct syscalls via `USysCall64` (NtOpenProcess/NtAllocateVirtualMemory/NtProtectVirtualMemory/NtWriteVirtualMemory-style set); x64 only (Syscall_x64/NtCreateThreadEx.cs:8+, `Injection/Techniques/Syscall_x64/USysCall64.cs`).
- Shared Win32 enums live in `APOLLO/agent_code/Injection/Shared/Win32.cs`.

### 4.3 How injection consumers route through it

- **shinject** (agent, `APOLLO/agent_code/Tasks/shinject.cs:32-83`): deserialize `{pid, shellcode-file-id}` → `GetFile` → `_agent.GetInjectionManager().CreateInstance(code, pid)` → `technique.Inject()` → `Artifact.ProcessInject(pid, technique.GetType().Name)`. Mythic side (`shinject.py`): two parameter groups — `Default` (pid + `shellcode` File upload → resolved to `shellcode-file-id` = AgentFileId) and `Scripted` (pid + raw `shellcode-file-id` string "Used for automation. Ignore.") (shinject.py:7-95). `inject` depends on shinject: `attributes = CommandAttributes(dependencies=["shinject"])` (inject.py:121-123).
- **execute_assembly / execute_pe / keylog / screenshot / psinject / assembly_inject** all use `proc.Inject(shellcode)` on a spawned process: `SacrificialProcess.Inject` → `GetInjectionManager().CreateInstance(code, (int)PID)` → `technique.Inject()` (`APOLLO/agent_code/Process/SacrificialProcess.cs:504-518`). So **all spawned-process post-ex goes through the single currently-selected technique**.
- **inject** (`APOLLO/mythic/agent_functions/inject.py`): `script_only = True` command; payload template chosen via `SendMythicRPCPayloadSearch` filtered to `output_type: "Shellcode"` builds; optional `regenerate` → `SendMythicRPCPayloadCreateFromUUID` + poll BuildPhase; then creates a **subtask of `shinject`** with `{"pid": ..., "shellcode-file-id": payload.AgentFileId}`. If the payload's first C2 profile is `smb`/`tcp` (p2p), it also chains a second subtask `link` via `inject_callback`/`link_callback` completion functions to wire the peer connection (`temp_inject_link_data` module-global carries connection_info) (inject.py:81-227).

### 4.4 Operator selection: tasking-time, not build-time

- `get_injection_techniques` — no args; agent returns JSON array `[{name, is_current}]` from `GetTechniques()` + `GetCurrentTechnique().Name` (Mythic: get_injection_techniques.py:14-30; agent: `Tasks/get_injection_techniques.cs:18-54`). Mythic side has `browser_script` for rendering (get_injection_techniques.py:23).
- `set_injection_technique` — raw string command line, no CommandParameters; agent calls `SetTechnique(_data.Parameters)` (Mythic: set_injection_technique.py:17-26; agent: `Tasks/set_injection_technique.cs:22-37`).
- **There is no injection-technique build parameter** in `builder.py` (BuildParameters are output_type/shellcode_format/shellcode_bypass/adjust_filename/debug/keying; builder.py:174-283). Technique selection is purely per-callback runtime state, default CreateRemoteThread.

### 4.5 SpawnTo

- Defaults: x64 `C:\Windows\System32\rundll32.exe`, x86 `C:\Windows\SysWOW64\rundll32.exe`, null args, ppid = self, optional BlockDLLs flag (`APOLLO/agent_code/Process/ProcessManager.cs:6-43`).
- `spawnto_x64` / `spawnto_x86` tasks set `Application`/`Arguments` via `IProcessManager.SetSpawnTo(app, args, x64)` (`APOLLO/agent_code/Tasks/spawnto_x64.cs:16-53`).
- Sacrificial process spawn (`APOLLO/agent_code/Process/SacrificialProcess.cs`): `STARTUPINFOEX` + `UpdateProcThreadAttribute` with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` (ppid spoofing) and mitigation-policy attribute (BlockDLLs) (:325-355); ppid spoofing is **disabled under make_token** (reverts to real parent when impersonating, `GetSafeStartupArgs`, :453-470); supports CreateProcessAsUserW / CreateProcessWithLogonW / CreateProcessWithTokenW under impersonation (:200-208).

---

## 5. REGISTERED-FILE PATTERN

- **`register_file` is the base command**; `register_assembly` and `register_coff` are pure aliases:
  - `class RegisterAssemblyAlias(RegisterFileCommand, CommandBase)` with `attributes = CommandAttributes(dependencies=["register_file"], alias=True)`; `create_go_tasking` delegates to `super().create_go_tasking(taskData)` and sets `response.CommandName = super().cmd` (`APOLLO/mythic/agent_functions/register_assembly.py:8-26`). Same for `RegisterCoffAlias` (`register_coff.py:8-25`).
- Mythic-side contract (`APOLLO/mythic/agent_functions/register_file.py`):
  - Two parameter groups: `Default` (`file` — File upload) and `Use Existing File` (`existingFile` — ChooseOne fed by `SendMythicRPCFileSearch(Filename="")`).
  - Both paths normalize to args `{file_name, file_id(=AgentFileId)}`; JSON-only parse (register_file.py:57-118).
- Agent-side (`APOLLO/agent_code/Tasks/register_file.cs:34-81`): `GetFile(taskID, FileID)` fetches bytes from Mythic; `.ps1` files are special-cased into the **script cache** (`SetScript`, used by powerpick/powershell); everything else → `GetFileManager().AddFileToStore(name, bytes)`.
- Storage backend: `EncryptedFileStore` — `ConcurrentDictionary<string, byte[]>` where values are layered through a chain of `ICryptographicRoutine` providers (encrypt-on-add, decrypt-on-get, reverse order) (`APOLLO/agent_code/EncryptedFileStore/EncryptedFileStore.cs:7-81`). `IFileManager.GetFileFromStore/AddFileToStore` front this (used by execute_assembly/pe/coff/inline; e.g. execute_assembly.cs:172-183).
- Execute-side resolution pattern (all executors): **store-first, then fetch-by-AgentFileId-from-Mythic, then cache in store** — e.g. execute_coff agent code for both `CoffLoader.dll` (keyed literally `"CoffLoader.dll"`) and the BOF (`parameters.CoffName`) (`APOLLO/agent_code/Tasks/execute_coff.cs:1091-1133`).
- Shared-loader registration (execute_coff Mythic side): `registered_runof()` copies `agent_code/COFFLoader.dll` to the srv path, then registers it **once per Mythic instance** via `SendMythicRPCFileCreate(Filename="COFFLoader.dll", DeleteAfterFetch=False, Comment="Shared COFFLoader.dll for all execute_coff tasks within apollo")` — subsequent tasks `FileSearch(Filename="COFFLoader.dll", LimitByCallback=False, MaxResults=1)` and reuse the AgentFileId (`execute_coff.py:185-210, 237-238`). The same "register once, DeleteAfterFetch=False, reuse ID" pattern appears for `ApolloInterop.dll` (`inline_assembly.py:147-159`, module-global `INTEROP_FILE_ID`) and mimikatz/printspoofer (`execute_pe.py:251-290`).
- DeleteAfterFetch semantics observed in the code: `True` for per-task ephemeral stubs (donut loader shellcode), `False` for shared/cached binaries (interop dll, COFFLoader, mimikatz).

---

## 6. V4 PYTHON PATTERNS (mythic_container)

- Import style: `from mythic_container.MythicCommandBase import *` and `from mythic_container.MythicRPC import *`; all RPC via async `SendMythicRPC*` functions (`execute_assembly.py:4-6`).
- Command declaration: subclass `CommandBase` with class attrs `cmd`, `needs_admin`, `help_cmd`, `description`, `version`, `author`, `argument_class`, `attackmapping`, optional `attributes = CommandAttributes(supported_os=[SupportedOS.Windows], builtin=..., load_only=..., suggested_command=..., dependencies=[...], spawn_and_injectable=False, alias=True)` and `supported_ui_features` / `browser_script` (execute_coff.py:167-183, get_injection_techniques.py:23, register_assembly.py:10-13).
- Hook methods: `async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse` (mutate `taskData.args` via `add_arg`/`remove_arg`/`set_arg`/`get_arg`/`get_parameter_group_name`, set `response.DisplayParams`, `response.TaskStatus = MythicStatus.Processed`), and `async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse` (execute_assembly.py:150-228; inject.py:196-197).
- Parameter declaration: `CommandParameter(name=..., cli_name=..., display_name=..., type=ParameterType.<Type>, default_value=..., choices=[...], description=..., dynamic_query_function=self.get_files, typedarray_parse_function=self.get_arguments, parameter_group_info=[ParameterGroupInfo(required=..., group_name=..., ui_position=...)])` (execute_coff.py:20-110).
- `ParameterType.TypedArray` for COFF args (`choices=["int16","int32","string","wchar","base64"]`) with a custom `typedarray_parse_function` (`get_arguments`, PTRPCTypedArrayParseFunctionMessage → Response) that parses `type:value` strings into `[type, value]` pairs (execute_coff.py:84-139).
- Dynamic UI lists: `dynamic_query_function` returning `PTRPCDynamicQueryFunctionMessageResponse(Choices=[...])` (execute_assembly.py:64-85).
- Command auto-discovery: `APOLLO/mythic/__init__.py` globs `agent_functions/*.py` into `__all__` (no manual command registry).
- Subtask chaining: `SendMythicRPCTaskCreateSubtask(MythicRPCTaskCreateSubtaskMessage(TaskID, CommandName, Params=json.dumps({...}), SubtaskCallbackFunction="..."))` + `completion_functions = {"inject_callback": ..., "link_callback": ...}` class attr; callbacks re-parent subtask responses onto the parent task with `SendMythicRPCResponseSearch` → `SendMythicRPCResponseCreate` (inject.py:81-133).
- Task-status updates mid-tasking: `SendMythicRPCTaskUpdate(MythicRPCTaskUpdateMessage(TaskID, UpdateStatus="..."))` (execute_assembly.py:199-207).
- Files: `SendMythicRPCFileSearch(MythicRPCFileSearchMessage(CallbackID|TaskID, AgentFileID|Filename, LimitByCallback, MaxResults))` and `SendMythicRPCFileCreate(MythicRPCFileCreateMessage(TaskID, FileContents, Filename, DeleteAfterFetch, IsScreenshot, IsDownloadFromAgent, Comment))` (execute_assembly.py:160-221, execute_coff.py:189-210).
- Builder: `BuildParameter(...)` with `BuildParameterType`, `group_name`, `hide_conditions=[HideCondition(name=..., operand=HideConditionOperand..., value=...)]`, `BuildStep` list (builder.py:174-291).
- COFF arg packing (Mythic side, execute_coff.py:244-276): each arg is packed with `struct.pack` — `int16`→`<h`, `int32`→`<i`, `string`→`<L<len>s` with utf-8+NUL, `wchar`→utf-16_le+NUL, base64→b64decode+NUL-length; final buffer = `struct.pack("<L", total_size) + buffer`, then **hexlified to an ASCII string** and shipped as a plain String parameter `coff_arguments` (agent re-parses with the loader's `Unhexlify` export — execute_coff.cs:48-51).
  - Defect observed: execute_coff.py uses `base64.b64decode` (execute_coff.py:272) but **never imports `base64`** (imports are binascii/struct/mythic_container/platform/os.path/shutil, execute_coff.py:1-7) → `NameError` on any base64-typed BOF argument unless the container injects it. Treat as latent upstream bug, do not replicate.

---

## 7. EXECUTE_COFF (in-proc, for BOF/PE support reference)

- Mythic side: params `coff_name` (ChooseOne, `.o` filter), `bof_file` (File, group `New`), `function_name` (String, default `"go"`), `timeout` (Number, default 30 s), `coff_arguments` (TypedArray) (execute_coff.py:16-110). Tasking resolves `bof_id` (AgentFileId of the BOF) + `coff_id` (shared COFFLoader.dll AgentFileId from §5) (execute_coff.py:212-238).
- Agent side (`APOLLO/agent_code/Tasks/execute_coff.cs`): COFFLoader.dll is **reflectively loaded in-process** by `MemoryModule` — a hand-rolled reflective DLL mapper (VirtualAlloc, section copy, ProcessImports via LoadLibrary, relocations, DllEntry invoked) (execute_coff.cs:64-967). Delegates pulled from it: `RunCOFF(functionname, coff_data, filesize, argumentdata, argumentSize)`, `Unhexlify(value, outlen)`, `BeaconGetOutputData(outsize)` (beacon-compat exports; the loader source is `APOLLO/agent_code/COFFLoader/COFFLoader.c` + `beacon_compatibility.c`) (execute_coff.cs:48-54, 969-988).
- Execution runs on a background thread under the agent's **impersonation identity** (`ImpersonationScope.Run`) with a `timeout * 1000` ms `AutoResetEvent` wait; on timeout the thread is `Abort()`ed (execute_coff.cs:1005-1099, 1158-1166). Output retrieved via `BeaconGetOutputData` and returned as UTF-8 (execute_coff.cs:1041-1073). `RunCOFF` returning non-zero → error status (execute_coff.cs:1210-1216).
- Tasking attributes: `spawn_and_injectable=False`, `attackmapping=["T1559"]` (execute_coff.py:176-183).

---

## 8. Summary contract table (agent-side tasking structs)

| Command | Agent struct fields (`[DataMember]`) | Source |
|---|---|---|
| execute_assembly | pipe_name, assembly_name, assembly_id, assembly_arguments, loader_stub_id | Tasks/execute_assembly.cs:47-59 |
| inline_assembly | assembly_name, assembly_arguments, assembly_id, interop_id | Tasks/inline_assembly.cs:31-41 |
| execute_pe | pipe_name, pe_name, commandline, loader_stub_id, pe_id | Tasks/execute_pe.cs:35-47 |
| execute_coff | coff_name, function_name, timeout, coff_arguments(hex string), bof_id, coff_id, (CoffLoaderId) | Tasks/execute_coff.cs:31-46, 1094 |
| shinject | pid, shellcode-file-id | Tasks/shinject.cs:20-26 |
| register_file | file_id, file_name | Tasks/register_file.cs:20-26 |
| set_injection_technique | raw `_data.Parameters` string | Tasks/set_injection_technique.cs:25 |
| spawnto_x64/x86 | application, arguments | Tasks/spawnto_x64.cs:19-26 |

## 9. Key UNKNOWNs / open items

- Donut python `donut.create(file, params)` bypass/behavior defaults beyond the two kwargs: UNKNOWN (execute_assembly.py:208-210).
- Whether ExecutePE's stub can actually execute a PE32 binary (parser handles it; only-x64 guard at stub level): UNKNOWN.
- `ExecutePE.Standalone` project contents: not reviewed, UNKNOWN.
- `execute_pe.py:317` `taskData.args.remove_arg("arguments")` — arg name is `pe_arguments`, so this targets a nonexistent arg; observed as-is, behavior UNKNOWN (likely exception-free no-op or silent error swallowed upstream).
- Apollo agent executes only commands compiled in via `#define` per command (`#define COMMAND_NAME_UPPER` / per-command `#if` gating at top of every Tasks/*.cs file) — per-command load mechanism (`load` task + Tasks.csproj include files) not reviewed in depth: partial.
