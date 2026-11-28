# Workstream D — Forge Compatibility + Operator-Reported Bug Fixes

Repo: D:\CyberSecurity\SharedDisk\MALDEV\Mythic Development\Agents\EmeraldStrike
Branch: rdll-rearchitecture. Work in the tree; commit nothing (parent commits).
Second repo you edit: D:\CyberSecurity\SharedDisk\MALDEV\Mythic Development\
Utilities\forge (MythicAgents/forge command-augmentation container clone) —
payload_type_support.json only.

## File ownership (ONLY these)

- `agent_functions/execute_assembly.py`
- `agent_functions/inline_execute.py`
- `agent_code/src/commands/cmd_shell.cc`
- `agent_code/src/commands/cmd_sleep.cc`
- `documentation-payload/emeraldstrike/forge.md` (new)
- `Utilities/forge/payload_type_support.json` (other repo)

READ anything you need; MODIFY nothing else. builder.py, tests/, main.cc,
common.h, Makefile, src/loader/, templates/, esbuild.py, build.py,
translator.py are owned by sibling workstreams — do not touch.

## Task 1 — execute_assembly registered-assembly fix (user-reported)

Symptom: executing a previously-registered assembly errors out
intermittently. Root cause (verified in code): `create_go_tasking` Default
branch calls

```python
SendMythicRPCFileSearch(MythicRPCFileSearchMessage(
    TaskID=taskData.Task.ID, Filename=assembly_name,
    LimitByCallback=False, MaxResults=1))
```

Mythic's FileSearch is known-unreliable here: the TaskID filter is ignored,
Filename is stored as bytea so exact matching flakes, and MaxResults=1 then
returns an arbitrary file (possibly another callback's BOF/screenshot/schema
JSON) or nothing. `inline_execute.py` already shipped the proven fix in v4:
one broad FileSearch + client-side EXACT filename matching.

Fix both branches of create_go_tasking (Default and New) by mirroring
inline_execute.py's pattern:
- One broad `SendMythicRPCFileSearch(Filename="", LimitByCallback=False)`
  (NO TaskID filter, NO MaxResults).
- Client-side: decode/normalize filenames and compare EXACTLY against the
  requested `assembly_name`.
- Among exact matches pick the highest AgentFileId (most recent upload).
- Keep: register-after-upload behavior for the New group (add_arg
  assembly_name, remove_arg assembly_file), the `assembly_data` /
  `fork_and_run_int` arg injection, DisplayParams formatting, error strings'
  style.
- Error messages must name the file that was looked for.

## Task 2 — Forge command-augmentation compatibility

Forge (github.com/MythicAgents/forge) provides `forge_bof_*` / `forge_net_*`
alias commands (Sliver Armory BOFs, Flangvik SharpCollection assemblies) that
route to a supporting agent's real commands via `payload_type_support.json`:

```json
{
  "agent": "apollo",
  "bof_command": "execute_coff",
  "bof_file_parameter_name": "bof_file",
  "bof_argument_array_parameter_name": "coff_arguments",
  "bof_entrypoint_parameter_name": "function_name",
  "inline_assembly_command": "inline_assembly",
  "inline_assembly_file_parameter_name": "assembly_file",
  "inline_assembly_argument_parameter_name": "assembly_arguments",
  "execute_assembly_command": "execute_assembly",
  "execute_assembly_file_parameter_name": "assembly_file",
  "execute_assembly_argument_parameter_name": "assembly_arguments",
  "assembly_default_execution_method": "inline_assembly"
}
```

Apollo reference for TypedArray handling:
`D:\...\Agents\Apollo\Payload_Type\apollo\apollo\agent_functions\execute_coff.py`.

EmeraldStrike's relevant commands today:
- `inline_execute` (BOF): params `bof_name` (ChooseOne), `bof_file` (File),
  `bof_arguments` (String, space-separated), `argument_types` (String,
  'zZisb' format), `fork_and_run` (Bool). Wire (translator
  `_CMD_SCHEMAS["inline_execute"]`): `fork_and_run_int int32, bof_data b64,
  bof_args b64` — bof_args is a packed blob built container-side.
- `execute_assembly`: params `assembly_name` (ChooseOne), `assembly_file`
  (File), `arguments` (String), `fork_and_run` (Bool). Wire:
  `fork_and_run_int, assembly_data, arguments`.

Your job:
a. Add two OPTIONAL params to `inline_execute.py`: `coff_arguments`
   (ParameterType.TypedArray, optional, both parameter groups) and
   `bof_entrypoint` (ParameterType.String, default "go", optional, both
   groups). Forge fills these.
b. In `create_go_tasking`, FOLD `coff_arguments` container-side into the
   existing `bof_args` packed blob: convert each TypedArray entry (int /
   short / string / wstring per its declared type) to the corresponding
   zZisb type char + value, byte-identical to what the existing
   bof_arguments+argument_types packing produces. READ the existing packing
   code in `inline_execute.py` (and `bof_cna.py` if it packs there) and the
   C++ parser (`cmd_inline_execute.cc`) and mirror the byte format exactly.
   If bof_arguments was also supplied, coff_arguments takes precedence. The
   agent wire protocol must NOT change — all folding is container-side.
c. Entrypoint: CHECK how the entry function name is chosen — grep
   `cmd_inline_execute.cc` and `coff_loader.cc` for the `"go"` literal and
   for how bof_args is parsed. If the agent hardcodes "go": in
   create_go_tasking return a clear tasking error when bof_entrypoint is
   provided and != "go" (loud failure, not silent wrong execution), and
   document the limitation. If the agent already supports a configurable
   entrypoint, wire it through properly instead.
d. Add the EmeraldStrike entry to
   `D:\CyberSecurity\SharedDisk\MALDEV\Mythic Development\Utilities\forge\
payload_type_support.json`, following the file's existing style (tabs), keeping
ALL existing entries intact:

```json
{
    "agent": "emeraldstrike",
    "bof_command": "inline_execute",
    "bof_file_parameter_name": "bof_file",
    "bof_argument_array_parameter_name": "coff_arguments",
    "bof_entrypoint_parameter_name": "bof_entrypoint",
    "inline_assembly_command": "",
    "inline_assembly_file_parameter_name": "",
    "inline_assembly_argument_parameter_name": "",
    "execute_assembly_command": "execute_assembly",
    "execute_assembly_file_parameter_name": "assembly_file",
    "execute_assembly_argument_parameter_name": "arguments",
    "assembly_default_execution_method": "execute_assembly"
}
```

(inline_assembly_* empty like the starburst entry — EmeraldStrike's
execute_assembly is inline-capable via fork_and_run=False.)

e. Write `documentation-payload/emeraldstrike/forge.md`: the mapping, how to
   enable on a live Mythic (the `forge_support` command on any callback, OR
   edit payload_type_support.json + restart the forge container), the
   `forge_register` workflow (register Rubeus/Seatbelt etc.), the API gotcha
   (include `payload_type: "forge"` in createTask mutations or Mythic only
   searches the callback's own payload type), and the entrypoint limitation
   if it applies.

## Task 3 — cmd_shell stale-tail bug (user-reported)

Symptom: after a few `shell` tasks in a row, random letters get appended to
the command (syntax errors); fresh callbacks are fine.

Root cause (verified in `cmd_shell.cc`):

```c
static char full_cmd[2048] = {0};   // zeroed ONCE
es_memcpy(full_cmd, _prefix, 11);
es_memcpy(full_cmd + 11, cmd, copylen);   // no terminator written
```

Every later shorter command leaves the previous command's tail in the
buffer; CreateProcessA reads through it.

Fix: immediately after the second `es_memcpy`, add
`full_cmd[11 + copylen] = 0;`. Change nothing else in the file. Keep the
static buffer (do not convert to heap — this file's static is the bug, not
statics per se; a sibling workstream owns allocator hygiene).

## Task 4 — sleep 0 0 agent death (user-reported)

Symptom: `sleep 0 0` makes the callback die/wedge forever in
"processing tasks" — the beacon loop hot-spins get_tasking with sleep_ms=0.

Root cause (verified in `cmd_sleep.cc`): `inst->Config.sleep_ms =
interval * 1000` with no floor.

Fix: clamp interval to a minimum of 1 second (0 or negative becomes 1),
keep existing jitter handling, and make the response message reflect the
CLAMPED value actually stored (operator sees `Sleep: 1s, 0%`, not `Sleep:
0s`). Do NOT touch the beacon loop in main.cc (sibling-owned).

## Verification before reporting done

1. Re-read every changed file top to bottom.
2. `grep -n "full_cmd\[11" agent_code/src/commands/cmd_shell.cc` — shows the
   terminator line.
3. `grep -n "coff_arguments\|bof_entrypoint" agent_functions/inline_execute.py`
   — params declared AND consumed in create_go_tasking.
4. JSON validity of payload_type_support.json (python -c json.load).
5. Report: per-file changes with rationale, entrypoint investigation result
   with evidence (hardcoded "go" or not), the TypedArray folding design and
   which byte format it mirrors, the JSON entry added, open questions. Do
   NOT claim container compilation — the parent gates that.
