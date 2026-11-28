+++
title = "Forge Command Augmentation"
chapter = true
weight = 30
+++

## Summary

[Forge](https://github.com/MythicAgents/forge) is a Mythic "command augmentation" payload type. It doesn't build or deploy — it provides **alias commands** (`forge_bof_*` from Sliver's [Armory](https://github.com/sliverarmory/armory), `forge_net_*` from Flangvik's [SharpCollection](https://github.com/Flangvik/SharpCollection)) that download the tooling server-side and then hand execution to a *supporting agent's* real BOF / assembly commands. EmeraldStrike is a supported agent.

## Command Mapping

Forge routes aliases through the entry in forge's `Payload_Type/forge/payload_type_support.json`:

| Forge field | EmeraldStrike value | Notes |
|-------------|--------------------|-------|
| `bof_command` | `inline_execute` | `forge_bof_*` aliases re-task as EmeraldStrike `inline_execute` |
| `bof_file_parameter_name` | `bof_file` | forge fills it with the downloaded BOF's `AgentFileId` |
| `bof_argument_array_parameter_name` | `coff_arguments` | `TypedArray` of `[type, value]` pairs (`int`, `short`, `string`, `wstring`, `base64`) |
| `bof_entrypoint_parameter_name` | `bof_entrypoint` | only `go` is supported (see [Entrypoint limitation](#entrypoint-limitation)) |
| `inline_assembly_command` | `""` | not used — see below |
| `execute_assembly_command` | `execute_assembly` | `forge_net_*` aliases re-task as EmeraldStrike `execute_assembly` |
| `execute_assembly_file_parameter_name` | `assembly_file` | |
| `execute_assembly_argument_parameter_name` | `arguments` | |
| `assembly_default_execution_method` | `execute_assembly` | |

### How BOF arguments are folded

`inline_execute` natively takes space-separated `bof_arguments` plus a `zZisb` `argument_types` format string, which the container packs into a CS-`bof_pack`-compatible blob (`z`/`Z`/`b` = 4-byte length + bytes, `i` = 4-byte LE int, `s` = 2-byte LE short) sent as the `bof_args` wire field.

Forge instead supplies typed arguments in the `coff_arguments` `TypedArray`. The EmeraldStrike container **folds these container-side into the exact same packed blob**: each `[type, value]` entry maps to its `zZisb` char and the existing packing code produces the bytes. The agent wire schema (`[fork_and_run_int, bof_data, bof_args]`) is unchanged — the agent never knows forge was involved. If both `bof_arguments` and `coff_arguments` are supplied, `coff_arguments` takes precedence.

### Assemblies

`forge_net_*` aliases re-task as `execute_assembly` with `assembly_file` (uploading the SharpCollection `.exe` if Mythic hasn't seen it yet). EmeraldStrike's `execute_assembly` runs **inline by default** (`fork_and_run` unchecked), which is why the `inline_assembly_command` entry is empty: there is no separate inline command — the `execution` option in the forge modal should be left at its default (`execute_assembly`); picking `inline_assembly` errors with *"Current payload type doesn't have a supporting execution mechanism for that option"*. Use `execute_assembly`'s `fork_and_run` to choose inline vs fork-and-run on the EmeraldStrike side.

## Enabling on a Live Mythic

Two options (once per Mythic instance):

1. **`forge_support` command** — from *any* callback, task `forge_support` with `payload_type=emeraldstrike` and the mapping values from the table above (`bof_command=inline_execute`, `bof_file_parameter_name=bof_file`, `bof_argument_array_parameter_name=coff_arguments`, `bof_entrypoint_parameter_name=bof_entrypoint`, empty `inline_assembly_*`, `execute_assembly_command=execute_assembly`, `execute_assembly_file_parameter_name=assembly_file`, `execute_assembly_argument_parameter_name=arguments`, `assembly_default_execution_method=execute_assembly`). This adds/updates the entry in `payload_type_support.json` on disk at runtime.
2. **Edit the file directly** — add the same entry to `Payload_Type/forge/payload_type_support.json` in the forge container and restart the container (`sudo ./mythic-cli restart forge` or `docker restart mythic_forge`).

The EmeraldStrike repo already carries the required `inline_execute` support (`coff_arguments` + `bof_entrypoint` parameters), so no agent-side changes are needed.

## The `forge_register` Workflow

1. Register the tooling you want, e.g. `forge_register -collectionName SharpCollection -commandName Rubeus` (or an Armory BOF such as `forge_register -collectionName SliverArmory -commandName adcs_bof`). This creates the `forge_net_Rubeus` / `forge_bof_adcs_bof` alias commands, downloading binaries on first use.
2. Task the alias from any EmeraldStrike callback: `forge_net_Rubeus -args "kerberoast /format:hashcat"`.
3. forge downloads/registers the binary in Mythic, then re-tasks it as EmeraldStrike's `execute_assembly` (with `assembly_file` + `arguments`) or `inline_execute` (with `bof_file` + `coff_arguments` + `bof_entrypoint`). The task shows up as the aliased EmeraldStrike command with forge's stdout prepended.

## API Gotcha

When tasking a forge alias through the GraphQL API (`createTask` mutation), include `"payload_type": "forge"` in the tasking input:

```graphql
mutation createTask {
  createTask(input: {
    callback_id: "..."
    command: "forge_net_Rubeus"
    payload_type: "forge"
    params: "{\"args\": \"kerberoast\"}"
  }) {
    id
    status
  }
}
```

Without `payload_type: "forge"`, Mythic resolves the command name only against the callback's own payload type (emeraldstrike), doesn't find `forge_net_Rubeus`, and the task fails with an unknown-command error.

## Entrypoint Limitation

EmeraldStrike's COFF loader resolves the entry **hardcoded**: it only looks for the `go` symbol (or its `_go` alias) — see `agent_code/src/coff_loader.cc` and `agent_code/src/evasion/bof_bootstrap.cc`. There is no wire field for a configurable entrypoint, so forge's `bof_entrypoint` parameter is accepted but **only `"go"` is supported**: tasking any other entrypoint fails task creation with a loud error (`Unsupported BOF entrypoint '...'`) instead of silently executing the wrong symbol. All Sliver Armory BOFs use `go`, so this only matters for custom BOFs built with a differently-named entry function — recompile them with a `go` entry.
