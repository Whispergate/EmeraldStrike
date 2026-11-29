# EmeraldStrike v2 — FROZEN WIRE CONTRACT

Source of truth: `Payload_Type/emeraldstrike/translator/translator.py` (585 lines, verbatim extraction below).
All `translator.py:NN` citations refer to that file. Citations of the form
`git:4960140^:<path>:NN` refer to files deleted in commit `4960140` ("Delete agent_code:
rebuild the implant from scratch (v2)") and recovered read-only from git history; they are
the v1 agent-side ground truth for framing/crypto/delegate behavior. Anything not
verifiable in either place is marked **UNKNOWN**.

---

## 1. `_CMD_SCHEMAS` — COMPLETE, VERBATIM (translator.py:134–196)

Parameter schemas: ordered list of `(param_name, pack_type)`.
`"int32"` = 4-byte big-endian int; `"string"` = BE u32 length-prefixed UTF-8;
`"b64"` = base64-decoded raw bytes, BE u32 length-prefixed (translator.py:132–133).

```python
_CMD_SCHEMAS = {
    "shell":           [("command", "string")],
    "ls":              [("path", "string")],
    "cd":              [("path", "string")],
    "cat":             [("path", "string")],
    "upload":          [("remote_path", "string"), ("file_data", "b64")],
    "download":        [("path", "string")],
    "sleep":           [("interval", "int32"), ("jitter", "int32")],
    "kill":            [("pid", "int32")],
    "cp":              [("source", "string"), ("destination", "string")],
    "mv":              [("source", "string"), ("destination", "string")],
    "rm":              [("path", "string")],
    "mkdir":           [("path", "string")],
    "inject":          [("pid", "int32"), ("shellcode_data", "b64")],
    "inline_execute":  [("fork_and_run_int", "int32"), ("bof_data", "b64"), ("bof_args", "b64")],
    "config":          [("action", "string"), ("key", "string"), ("value", "int32")],
    "spawnto_x64":     [("application", "string"), ("arguments", "string")],
    "spawnto_x86":     [("application", "string"), ("arguments", "string")],
    "spawn":           [("pid", "int32"), ("shellcode_data", "b64")],
    "argue":             [("action", "string"), ("fake_args", "string")],
    "execute_assembly":  [("fork_and_run_int", "int32"), ("assembly_data", "b64"), ("arguments", "string")],
    "powerpick":         [("runner_data", "b64"), ("script", "string")],
    "exit":              [("method_int", "int32")],
    "run":               [("executable", "string"), ("arguments", "string")],
    "execute":           [("executable", "string"), ("arguments", "string")],
    "ppid":              [("pid", "int32")],
    "steal_token":       [("pid", "int32")],
    "make_token":        [("domain", "string"), ("username", "string"), ("password", "string")],
    "blockdlls":         [("action", "string")],
    "find":             [("dir", "string"), ("pattern", "string")],
    "grep":             [("dir", "string"), ("term", "string"), ("ext", "string")],
    "tree":             [("dir", "string"), ("depth", "string")],
    "stat":             [("path", "string")],
    "timestomp":        [("source", "string"), ("dest", "string")],
    "wget":             [("url", "string"), ("path", "string")],
    "psgrep":           [("term", "string")],
    "procinfo":         [("pid", "string")],
    "portscan":         [("host", "string"), ("ports", "string")],
    "curl":             [("url", "string"), ("method", "string"), ("body", "string")],
    "env":              [],
    "drivers":          [],
    "services":         [],
    "software":         [],
    "netstat":          [],
    "arp":              [],
    "route":            [],
    "localgroup":       [],
    "share":            [],
    "domaininfo":       [],
    "uac":              [],
    "defender":         [],
    "windowlist":       [],
    "uptime":           [],
    "quser":            [],
    "clipboard":        [],
    "ping":             [("host", "string"), ("count", "string")],
    "dns":              [("host", "string")],
    "tasks":            [],
    "argue":             [("action", "string"), ("fake_args", "string")],
    "token_store":       [("action", "string"), ("id", "int32")],
    "socks":             [("action", "string")],
    "rportfwd":          [("action", "string"), ("bind_port", "int32")],
}
```

Frozen facts:
- **60 distinct command keys**; `"argue"` appears **twice** in the literal (translator.py:153 and :192) with
  identical tuples — harmless in a Python dict (second wins) but a lint wart to remove in v2.
- Every schema key has a matching `agent_functions/<cmd>.py` (verified by name set diff; 0 orphans).
- Missing values: `int32` → 0, everything else → empty string (translator.py:305–310).
- Commands **without** a schema fall through to the fallback packer (translator.py:319–323):
  *every param value packed as a BE u32 length-prefixed string, in dict order.* Commands with
  args that rely on this fragile fallback (verified): `dcomexec`, `jobkill`, `link`, `psexec`,
  `psexec_psh`, `runu`, `spawnas`, `unlink`, `winrm`, `wmiexec` (plus `powershell_import`,
  `register_bof`, `register_assembly`, which complete container-side and never hit the wire —
  `powershell_import.py:111–112`, `register_bof.py:94–95`, `register_assembly.py:94–95` set
  `Completed = True` / `TaskStatus = "success"`). **v2 must either add explicit schemas for the
  ten wire-bound ones or drop them from the command set.**

## 2. TLV format

### 2.1 Type constants (translator.py:11–32)

| Constant | Value | Used in translator |
|---|---|---|
| TLV_TYPE_UUID | 0x01 | checkin (in/out), agent id echo |
| TLV_TYPE_TASKID | 0x02 | task ids (in/out), get_tasking id |
| TLV_TYPE_COMMAND | 0x03 | command name string (in/out) |
| TLV_TYPE_DATA | 0x04 | packed params (out); JSON-or-b64 payload (in) |
| TLV_TYPE_STATUS | 0x05 | defined; **never packed/unpacked** in translator.py |
| TLV_TYPE_OUTPUT | 0x06 | agent output (in) — munging in §3 |
| TLV_TYPE_ERROR | 0x07 | agent error (in) → `status:"error"` |
| TLV_TYPE_FILEID | 0x08 | defined; **never packed/unpacked** (downloads ride ESDL: inside OUTPUT) |
| TLV_TYPE_FILEDATA | 0x09 | defined; **never packed/unpacked** (uploads ride the `upload` `file_data` b64 param) |
| TLV_TYPE_HOST | 0x10 | checkin hostname |
| TLV_TYPE_USER | 0x11 | checkin username |
| TLV_TYPE_PID | 0x12 | checkin pid — 4-byte BE (`>I`, translator.py:438–440) |
| TLV_TYPE_IPS | 0x13 | checkin IPs, `;`-separated string (translator.py:441–443) |
| TLV_TYPE_ARCH | 0x14 | checkin architecture |
| TLV_TYPE_DOMAIN | 0x15 | checkin domain |
| TLV_TYPE_INTEGRITY | 0x16 | checkin integrity level — 4-byte BE (translator.py:454–457) |
| TLV_TYPE_EXT_IP | 0x17 | checkin external ip |
| TLV_TYPE_PROCNAME | 0x18 | checkin process name |
| TLV_TYPE_OS_INFO | 0x19 | checkin os (absent → hardcoded `"Windows"`, translator.py:450–451) |
| TLV_TYPE_DELEGATES | 0x1B | defined only — **dropped by the v1 translator** (see §2.5) |
| TLV_TYPE_SOCKS | 0x20 | SOCKS5 data, both directions |
| TLV_TYPE_RPFWD | 0x21 | reverse port forward data, both directions |

### 2.2 TLV wire layout (translator.py:98–115)

```
[type: 1 byte][length: 4 bytes, BIG-ENDIAN][data: length bytes]
```
- `_pack_tlv`: `struct.pack(">BI", tlv_type, len(data)) + data`; strings UTF-8 encoded (translator.py:98–101).
- `_unpack_tlvs`: walks `pos + 5 <= len(buf)`, **last TLV of a type wins** (dict), breaks silently on
  truncation (translator.py:104–115). One TLV of each type per message is the effective contract.
- Identical layout agent-side: `tlv_pack`/`tlv_find` in `git:4960140^:.../src/main.cc:896–922`
  (`tlv_size = 5 + data_len`, BE length).

### 2.3 Inner parameter packing (TLV_TYPE_DATA payload, translator.py:118–129, 296–323)

- `int32` → `struct.pack(">I", int(val))` (4-byte BE).
- `string` → `struct.pack(">I", len(data)) + utf8` (BE u32 length prefix).
- `b64` → base64-decode, then `struct.pack(">I", len(raw)) + raw`.
- Order and presence are fixed by the schema tuple list; missing → zero/empty as above.

### 2.4 Framing and the get_tasking / post_response envelope

**HTTP (primary) — Mythic-side framing, agent-side UUID prefix:**
- The agent prefixes every outbound blob with the **raw 36-byte UUID string** before any TLVs
  (`wrap_with_uuid`, `git:4960140^:.../src/main.cc:929–942`). Mythic strips this prefix for routing
  and hands the remainder to the translation container — hence the translator's error string
  "empty message after UUID stripping" (translator.py:419). The standard `http` C2 profile then
  base64s / encrypts the (UUID + TLV) blob on the wire; the v1 agent saw
  `base64(UUID + encrypt(TLV))` checkin responses
  (`git:4960140^:.../src/commands/cmd_link.cc:180` comment). C2 profiles in use:
  `["http", "smb", "azure_blob"]` (builder.py:53).
- **SMB P2P pipe framing: 4-byte BIG-ENDIAN length prefix + payload**, written as one
  `WriteFile` (`git:4960140^:.../src/transport/smb.cc:10, 157–181`; `smb_recv_frame` at :186).
  Delegate relay frames carry a `DELEGATE_RELAY_MAGIC 0xFF` prefix byte (smb.cc:23, :336).

**Mythic → agent (`translate_to_c2_format`, translator.py:339–406):** TLV stream (no length framing —
length is the enclosing C2 message):
- `action == "get_tasking"`: per task — `COMMAND`(cmd name) + `TASKID`(task id) + `DATA`(packed params)
  (translator.py:360–374); plus `TLV_SOCKS` (translator.py:376–381) and `TLV_RPFWD`
  (translator.py:383–388) when Mythic has queued proxy/forward data.
- `action == "checkin"`: `TASKID`(session id) + `COMMAND`("checkin") (translator.py:390–393).
- `action == "post_response"`: `COMMAND`("post_response") only (translator.py:394–395).
- Mythic's file-registration reply to an agent post_response (`{"responses":[{task_id, file_id}]}`,
  no action key) is consumed **container-side** and answered with an empty message
  (translator.py:348–356).

**Agent → Mythic (`translate_from_c2_format`, translator.py:408–585):** JSON is tried first and
passed through verbatim if it parses (translator.py:422–426); otherwise TLVs:
- Checkin: `UUID` + `HOST` ⇒ `{"action":"checkin", uuid, host, [user, pid, ips, domain,
  architecture, os, process_name, integrity_level, external_ip]}` (translator.py:431–463).
- `COMMAND`("get_tasking") ⇒ `{"action":"get_tasking","tasking_size":10}` — the agent asks for up to
  10 tasks per round-trip; comment notes `-1` would return the whole queue (translator.py:471–476).
- `TASKID` ⇒ top-level `id`; `DATA` ⇒ JSON if parseable else base64 (translator.py:490–497).
- `OUTPUT` / `ERROR` munging: §3.
- `action == "post_response"` with a `TASKID` is reshaped into a Mythic `responses` array entry:
  `{task_id, [user_output], [download], [status], completed: true}`; screenshots get
  `process_response: "screenshot"` routing (translator.py:548–578).

### 2.5 Delegate protocol (P2P link) — action bytes

Agent-side constants (`git:4960140^:.../src/main.cc:53–56`, comment "must match translator.py"):

```
ACTION_LINK_ADD    = 0x05
ACTION_LINK_MSG    = 0x06
ACTION_LINK_REMOVE = 0x07
DELEGATE_RELAY_MAGIC = 0xFF   (SMB pipe relay-frame prefix, main.cc:58 / smb.cc:23)
```

- The agent queues `LINK_ADD/MSG/REMOVE` binary blobs and drains them **piggybacked on the regular
  get_tasking TLV stream as one `TLV_DELEGATES` (0x1B) payload**
  (`git:4960140^:.../src/main.cc:1100–1170`, `tlv_pack(buf+pos, TLV_DELEGATES, del_buf, del_total)`).
- `LINK_ADD` blob layout (all multi-byte ints BE; length prefixes BE u32)
  (`git:4960140^:.../src/commands/cmd_link.cc:184–215`):
  `action(1)=0x05 | c2_type(1)=0x00(smb) | link_id(4, BE slot index) | peer_uuid(len-prefixed string)
   | checkin_blob(len-prefixed bytes = the peer's raw base64(UUID+encrypt(TLV)) checkin string)`.
- **GAP (frozen as-is):** translator.py defines `TLV_TYPE_DELEGATES = 0x1B` (translator.py:30) but
  never packs or unpacks it — the v1 translator silently drops delegate data in both directions.
  P2P edge creation therefore never reached Mythic through this translator. v2 must either
  implement `TLV_DELEGATES` handling or formally remove the delegate protocol from the contract.
  Whether the `http`/`smb` C2 profiles handled 0x1B independently: **UNKNOWN** (C2 profile code is
  not in this repo; `C2_Profiles/` is empty).

### 2.6 SOCKS / RPFWD sub-format (translator.py:199–293)

Both use the same wire format, count-prefixed:

```
[count: u32 BE]
  repeated: [server_id: u32 BE][exit: 1 byte (0/1)][data_len: u32 BE][data]
```
- Mythic → agent: `_pack_socks_entries` / `_pack_rpfwd_entries`; data is base64-decoded before packing
  (translator.py:199–215, 248–263).
- Agent → Mythic: `_unpack_socks_entries` / `_unpack_rpfwd_entries`; data re-encoded as base64 string
  in the JSON list handed to Mythic (translator.py:218–245, 266–293).
- Truncated buffers break out silently (bounded loop, translator.py:227–239).

## 3. Response munging rules (`translate_from_c2_format`, agent → Mythic)

Applied to `TLV_TYPE_OUTPUT` (translator.py:499–542), in order:

1. **`ESPNG:`** (exact magic bytes `45 53 50 4E 47 3A`, translator.py:501–505):
   `out[6:]` is raw PNG. → `msg["screenshot_png"]` (b64) + `user_output =
   "Screenshot captured (N bytes)"`. In the post_response reshape this becomes a single-chunk
   Mythic download: `{total_chunks:1, chunk_num:1, chunk_data, full_path:"screenshot.png",
   is_screenshot:True}` plus `process_response:"screenshot"` so `screenshot.py` resolves the
   Mythic-registered file_id for the browser script (translator.py:553–564).
2. **`ESDL:`** (magic bytes `45 53 44 4C 3A`, translator.py:506–523): download blob —
   `magic(5) | name_len: u32 BE | filename (UTF-8) | fsize: u32 BE | file contents`.
   On size mismatch (`len(data) != fsize`) it logs and falls back to raw text output
   (translator.py:514–523). Becomes `{total_chunks:1, chunk_num:1, chunk_data, full_path:filename}`
   (translator.py:565–572).
3. **ps listing detection** (`_looks_like_ps_listing`, translator.py:86–95): if ≥2 non-empty lines
   each match `pid\tppid\t[user\t]name` with numeric pid/ppid, the output is converted to a JSON
   array `[{"process_id", "parent_process_id", "user", "name"}]` for the `ps` browser script
   (same shape Starburst's translator emits) — translator.py:524–540. Fields past index 2 are
   re-joined with tabs into `name` (translator.py:535).
4. Otherwise: raw UTF-8 (errors replaced) as `user_output` (translator.py:542).
5. `TLV_TYPE_ERROR` overrides: `user_output` = error text, `status = "error"` (translator.py:544–546).

Side channel (not TLV): the translator stashes `task_id → file_id` mappings (from get_tasking
responses and Mythic's file-registration replies) into `/Mythic/file_id_map.json`
(translator.py:37, 40–72), bounded to the 100 most recent entries at 200 (translator.py:66–68).
`screenshot.py` process_response polls this file up to 10×1 s to emit `{"file_id": ...}` for the
browser script (`screenshot.py:41–65`).

## 4. EKE / staging — NOT IMPLEMENTED; mythic_encrypts envelope

- **No EKE, no staging keys, no key negotiation.** `generate_keys` returns empty keys
  (`response.DecryptionKey = b""; response.EncryptionKey = b""`, translator.py:331–337). The
  translation container is crypto-blind by design.
- `mythic_encrypts = True` on the PayloadType (builder.py:54) ⇒ **Mythic server-side encryption**
  of the translated bytes with the AESPSK. The envelope the v1 agent expected/produced
  (`git:4960140^:.../src/crypto.cc:175–208`):
  `IV(16) | AES-256-CBC(plaintext) | HMAC-SHA256(32)` where the HMAC key is the AES key and the
  MAC is computed over `IV || ciphertext`.
- The AES key is stamped at build time from the C2 profile's `AESPSK` parameter
  (base64 `enc_key`, truncated/zero-padded to 32 bytes; builder.py:646–654), and the raw 36-char
  UUID prefix rides **outside** the encryption for routing (§2.4).
- Screenshot file-id "retry budget": the only retry loop in the Python layer is
  `screenshot.py:50–60` (10 iterations × 1 s poll of the file_id map). There is no EKE retry
  budget anywhere in translator.py — anything claiming otherwise is **UNKNOWN/unimplemented**.

## 5. Per-command packing notes (non-obvious semantics)

Read from `agent_functions/*.py`; the translator schema is authoritative for wire order.

| Command | Wire params | Notes / container-side transforms |
|---|---|---|
| `shell` | `command:string` | passed to `cmd.exe /c` (shell.py:8–12, :26). Param has no `parameter_group_info` (shell.py:8–12). |
| `upload` | `remote_path`, `file_data:b64` | `file_data` synthesized container-side from the Mythic `file` param via FileGetContent (upload.py:51–58). |
| `download` | `path` | reply rides `ESDL:` magic in OUTPUT (§3.2), NOT TLV_FILEID/FILEDATA. |
| `sleep` | `interval:int32`, `jitter:int32` | seconds / percent (sleep.py:9–21). |
| `exit` | `method_int:int32` | container maps `method` ChooseOne "thread"/"process" → **string** `"0"`/`"1"` via `add_arg(..., type=ParameterType.String)` (exit.py:41); translator `_pack_params` int32-casts it (`_pack_int32`, translator.py:311–312). Semantics: thread = ExitThread (host process survives), process = ExitProcess (exit.py:13, :28). |
| `config` | `action:string`, `key:string`, `value:int32` | action ∈ {get,set}; keys sleep/jitter/killdate; CLI parse `config set <key> <int>` (config.py:11–12, :36–42). `value` is Number in UI but int32 on wire. |
| `spawnto_x64` / `spawnto_x86` | `application:string`, `arguments:string` | default `C:\Windows\System32\rundll32.exe` (spawnto_x64.py:13); `application` param has no group info (spawnto_x64.py:8–14). |
| `spawn` | `pid:int32`, `shellcode_data:b64` | template payload fetched container-side; PE (MZ) templates rejected ("Rebuild with output_type=bin") (spawn.py:105–109); `shellcode_data` b64 added at spawn.py:114–118; pid 0 = spawn spawnto (spawn.py:32–33). |
| `inject` | `pid:int32`, `shellcode_data:b64` | `shellcode_file` File param → b64 `shellcode_data` (inject.py:53–58). |
| `inline_execute` | `fork_and_run_int:int32`, `bof_data:b64`, `bof_args:b64` | `bof_args` is the CS `bof_pack` blob **packed LITTLE-ENDIAN** today (inline_execute.py:47–89: `struct.pack("<I"/"<H", ...)`) — v2 adopts CS big-endian BOF args, so this is a **P3 repack item**. Entry symbol is hardcoded `go`/`_go` loader-side; non-"go" entrypoints fail loudly (inline_execute.py:300–308). COFF machine magic validated before tasking (inline_execute.py:274–288). |
| `execute_assembly` | `fork_and_run_int:int32`, `assembly_data:b64`, `arguments:string` | fork bool → int container-side (execute_assembly.py:175–180); assembly fetched by broad FileSearch + exact-name match + recency (execute_assembly.py:126, :152, :158). |
| `powerpick` | `runner_data:b64`, `script:string` | `runner_data` is a freshly compiled randomized PSRunner (or static fallback) (powerpick.py:323–334); imported `psimport_active.ps1` prepended (powerpick.py:325–328). |
| `argue` | `action:string`, `fake_args:string` | action ∈ {set,clear} (argue.py:12); `action` param lacks group info (argue.py:9–15). |
| `blockdlls` | `action:string` | "start"/"stop" (blockdlls.py:11). |
| `token_store` | `action:string`, `id:int32` | list/use/remove, 8 slots 0–7 (token_store.py:11–20). |
| `socks` | `action:string` | start/stop; the Mythic-side `port` param is NOT on the wire schema (socks.py:9–21 vs translator.py:194) — Mythic opens the listener; agent only toggles relay. |
| `rportfwd` | `action:string`, `bind_port:int32` | forward_host/forward_port exist in UI (rportfwd.py:22–33) but are NOT in the wire schema (translator.py:195) — **dropped** on the wire in v1; agent presumably only gets bind_port. UNKNOWN whether intentional. |
| `env`, `arp`, `clipboard`, `dns`, `domaininfo`, `localgroup`, `psgrep`, `route`, `services`, `uptime`, `windowlist` | `[]` (empty) | BOF-replaced commands: container redirects to `inline_execute` at tasking time via `bof_tasking` (bof_utils.py:17–65); their own schema rows are empty so nothing double-packs. The redirect set matches builder.py's `_BOF_REPLACED` exactly (builder.py:406–411). `dns`/`domaininfo`/`psgrep` pass `coff_arguments` (dns.py:44–45, domaininfo.py:31–32, psgrep.py:42–45) — packed little-endian in bof_utils.py:44–52 (**P3 repack**). |
| `ping` | `host:string`, `count:string` | count is a STRING on the wire (translator.py:189) despite being a number-ish UI arg (ping.py). |
| `tree` | `dir:string`, `depth:string` | depth is a string, not int32 (translator.py:165). |
| `find`/`grep`/`procinfo`/`portscan`/`curl`/`wget`/`timestomp`/`stat`/`cp`/`mv` | per schema | plain string fields; no container-side transforms (see respective files). |
| `link` / `unlink` / lateral set (`dcomexec`, `winrm`, `wmiexec`, `psexec`, `psexec_psh`, `runu`, `spawnas`, `jobkill`) | **NO SCHEMA** | fallback packer: all param values as BE-length-prefixed strings in dict order (translator.py:319–323). `link` packs `str(connection_info-dict)` — the link.py comment says "the translator … extracts host + pipename from the nested c2_profile parameters" (link.py:48–49) but **no such extraction exists in translator.py** — gap. `psexec` adds `file_data` b64 + `delete_after` int container-side (psexec.py:76–89), all flattened to strings by the fallback. Fragile: order depends on the JSON key order Mythic sends. |

**Builder-relevant constants frozen here:** UDRL kit link egg `AB CD EF AB CD EF` page-aligned
(builder.py:1214); RDI blob = `bootstrap || descriptor(16) || XOR(dll)` with
`RDI_DESCRIPTOR_SIZE = 16`, magic `0x53524449` ("IDRS"), version 1 (builder.py:595–599; esbuild.py
recovered from `git:4960140^:.../agent_code/esbuild.py:36–42`).
