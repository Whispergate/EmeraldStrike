# P1b Spec — SMB P2P + Injection Engine + shinject

Status: DISPATCHED. Prereq: P1a PASSED (mock gate, `shell whoami`
round-trip). Migrate is sequenced into P2 — migrate IS an RDLL stage-0
injection and depends on the bootstrap blob embed that P2 builds.

## Mission

SMB peer-to-peer with FULL delegate routing (the Starburst pattern,
end-to-end verified 2026-11-02 — see skill reference
`smb-p2p-delegate-flow.md`, THE blueprint), the injection engine
(Ear Bird APC default + CRT option), and the shinject command.
Gates: (1) compile gate; (2) two harness agents — one HTTP, one SMB —
linked over the pipe, with the mock creating the peer callback and a
task relayed parent→peer→mock and answered; (3) shinject of a probe
blob into a sacrificial process using both techniques.

## Frozen wire additions

- `shinject` (NEW): schema `[(pid, int32), (shellcode_data, b64),
  (technique, string)]` — technique "" = build default (apc). Agent
  parses IN ORDER; translator _CMD_SCHEMAS gains the explicit entry.
- `link` / `unlink`: leave the v1 fallback packing EXACTLY as-is for
  now (link.py uses ConnectionInfo, unlink.py LinkInfo — the
  translator extracts host/pipename; DO NOT change their wire). B2
  verifies the fallback order against link.py/unlink.py and documents
  it in the spec; explicit schemas are a P4 cleanup.
- Delegate bytes (from the Starburst reference, unchanged):
  LINK_ADD=0x05 / LINK_MSG=0x06 / LINK_REMOVE=0x07, carried in
  TLV_DELEGATES(0x1B) drained into get_tasking; relay frames carry
  DELEGATE_RELAY_MAGIC(0xFF) and encrypt with the link session key
  (= parent's payload AES key).

## Workstreams (parallel, disjoint files)

PARENT-PRE-EDITED (before dispatch): include/commands.h prototypes for
link/unlink/shinject; dispatch.cc registrations; templates/config.h.j2
INCLUDE_CMD_SHINJECT line.

- **B1 smb-transport** — owns `src/transport/smb.cc`,
  `include/transport_smb.h`. Port v1-reference/src/transport/smb.cc:
  structural split (client half ALWAYS compiled — any agent can link;
  server half gated SMB_TRANSPORT), 4-byte-BE-length + message-mode
  pipe framing, TLV = 1+4+data. Skill gotchas that are CONTRACT:
  single-instance server must poll PeekNamedPipe (~2s bounded) before
  giving up on empty pipes; FlushFileBuffers on the responder before
  DisconnectNamedPipe; ERROR_PIPE_BUSY(233) = wedged instance.
- **B2 p2p-delegates** — owns `src/commands/cmd_link.cc`,
  `cmd_unlink.cc`, `src/core/main.cc` (the P2P TODO(P1b) sections:
  LinkedPeers registry, LINK_ADD drain via TLV_DELEGATES, parent relay
  with uuid-adoption fallback, peer-side tasking processing),
  `translator/translator.py` (TLV_DELEGATES -> Mythic delegates JSON;
  Mythic tasking delegates -> TLV_DELEGATES with LINK_MSG blobs;
  peer-checkin response handling), `tests/mock_mythic_server.py`
  (accept TLV_DELEGATES on get_tasking: LINK_ADD registers a second
  callback keyed by the peer uuid (status shows peers); LINK_MSG
  tasks relay back through the parent's next get_tasking),
  `agent_functions/link.py` + `unlink.py` (verify v4-clean; patch
  only if broken). READ FIRST: skill references/smb-p2p-delegate-flow
  (the four bugs are hard requirements: no double encryption of the
  checkin blob, peer adopts the new callback uuid, parent uuid-
  adoption fallback). The v1 translator SILENTLY DROPPED
  TLV_DELEGATES — v2 implements it.
- **B3 injection+shinject** — owns `src/evasion/injection.h`,
  `injection_apc.cc`, `injection_crt.cc`, `src/commands/cmd_shinject.cc`,
  `agent_functions/shinject.py`. Port the v1 injection engine (apc =
  CFG-safe Early Bird: suspended thread with a CFG-valid ntdll start
  routine, QueueUserAPC the payload, resume; crt = CreateRemoteThread;
  see the skill's CFG pitfall — never pass a shellcode address as a
  remote thread start). cmd_shinject: parser_int32(pid) ->
  parser_bytes(shellcode) -> parser_string(technique); dispatch to the
  engine; report success/failure per technique. shinject.py: v4
  parameter_group_info, supported_os Windows, version 1, cmd
  "shinject", params pid(Number)/shellcode_data(File)/technique(
  ChooseOne ["","apc","crt"], default ""). NOTE: shellcode_data is a
  File-typed param in Mythic but the CONTAINER packs it b64 into the
  wire — follow how v1 inject.py handled it (READ it; the wire schema
  above is what the agent parses).

## Verification

Each workstream: re-read, CRT-ism grep, -nostdlib discipline,
symbol-vs-headers crosscheck. Parent gates: container compile ->
mock P2P link E2E -> shinject probe (sacrificial notepad via the
harness host) -> commit.
