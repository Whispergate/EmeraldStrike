"""
Mock Mythic Server for EmeraldStrike protocol testing.

Speaks the same binary TLV + AES256-CBC protocol as the real Mythic server.
Handles: checkin, get_tasking (with command queue), post_response.

Usage:
    python mock_mythic_server.py [--port 8080] [--aes-key hex] [--uuid UUID]

The server listens on HTTP and processes agent messages at /agent_message.
It logs all protocol exchanges and validates message structure.

TLV wire format: type (1B) + length (2B big-endian) + data
"""
import os
import sys
import json
import struct
import base64
import hashlib
import hmac
import argparse
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler

try:
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad, unpad
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False


# ── TLV type constants (must match translator.py) ──

TLV_TYPE_UUID     = 0x01
TLV_TYPE_TASKID   = 0x02
TLV_TYPE_COMMAND  = 0x03
TLV_TYPE_DATA     = 0x04
TLV_TYPE_STATUS   = 0x05
TLV_TYPE_OUTPUT   = 0x06
TLV_TYPE_ERROR    = 0x07
TLV_TYPE_FILEID   = 0x08
TLV_TYPE_FILEDATA = 0x09
TLV_TYPE_HOST     = 0x10   # peer checkin TLVs (LINK_ADD gate flow)
TLV_TYPE_USER     = 0x11

# P2P delegate protocol (P1b — must match translator.py / agent tlv.h)
TLV_TYPE_DELEGATES = 0x1B
LINK_ADD    = 0x05
LINK_MSG    = 0x06
LINK_REMOVE = 0x07

# ── Default test values ──

DEFAULT_UUID = "11111111-1111-1111-1111-111111111111"
DEFAULT_AES_KEY = bytes.fromhex(
    "4142434445464748494a4b4c4d4e4f50"
    "5152535455565758595a616263646566"
)
CALLBACK_UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def pack_tlv(tlv_type, data):
    """Pack a single TLV: [type:1][len:4 BE][data] (frozen wire contract,
    translator.py _pack_tlv struct.pack('>BI'))."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    return struct.pack(">BI", tlv_type, len(data)) + data


def _pack_string(val):
    data = str(val).encode("utf-8") if not isinstance(val, bytes) else val
    return struct.pack(">I", len(data)) + data


def _pack_int32(val):
    return struct.pack(">I", int(val))


def _pack_b64_bytes(val):
    raw = base64.b64decode(val)
    return struct.pack(">I", len(raw)) + raw


# P1a core command schemas (mirror of translator _CMD_SCHEMAS, subset)
MOCK_CMD_SCHEMAS = {
    "shell": [("command", "string")],
    "ls": [("path", "string")],
    "cd": [("path", "string")],
    "cat": [("path", "string")],
    "upload": [("remote_path", "string"), ("file_data", "b64")],
    "download": [("path", "string")],
    "sleep": [("interval", "int32"), ("jitter", "int32")],
    "exit": [("method_int", "int32")],
    "getuid": [],
    "ps": [],
    "link": [("host", "string"), ("pipename", "string")],
    "unlink": [("pipename", "string")],
    "migrate": [("pid", "int32")],
    "inline_execute": [("fork_and_run_int", "int32"), ("bof_data", "b64"), ("bof_args", "b64")],
    "execute_bofpe": [("fork_and_run_int", "int32"), ("bof_data", "b64"), ("bof_args", "b64")],
    # W-D1 CS-parity: argue (CS per-program schema) + token commands
    "argue": [("command", "string"), ("fake_args", "string")],
    "make_token": [("domain", "string"), ("username", "string"), ("password", "string")],
    "steal_token": [("pid", "int32")],
    "rev2self": [],
    "getprivs": [],
    "token_store": [("action", "string"), ("id", "int32")],
    # W-D2: rportfwd pair (CS 4-field schema; _local relays agent-side)
    "rportfwd": [("action", "string"), ("bind_port", "int32"), ("forward_host", "string"), ("forward_port", "int32")],
    "rportfwd_local": [("action", "string"), ("bind_port", "int32"), ("forward_host", "string"), ("forward_port", "int32")],
    # W-D3: dllinject (reflective DLL, migrate-blob delivery)
    "dllinject": [("pid", "int32"), ("dll_data", "b64")],
    # P4-B: runtime-selectable injection techniques (translator line 310)
    "shinject": [("pid", "int32"), ("shellcode_data", "b64"), ("technique", "string")],
    # P4-E: batch-2 lateral/execution (translator line 265)
    "powerpick": [("runner_data", "b64"), ("script", "string")],
    # W-D4: CS housekeeping (beacon_gate toggle / forced checkin / data-store)
    "beacon_gate": [("action", "string")],
    "checkin": [],
    "data_store": [("action", "string"), ("item_name", "string"), ("item_type", "string"), ("item_data", "b64")],
    # W-C: dual-mode CLR execution (matches translator line 264)
    "execute_assembly": [("fork_and_run_int", "int32"), ("assembly_data", "b64"), ("arguments", "string")],
    # ── P4-D batch 1 (mirror of translator _CMD_SCHEMAS exactly) ──────────
    "kill": [("pid", "int32")],
    "cp": [("source", "string"), ("destination", "string")],
    "mv": [("source", "string"), ("destination", "string")],
    "rm": [("path", "string")],
    "mkdir": [("path", "string")],
    "inject": [("pid", "int32"), ("shellcode_data", "b64")],
    "config": [("action", "string"), ("key", "string"), ("value", "int32")],
    "spawnto_x64": [("application", "string"), ("arguments", "string")],
    "spawnto_x86": [("application", "string"), ("arguments", "string")],
    "spawn": [("pid", "int32"), ("shellcode_data", "b64")],
    "run": [("executable", "string"), ("arguments", "string")],
    "execute": [("executable", "string"), ("arguments", "string")],
    "ppid": [("pid", "int32")],
    "blockdlls": [("action", "string")],
    "find": [("dir", "string"), ("pattern", "string")],
    "grep": [("dir", "string"), ("term", "string"), ("ext", "string")],
    "tree": [("dir", "string"), ("depth", "string")],
    "stat": [("path", "string")],
    "timestomp": [("source", "string"), ("dest", "string")],
    "wget": [("url", "string"), ("path", "string")],
    "psgrep": [("term", "string")],
    "procinfo": [("pid", "string")],
    "portscan": [("host", "string"), ("ports", "string")],
    "curl": [("url", "string"), ("method", "string"), ("body", "string")],
    "env": [],
    "drivers": [],
    "services": [],
    "software": [],
    "netstat": [],
    "arp": [],
    "route": [],
    "localgroup": [],
    "share": [],
    "domaininfo": [],
    "uac": [],
    "defender": [],
    "windowlist": [],
    "uptime": [],
    "quser": [],
    "clipboard": [],
    "ping": [("host", "string"), ("count", "string")],
    "dns": [("host", "string")],
    "tasks": [],
    # ── P4-E batch 2 (mirror of translator _CMD_SCHEMAS exactly) ──────────
    "dcomexec": [("host", "string"), ("command", "string")],
    "psexec": [("host", "string"), ("file_data", "b64"), ("delete_after", "int32")],
    "psexec_psh": [("host", "string"), ("enc_cmd", "string")],
    "winrm": [("host", "string"), ("command", "string"), ("username", "string"), ("password", "string")],
    "wmiexec": [("host", "string"), ("command", "string")],
    "screenshot": [],
    "spooftest": [],
}


def _pack_params(command, params):
    """Mirror of translator._pack_params (frozen wire contract)."""
    schema = MOCK_CMD_SCHEMAS.get(command)
    if not schema or not isinstance(params, dict):
        return b""
    out = b""
    for name, ptype in schema:
        val = params.get(name)
        if val is None:
            out += _pack_int32(0) if ptype == "int32" else _pack_string("")
        elif ptype == "int32":
            out += _pack_int32(val)
        elif ptype == "b64":
            out += _pack_b64_bytes(val)
        else:
            out += _pack_string(val)
    return out


def unpack_tlvs(buf):
    """Unpack a buffer into {type: data} dict ([type:1][len:4 BE][data])."""
    tlvs = {}
    pos = 0
    while pos + 5 <= len(buf):
        tlv_type = buf[pos]
        length = struct.unpack(">I", buf[pos+1:pos+5])[0]
        pos += 5
        if pos + length > len(buf):
            break
        tlvs[tlv_type] = buf[pos:pos+length]
        pos += length
    return tlvs


class MockMythicState:
    """Shared state for the mock server."""

    def __init__(self, payload_uuid, aes_key, callback_uuid=CALLBACK_UUID):
        self.payload_uuid = payload_uuid
        self.aes_key = aes_key
        self.callback_uuid = callback_uuid
        self.checked_in = False
        self.checkin_data = None
        self.task_queue = []
        self.responses = []
        self.exchange_log = []
        self.lock = threading.RLock()
        # P2P (P1b): peer callbacks registered via LINK_ADD delegate blobs.
        # uuid -> {"checkin": {...}, "queue": [task dicts], "c2_profile": str}
        self.peer_callbacks = {}
        self.peer_responses = []

    def queue_task(self, command, params=None, callback_uuid=None):
        """Queue a task for the agent to pick up.

        callback_uuid=None -> the parent (HTTP) callback's queue (default).
        A peer callback uuid -> that peer's queue; the task is relayed back
        through the PARENT's next get_tasking as a TLV_DELEGATES LINK_MSG
        payload (the P1b P2P gate flow)."""
        import uuid as uuid_mod
        task_uuid = str(uuid_mod.uuid4())
        task = {
            "command": command,
            "id": task_uuid,
            "parameters": params or {},
        }
        with self.lock:
            if callback_uuid is not None and callback_uuid in self.peer_callbacks:
                self.peer_callbacks[callback_uuid]["queue"].append(task)
                self._log("PEER_QUEUE", f"{callback_uuid}: {command} -> {task_uuid}")
            else:
                self.task_queue.append(task)
        return task_uuid

    def _parse_peer_message(self, msg_blob):
        """Parse a Mythic-format peer message: base64(uuid[36] + encrypt(TLV))."""
        try:
            decoded = base64.b64decode(msg_blob)
        except Exception as e:
            return None, f"peer msg base64 decode failed: {e}"
        if len(decoded) < 37:
            return None, "peer msg too short for UUID prefix"
        peer_uuid = decoded[:36].decode("utf-8", errors="replace")
        encrypted = decoded[36:]
        try:
            tlv_data = self.decrypt(encrypted) if HAS_CRYPTO else encrypted
        except ValueError as e:
            return None, f"peer msg decrypt failed: {e}"
        return unpack_tlvs(tlv_data), peer_uuid

    def _handle_delegates(self, raw):
        """Process a TLV_TYPE_DELEGATES payload from the parent agent:
        [len32 + blob]... where blob = LINK_ADD / LINK_MSG / LINK_REMOVE
        (wire-contract.md §2.5, mirrors translator._parse_delegates_payload)."""
        pos = 0
        while pos + 4 <= len(raw):
            blob_len = struct.unpack(">I", raw[pos:pos+4])[0]
            pos += 4
            if pos + blob_len > len(raw):
                break
            blob = raw[pos:pos+blob_len]
            pos += blob_len
            if not blob:
                continue
            action = blob[0]
            if action == LINK_ADD:
                # action | c2_type(1) | link_id(4) | len32 peer_uuid | len32 checkin_blob
                if len(blob) < 11:
                    continue
                c2_type = blob[1]
                u_off = 6
                uuid_len = struct.unpack(">I", blob[u_off:u_off+4])[0]
                u_off += 4
                if u_off + uuid_len + 4 > len(blob):
                    continue
                peer_uuid = blob[u_off:u_off+uuid_len].decode("utf-8", errors="replace")
                u_off += uuid_len
                msg_len = struct.unpack(">I", blob[u_off:u_off+4])[0]
                u_off += 4
                if u_off + msg_len > len(blob):
                    continue
                checkin_blob = blob[u_off:u_off+msg_len]
                # Decrypt the peer's checkin blob with the SAME aes key
                # (link session key == client agent's payload AES key).
                checkin_tlvs, err = self._parse_peer_message(checkin_blob)
                if checkin_tlvs is None:
                    self._log("LINK_ADD", f"peer {peer_uuid}: {err}")
                    continue
                checkin_info = {"uuid": peer_uuid}
                if TLV_TYPE_UUID in checkin_tlvs:
                    checkin_info["uuid"] = checkin_tlvs[TLV_TYPE_UUID].decode("utf-8", errors="replace")
                if TLV_TYPE_HOST in checkin_tlvs:
                    checkin_info["host"] = checkin_tlvs[TLV_TYPE_HOST].decode("utf-8", errors="replace")
                if TLV_TYPE_USER in checkin_tlvs:
                    checkin_info["user"] = checkin_tlvs[TLV_TYPE_USER].decode("utf-8", errors="replace")
                with self.lock:
                    self.peer_callbacks[peer_uuid] = {
                        "checkin": checkin_info,
                        "queue": [],
                        "c2_profile": "smb" if c2_type == 0 else "tcp",
                    }
                self._log("LINK_ADD", f"registered peer callback {peer_uuid}: {json.dumps(checkin_info)}")
            elif action == LINK_MSG:
                # action | [len32+uuid | len32+msg_blob]... — peer responses
                # relayed back through the parent. Decrypt + record them.
                p = 1
                while p + 4 <= len(blob):
                    uuid_len = struct.unpack(">I", blob[p:p+4])[0]
                    p += 4
                    if p + uuid_len + 4 > len(blob):
                        break
                    agent_uuid = blob[p:p+uuid_len].decode("utf-8", errors="replace")
                    p += uuid_len
                    msg_len = struct.unpack(">I", blob[p:p+4])[0]
                    p += 4
                    if p + msg_len > len(blob):
                        break
                    msg_blob = blob[p:p+msg_len]
                    p += msg_len
                    resp_tlvs, err = self._parse_peer_message(msg_blob)
                    if resp_tlvs is None:
                        self._log("LINK_MSG", f"peer {agent_uuid}: {err}")
                        continue
                    resp = {"peer_uuid": agent_uuid, "peer": True}
                    if TLV_TYPE_TASKID in resp_tlvs:
                        resp["task_id"] = resp_tlvs[TLV_TYPE_TASKID].decode("utf-8")
                    if TLV_TYPE_OUTPUT in resp_tlvs:
                        resp["user_output"] = resp_tlvs[TLV_TYPE_OUTPUT].decode("utf-8", errors="replace")
                    if TLV_TYPE_ERROR in resp_tlvs:
                        resp["user_output"] = resp_tlvs[TLV_TYPE_ERROR].decode("utf-8", errors="replace")
                        resp["status"] = "error"
                    with self.lock:
                        self.peer_responses.append(resp)
                        self.responses.append(resp)
                    self._log("LINK_MSG", f"peer {agent_uuid} response: {json.dumps(resp)}")
            elif action == LINK_REMOVE:
                if len(blob) < 9:
                    continue
                uuid_len = struct.unpack(">I", blob[5:9])[0]
                if 9 + uuid_len > len(blob):
                    continue
                peer_uuid = blob[9:9+uuid_len].decode("utf-8", errors="replace")
                with self.lock:
                    self.peer_callbacks.pop(peer_uuid, None)
                self._log("LINK_REMOVE", f"removed peer callback {peer_uuid}")

    def _build_delegate_tasking(self):
        """Relay queued peer tasks back through the PARENT's get_tasking as a
        TLV_TYPE_DELEGATES payload: LINK_MSG(0x06) + [len32+uuid |
        len32+base64-msg]... Each msg is the Mythic-format message for the
        peer: base64(peer_uuid[36] + encrypt(task TLVs)) — the parent agent
        prepends the relay magic, encrypts under the session key and writes it
        to the pipe; the peer strips magic, decodes, strips the uuid prefix
        and decrypts (agent main.cc relay / es_smb_process_tasking)."""
        pairs = b""
        with self.lock:
            for peer_uuid, cb in self.peer_callbacks.items():
                while cb["queue"]:
                    task = cb["queue"].pop(0)
                    tasking_tlv = pack_tlv(TLV_TYPE_COMMAND, task["command"])
                    tasking_tlv += pack_tlv(TLV_TYPE_TASKID, task["id"])
                    tasking_tlv += pack_tlv(TLV_TYPE_DATA, _pack_params(task["command"], task.get("parameters") or {}))
                    encrypted = self.encrypt(tasking_tlv)
                    msg = base64.b64encode(
                        peer_uuid.encode("utf-8")[:36] + encrypted
                    ).decode("utf-8")
                    pairs += _pack_string(peer_uuid)
                    pairs += _pack_string(msg)
                    self._log("RELAY", f"queueing delegate task {task['command']} for peer {peer_uuid}")
        if not pairs:
            return b""
        return struct.pack(">B", LINK_MSG) + pairs

    def encrypt(self, plaintext):
        """AES256-CBC encrypt with HMAC, matching agent format."""
        if not HAS_CRYPTO:
            return plaintext

        iv = os.urandom(16)
        cipher = AES.new(self.aes_key, AES.MODE_CBC, iv)
        padded = pad(plaintext, AES.block_size)
        ciphertext = cipher.encrypt(padded)

        mac = hmac.new(self.aes_key, iv + ciphertext, hashlib.sha256).digest()
        return iv + ciphertext + mac

    def decrypt(self, blob):
        """AES256-CBC decrypt with HMAC verification."""
        if not HAS_CRYPTO:
            return blob

        if len(blob) < 48:
            raise ValueError(f"blob too short: {len(blob)} bytes")

        iv = blob[:16]
        mac_received = blob[-32:]
        ciphertext = blob[16:-32]

        mac_computed = hmac.new(
            self.aes_key, iv + ciphertext, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(mac_received, mac_computed):
            raise ValueError("HMAC verification failed")

        cipher = AES.new(self.aes_key, AES.MODE_CBC, iv)
        plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)
        return plaintext

    def process_message(self, raw_body):
        """Process a raw HTTP body from the agent."""
        try:
            decoded = base64.b64decode(raw_body)
        except Exception as e:
            return self._error(f"base64 decode failed: {e}")

        if len(decoded) < 37:
            return self._error("message too short for UUID prefix")

        uuid_prefix = decoded[:36].decode("utf-8", errors="replace")
        encrypted_payload = decoded[36:]

        self._log("RECV", f"UUID prefix: {uuid_prefix}")

        request_was_encrypted = False
        tlv_data = None

        if HAS_CRYPTO and len(encrypted_payload) >= 48:
            try:
                tlv_data = self.decrypt(encrypted_payload)
                request_was_encrypted = True
            except ValueError:
                pass

        if tlv_data is None:
            tlv_data = encrypted_payload

        if len(tlv_data) < 1:
            return self._error("empty TLV payload")

        tlvs = unpack_tlvs(tlv_data)
        self._log("RECV", f"TLVs: {list(tlvs.keys())}, len={len(tlv_data)}")

        if TLV_TYPE_COMMAND in tlvs:
            cmd = tlvs[TLV_TYPE_COMMAND].decode("utf-8")
            if cmd == "get_tasking":
                response_tlv = self._handle_get_tasking(tlvs)
            elif cmd == "post_response":
                response_tlv = self._handle_post_response(tlvs)
            else:
                response_tlv = self._handle_command_response(cmd, tlvs)
        elif TLV_TYPE_UUID in tlvs:
            response_tlv = self._handle_checkin(tlvs)
        else:
            return self._error(f"unknown message: no UUID or COMMAND TLV")

        if request_was_encrypted:
            encrypted_response = self.encrypt(response_tlv)
        else:
            encrypted_response = response_tlv

        resp_with_uuid = self.callback_uuid.encode("utf-8") + encrypted_response
        return base64.b64encode(resp_with_uuid)

    def _handle_checkin(self, tlvs):
        """Process checkin, return callback UUID."""
        agent_uuid = tlvs[TLV_TYPE_UUID].decode("utf-8")
        checkin_info = {"uuid": agent_uuid}

        if TLV_TYPE_DATA in tlvs:
            try:
                checkin_info.update(json.loads(tlvs[TLV_TYPE_DATA]))
            except json.JSONDecodeError:
                pass

        self._log("CHECKIN", json.dumps(checkin_info, indent=2))

        with self.lock:
            self.checked_in = True
            self.checkin_data = checkin_info

        response = pack_tlv(TLV_TYPE_UUID, self.callback_uuid)
        response += pack_tlv(TLV_TYPE_STATUS, "success")
        return response

    def _handle_get_tasking(self, tlvs):
        """Return queued tasks as TLV."""
        self._log("GET_TASKING", "agent requesting tasks")

        # P2P (P1b): LINK_ADD/LINK_MSG/LINK_REMOVE blobs piggybacked on this
        # get_tasking. LINK_ADD registers a SECOND (peer) callback keyed by
        # the peer uuid; LINK_MSG entries are peer responses relayed back.
        if TLV_TYPE_DELEGATES in tlvs:
            self._handle_delegates(tlvs[TLV_TYPE_DELEGATES])

        if TLV_TYPE_DATA in tlvs:
            try:
                piggybacked = json.loads(tlvs[TLV_TYPE_DATA])
                if isinstance(piggybacked, list):
                    with self.lock:
                        for rsp in piggybacked:
                            self.responses.append(rsp)
                            self._log("RESPONSE", json.dumps(rsp, indent=2))
            except json.JSONDecodeError:
                pass

        with self.lock:
            tasks = list(self.task_queue)
            self.task_queue.clear()

        self._log("TASKING", f"sending {len(tasks)} tasks")

        # Frozen wire contract (translator.translate_to_c2_format): the
        # get_tasking reply is concatenated raw TLV triples per task:
        # COMMAND + TASKID + DATA(schema-packed params). No wrapper TLV.
        response = b""
        for task in tasks:
            response += pack_tlv(TLV_TYPE_COMMAND, task["command"])
            response += pack_tlv(TLV_TYPE_TASKID, task["id"])
            response += pack_tlv(TLV_TYPE_DATA, _pack_params(task["command"], task.get("parameters") or {}))

        # P2P (P1b): tasks queued for linked peer callbacks relay back
        # through THIS (parent) get_tasking as TLV_DELEGATES (LINK_MSG).
        # NO explicit edges data — Mythic auto-creates the edge from the
        # delegates JSON (blueprint smb-p2p-delegate-flow.md).
        delegate_payload = self._build_delegate_tasking()
        if delegate_payload:
            response += pack_tlv(TLV_TYPE_DELEGATES, delegate_payload)
        return response

    def _handle_post_response(self, tlvs):
        """Process a standalone post_response."""
        msg = {}
        if TLV_TYPE_TASKID in tlvs:
            msg["task_id"] = tlvs[TLV_TYPE_TASKID].decode("utf-8")

        if TLV_TYPE_OUTPUT in tlvs:
            msg["user_output"] = tlvs[TLV_TYPE_OUTPUT].decode("utf-8", errors="replace")

        if TLV_TYPE_ERROR in tlvs:
            msg["user_output"] = tlvs[TLV_TYPE_ERROR].decode("utf-8", errors="replace")
            msg["status"] = "error"

        if TLV_TYPE_STATUS in tlvs:
            msg["status"] = tlvs[TLV_TYPE_STATUS].decode("utf-8")

        if TLV_TYPE_DATA in tlvs:
            try:
                msg["data"] = json.loads(tlvs[TLV_TYPE_DATA])
            except json.JSONDecodeError:
                msg["data"] = base64.b64encode(tlvs[TLV_TYPE_DATA]).decode()

        if TLV_TYPE_FILEID in tlvs:
            msg["file_id"] = tlvs[TLV_TYPE_FILEID].decode("utf-8")

        if TLV_TYPE_FILEDATA in tlvs:
            msg["file_data"] = base64.b64encode(tlvs[TLV_TYPE_FILEDATA]).decode()

        self._log("POST_RESPONSE", json.dumps(msg, indent=2))
        for _k, _v in tlvs.items():
            _p = _v[:200]
            try:
                _s = _p.decode("utf-8")
            except UnicodeDecodeError:
                _s = _p.hex()
            print(f"[RESPONSE TLV {_k:#04x}] len={len(_v)}: {_s}", flush=True)

        with self.lock:
            self.responses.append(msg)

        response = pack_tlv(TLV_TYPE_COMMAND, "get_tasking")
        response += pack_tlv(TLV_TYPE_DATA, b"[]")
        return response

    def _handle_command_response(self, cmd, tlvs):
        """Handle a direct command response from agent."""
        msg = {"command": cmd}
        if TLV_TYPE_TASKID in tlvs:
            msg["task_id"] = tlvs[TLV_TYPE_TASKID].decode("utf-8")
        if TLV_TYPE_OUTPUT in tlvs:
            msg["user_output"] = tlvs[TLV_TYPE_OUTPUT].decode("utf-8", errors="replace")
        if TLV_TYPE_ERROR in tlvs:
            msg["user_output"] = tlvs[TLV_TYPE_ERROR].decode("utf-8", errors="replace")
            msg["status"] = "error"
        if TLV_TYPE_DATA in tlvs:
            try:
                msg["data"] = json.loads(tlvs[TLV_TYPE_DATA])
            except json.JSONDecodeError:
                msg["data"] = base64.b64encode(tlvs[TLV_TYPE_DATA]).decode()

        self._log("CMD_RESPONSE", json.dumps(msg, indent=2))
        with self.lock:
            self.responses.append(msg)

        response = pack_tlv(TLV_TYPE_STATUS, "success")
        return response

    def _error(self, msg):
        self._log("ERROR", msg)
        return b"error"

    def _log(self, tag, msg):
        entry = f"[{tag}] {msg}"
        with self.lock:
            self.exchange_log.append(entry)
        print(entry)


class MockMythicHandler(BaseHTTPRequestHandler):
    """HTTP handler for mock Mythic server."""

    server_state: MockMythicState = None

    def do_POST(self):
        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len)

        response = self.server_state.process_message(body)

        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        if isinstance(response, bytes):
            self.wfile.write(response)
        else:
            self.wfile.write(str(response).encode())

    def do_GET(self):
        if self.path == "/status":
            state = self.server_state
            with state.lock:
                status = {
                    "checked_in": state.checked_in,
                    "responses_count": len(state.responses),
                    "task_queue_count": len(state.task_queue),
                    # P2P (P1b): peer callbacks registered via LINK_ADD
                    "peer_callbacks_count": len(state.peer_callbacks),
                    "peer_callbacks": [
                        {
                            "uuid": u,
                            "c2_profile": cb.get("c2_profile"),
                            "checkin": cb.get("checkin"),
                            "queued_tasks": len(cb.get("queue", [])),
                        }
                        for u, cb in state.peer_callbacks.items()
                    ],
                    "peer_responses_count": len(state.peer_responses),
                }
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(status).encode())
            return

        if self.path == "/dump":
            with self.server_state.lock:
                lines = list(self.server_state.exchange_log)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write("\n".join(lines).encode())
            return

        if self.path.startswith("/queue/"):
            cmd = self.path.split("/queue/")[1].split("?")[0]
            params_str = self.path.split("?params=")[1].split("&")[0] if "?params=" in self.path else "{}"
            # P2P (P1b): ?callback=<peer uuid> queues the task for that peer
            # callback's relay queue instead of the parent's task queue.
            callback_uuid = None
            if "?callback=" in self.path or "&callback=" in self.path:
                cb_part = self.path.split("callback=")[1].split("&")[0]
                from urllib.parse import unquote as _uq
                callback_uuid = _uq(cb_part)
            try:
                # unquote_plus: json.dumps emits ', '/' ' separators which
                # quote_plus encodes as '+'; plain unquote leaves the '+'
                # literal and json.loads dies at the first one (proven live:
                # the inline_execute gate queued an EMPTY-params task).
                from urllib.parse import unquote_plus
                params = json.loads(unquote_plus(params_str))
            except Exception:
                params = {}
            task_uuid = self.server_state.queue_task(cmd, params, callback_uuid=callback_uuid)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            target = callback_uuid or "parent"
            self.wfile.write(json.dumps({"task_id": task_uuid, "callback": target}).encode())
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format, *args):
        pass


def create_server(port=8080, aes_key=DEFAULT_AES_KEY, uuid=DEFAULT_UUID):
    """Create and return a mock Mythic server."""
    state = MockMythicState(uuid, aes_key)
    MockMythicHandler.server_state = state
    server = HTTPServer(("127.0.0.1", port), MockMythicHandler)
    return server, state


def run_server(port=8080, aes_key=DEFAULT_AES_KEY, uuid=DEFAULT_UUID):
    """Run mock server (blocking)."""
    server, state = create_server(port, aes_key, uuid)
    print(f"Mock Mythic Server listening on http://127.0.0.1:{port}")
    print(f"Payload UUID: {uuid}")
    print(f"AES Key: {aes_key.hex()}")
    print(f"Callback UUID: {CALLBACK_UUID}")
    if not HAS_CRYPTO:
        print("WARNING: pycryptodome not installed - running without encryption")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mock Mythic Server for EmeraldStrike")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--aes-key", default=DEFAULT_AES_KEY.hex())
    parser.add_argument("--uuid", default=DEFAULT_UUID)
    args = parser.parse_args()

    aes_key = bytes.fromhex(args.aes_key)
    run_server(args.port, aes_key, args.uuid)
