"""T1 tests for the shared renderer (build/esbuild.py, package level).

esbuild.py must import cleanly with NO mythic_container dependency - the same
module backs both the Mythic builder (agent_functions/builder.py) and the
standalone CLI (build/build.py).

v2 layout notes: the renderer lives at package-level build/esbuild.py
(agent_code/ has no esbuild.py in the v2 tree), and the command registry is
read from agent_code/templates/config.h.j2 (include/config.h is rendered
output that only exists after a build).
"""
import os
import struct
import sys

import pytest

PKG_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BUILD_DIR = os.path.join(PKG_ROOT, "build")
AGENT_CODE = os.path.join(PKG_ROOT, "agent_code")
sys.path.insert(0, BUILD_DIR)

import esbuild  # noqa: E402


UUID = "11111111-2222-3333-4444-555555555555"


def _default_cfg(**kw):
    base = dict(uuid=UUID, host="h.example.com", port=443,
                use_ssl=True, commands=["ls", "cd", "inline_execute"])
    base.update(kw)
    return esbuild.Config(**base)


class TestCommandsRegistry:
    def test_registry_built_from_config_template(self):
        # INCLUDE_CMD_* macros in templates/config.h.j2 are the single
        # source of truth for the registry (the renderer reads the template;
        # include/config.h is rendered output and may not exist in a clean
        # tree)
        text = open(os.path.join(AGENT_CODE, "templates", "config.h.j2"),
                    encoding="utf-8", errors="replace").read()
        import re
        macros = re.findall(r"#\s*define\s+(INCLUDE_CMD_\w+)", text)
        assert len(esbuild.COMMANDS) == len(set(macros)) > 0

    def test_registry_maps_names_to_macros(self):
        assert esbuild.COMMANDS["ls"] == "INCLUDE_CMD_LS"
        assert esbuild.COMMANDS["inline_execute"] == "INCLUDE_CMD_INLINE_EXECUTE"
        assert esbuild.COMMANDS["spoof_test"] == "INCLUDE_CMD_SPOOF_TEST"


class TestRenderConfig:
    def test_all_registered_commands_stamped(self):
        out = esbuild.render_config(_default_cfg())
        for name, macro in esbuild.COMMANDS.items():
            if name in ("ls", "cd", "inline_execute"):
                assert f"#define {macro}\n" in out, f"missing define for {macro}"
            else:
                assert f"// #undef {macro}\n" in out, f"missing undef for {macro}"

    def test_define_undef_line_shape(self):
        # one line per command, same shape the old regex-based tests expect
        out = esbuild.render_config(_default_cfg())
        assert "#define INCLUDE_CMD_LS\n" in out
        assert "// #undef INCLUDE_CMD_PWD\n" in out

    def test_no_percent_placeholders_remain(self):
        out = esbuild.render_config(_default_cfg(
            clr_bootstrap_define="#define CLR_BOOTSTRAP_SIZE 1",
            bof_bootstrap_define="#define BOF_BOOTSTRAP_SIZE 1",
            sleepmask_coff_define="#define SLEEPMASK_COFF_SIZE 1",
        ))
        for ph in ["%TRANSPORT_DEFINE%", "%CONFIG_BYTES%", "%COMMAND_DEFINES%",
                   "%EVASION_DEFINES%", "%SLEEPMASK_COFF_DEFINE%",
                   "%CLR_BOOTSTRAP_DEFINE%", "%BOF_BOOTSTRAP_DEFINE%"]:
            assert ph not in out

    def test_transport_define_stamped(self):
        assert "#define HTTP_TRANSPORT" in esbuild.render_config(
            _default_cfg(transport="http"))
        assert "#define SMB_TRANSPORT" in esbuild.render_config(
            _default_cfg(transport="smb", smb_pipename="p"))
        assert "#define AZURE_BLOB_TRANSPORT" in esbuild.render_config(
            _default_cfg(transport="azure_blob",
                         azure_endpoint="e", azure_container="c", azure_sas="s"))

    def test_config_bytes_big_endian_layout(self):
        cfg = _default_cfg()
        out = esbuild.render_config(cfg)
        # extract the rendered hex list and compare with config_bytes()
        import re
        m = re.search(r"CONFIG_BYTES\[\] = \{ (.*?) \};", out, re.S)
        assert m
        rendered = bytes(int(x, 16) for x in m.group(1).split(", "))
        expected = esbuild.config_bytes(cfg)
        assert rendered == expected
        # 36-byte uuid zero-padded, 32-byte key, big-endian interval/jitter
        assert rendered[:36] == UUID.encode()[:36].ljust(36, b"\x00")
        assert rendered[36:68] == b"\x00" * 32
        assert rendered[68:72] == struct.pack(">I", 10 * 1000)
        assert rendered[72:76] == struct.pack(">I", 23)

    def test_evasion_defines_udrl_gates(self):
        out_reflective = esbuild.render_config(_default_cfg())
        out_udrl = esbuild.render_config(_default_cfg(loader_type="udrl-vs"))
        assert "#define INCLUDE_EVASION_CLEANUP" in out_reflective
        assert "#define INCLUDE_EVASION_CLEANUP" not in out_udrl
        assert "#define SLEEP_MASK_TYPE MASK_UDRL" in out_udrl
        assert "#define CALLSTACK_SPOOF_MODE SPOOF_NONE" in out_udrl

    def test_evasion_defines_block(self):
        out = esbuild.render_config(_default_cfg(
            injection_technique="apc",
            evasion=esbuild.EvasionFlags(module_stomp=True,
                                         module_overload=True,
                                         spoof_mode="wmi")))
        assert "#define INJECTION_TECHNIQUE INJECT_APC" in out
        assert "#define INCLUDE_EVASION_MODULE_STOMP" in out
        assert "#define MODULE_STOMP_OVERLOAD 1" in out
        assert "#define CALLSTACK_SPOOF_MODE SPOOF_WMI" in out
        assert "#define INCLUDE_EVASION_CALLSTACK_SPOOF" in out


class TestAssembleRDI:
    def test_descriptor_contract(self):
        bootstrap = b"\xcc" * 300
        dll = b"MZ" + b"A" * 100
        blob = esbuild.assemble_rdi(bootstrap, dll)
        # Frozen contract: 16-byte descriptor (12 field bytes + 4 reserved),
        # DLL bytes start at descriptor+16 - rdi_main.cc reads them there.
        assert esbuild.RDI_DESCRIPTOR_SIZE == 16
        assert len(blob) == 300 + 16 + 102
        magic, dll_size = struct.unpack("<II", blob[300:308])
        xor_key = blob[308]
        version = blob[309]
        flags = struct.unpack("<H", blob[310:312])[0]
        assert magic == 0x53524449
        assert dll_size == len(dll)
        assert 1 <= xor_key <= 255
        assert version == 1
        assert flags == 0
        assert blob[312:316] == b"\x00\x00\x00\x00"   # reserved padding

    def test_xor_round_trip(self):
        bootstrap = b"\x90" * 256
        dll = os.urandom(500)
        blob = esbuild.assemble_rdi(bootstrap, dll)
        xor_key = blob[len(bootstrap) + 8]
        body = blob[len(bootstrap) + 16:]
        assert bytes(b ^ xor_key for b in body) == dll
        assert blob[:len(bootstrap)] == bootstrap

    def test_random_keys_differ(self):
        dll = b"MZ" + b"B" * 64
        b1 = esbuild.assemble_rdi(b"\xcc" * 256, dll)
        b2 = esbuild.assemble_rdi(b"\xcc" * 256, dll)
        k1 = b1[256 + 8]
        k2 = b2[256 + 8]
        # per-build random key; two builds must (practically) never match
        if k1 == k2:
            pytest.fail("two assemble_rdi calls produced the same XOR key")
        assert b1 != b2


class TestWrapperSource:
    def test_zero_rwx_exe_wrapper(self):
        src = esbuild.build_wrapper_c(b"\xcc" * 32, "exe")
        # RW alloc, XOR decrypt, RX flip - never RWX
        assert "0x04 /*RW*/" in src
        assert "0x20 /*PAGE_EXECUTE_READ*/" in src
        assert "PAGE_EXECUTE_READWRITE" not in src
        assert "exec_prot" not in src
        assert "apply_relocations" not in src   # x86 reloc machinery retired
        assert "mainCRTStartup" in src

    def test_zero_rwx_dll_wrapper(self):
        src = esbuild.build_wrapper_c(b"\xcc" * 32, "dll")
        assert "DllMain" in src
        assert "0x04 /*PAGE_READWRITE*/" in src
        assert "0x20 /*PAGE_EXECUTE_READ*/" in src
        assert "PAGE_EXECUTE_READWRITE" not in src

    def test_wrapper_randomization(self):
        a = esbuild.build_wrapper_c(b"\xcc" * 32, "exe")
        b = esbuild.build_wrapper_c(b"\xcc" * 32, "exe")
        assert a != b   # per-build XOR key + pad differ


class TestImportPurity:
    def test_no_mythic_imports(self):
        src = open(os.path.join(BUILD_DIR, "esbuild.py"),
                   encoding="utf-8").read()
        assert "from mythic" not in src
        assert "import mythic" not in src
        # pure-python deps only
        for mod in ["pydantic", "jinja2", "struct", "secrets"]:
            assert mod in src
