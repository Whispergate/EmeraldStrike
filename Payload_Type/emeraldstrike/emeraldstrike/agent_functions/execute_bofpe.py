from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *

import base64

from .inline_execute import BOFArgError, _bof_pack, _split_bof_args


class ExecuteBOFPEArguments(TaskArguments):
    """execute_bofpe: run a linked BOF-PE (NetSPI contract) in the agent.

    The BOF-PE is a normal PE executable that imports beacon.dll; the agent's
    loader intercepts those imports and never loads beacon.dll from disk.
    Arguments pack in the exact CS bof_pack format classic BOFs use
    (z/Z/i/s/b, big-endian) — the same _bof_pack as inline_execute.
    """

    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="bofpe_file",
                cli_name="BOFPE",
                display_name="BOF-PE",
                type=ParameterType.File,
                description="Linked BOF-PE executable (.exe/.dll built against the beacon.dll stub)",
                parameter_group_info=[
                    ParameterGroupInfo(required=True, group_name="Default", ui_position=1),
                ],
            ),
            CommandParameter(
                name="bof_arguments",
                cli_name="Arguments",
                display_name="Arguments",
                type=ParameterType.String,
                default_value="",
                description="Arguments to pass, one per ArgumentTypes char, in bof_pack order (space-separated, double quotes for strings with spaces)",
                parameter_group_info=[
                    ParameterGroupInfo(required=False, group_name="Default", ui_position=2),
                ],
            ),
            CommandParameter(
                name="argument_types",
                cli_name="ArgumentTypes",
                display_name="Argument Types",
                type=ParameterType.String,
                default_value="",
                description="CS bof_pack format string: z=ANSI string, Z=wide string, i=int32, s=int16, b=binary(b64). Default: one 'z' per argument.",
                parameter_group_info=[
                    ParameterGroupInfo(required=False, group_name="Default", ui_position=3),
                ],
            ),
        ]

    async def parse_arguments(self):
        if len(self.command_line) > 0 and self.command_line[0] == "{":
            self.load_args_from_json_string(self.command_line)
        else:
            raise Exception("Require JSON arguments.")


class ExecuteBOFPECommand(CommandBase):
    cmd = "execute_bofpe"
    needs_admin = False
    help_cmd = "execute_bofpe -BOFPE <bofpe.exe> [-Arguments 'args' -ArgumentTypes '<zZisb fmt>']"
    description = "Execute a BOF-PE (linked PE importing beacon.dll) in the agent process"
    version = 5
    supported_ui_features = []
    author = "@Lavender-exe"
    attackmapping = ["T1059", "T1129"]
    argument_class = ExecuteBOFPEArguments
    attributes = CommandAttributes(
        builtin=False,
        supported_os=[SupportedOS.Windows],
    )

    @staticmethod
    def _validate_pe(name: str, data: bytes):
        """Reject non-PE content before it reaches the agent (same failure
        class as inline_execute's COFF magic check: executing garbage
        in-process kills the implant)."""
        if len(data) < 2 or data[:2] != b"MZ":
            raise BOFArgError(
                f"'{name}' ({len(data)} bytes) does not look like a PE "
                "(MZ magic missing); refusing to task it as a BOF-PE"
            )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID, Success=True,
        )

        file_search = await SendMythicRPCFileSearch(MythicRPCFileSearchMessage(
            TaskID=taskData.Task.ID,
            AgentFileID=taskData.args.get_arg("bofpe_file"),
        ))
        if not file_search.Success or len(file_search.Files) == 0:
            response.Success = False
            response.Error = "Failed to find uploaded BOF-PE file"
            return response

        file_id = taskData.args.get_arg("bofpe_file")
        pe_name = file_search.Files[0].Filename

        file_content = await SendMythicRPCFileGetContent(MythicRPCFileGetContentMessage(
            AgentFileId=file_id,
        ))
        if not file_content.Success:
            response.Success = False
            response.Error = f"Failed to get BOF-PE content: {file_content.Error}"
            return response

        try:
            self._validate_pe(pe_name, file_content.Content)
        except BOFArgError as e:
            response.Success = False
            response.Error = str(e)
            return response

        taskData.args.add_arg("bof_data", base64.b64encode(file_content.Content).decode(),
                              ParameterType.String,
                              parameter_group_info=[ParameterGroupInfo(group_name="Default")])

        arguments = taskData.args.get_arg("bof_arguments") or ""
        arg_types = taskData.args.get_arg("argument_types") or ""

        packed_args = b""
        if arguments:
            split_args = _split_bof_args(arguments)
            if not arg_types:
                arg_types = "z" * len(split_args)
            try:
                packed_args = _bof_pack(arg_types, split_args)
            except BOFArgError as e:
                response.Success = False
                response.Error = str(e)
                return response

        taskData.args.add_arg("bof_args", base64.b64encode(packed_args).decode(),
                              ParameterType.String,
                              parameter_group_info=[ParameterGroupInfo(group_name="Default")])

        # The wire schema keeps the shared [fork_and_run_int, bof_data,
        # bof_args] shape; W-B is inline-only and the agent rejects a 1 here.
        taskData.args.add_arg("fork_and_run_int", 0, ParameterType.Number,
                              parameter_group_info=[ParameterGroupInfo(group_name="Default")])

        pe_len = len(file_content.Content)
        if arguments:
            response.DisplayParams = (
                f"-BOFPE {pe_name} ({pe_len} bytes) -Arguments '{arguments}' "
                f"[fmt={arg_types}]"
            )
        else:
            response.DisplayParams = f"-BOFPE {pe_name} ({pe_len} bytes)"

        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
