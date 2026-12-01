import base64
from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *


class DllinjectArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="pid",
                type=ParameterType.Number,
                description="Process ID to inject the reflective DLL into",
                parameter_group_info=[ParameterGroupInfo(required=True, ui_position=1)],
            ),
            CommandParameter(
                name="dll_data",
                type=ParameterType.File,
                description="DLL file to reflectively inject (.dll, file layout)",
                parameter_group_info=[ParameterGroupInfo(required=True, ui_position=2)],
            ),
        ]

    async def parse_arguments(self):
        if len(self.command_line) > 0 and self.command_line[0] == "{":
            self.load_args_from_json_string(self.command_line)
        else:
            raise Exception("dllinject takes a PID and a DLL file - use the task UI to select the DLL")


class DllinjectCommand(CommandBase):
    cmd = "dllinject"
    needs_admin = True
    help_cmd = "dllinject <pid> /path/to/my.dll"
    description = "Inject a reflective DLL into a process (RDI bootstrap delivery: RW write, RX execute, zero RWX; DllMain runs in the target)"
    version = 1
    supported_ui_features = []
    author = "@Lavender-exe"
    attackmapping = ["T1055"]
    argument_class = DllinjectArguments
    attributes = CommandAttributes(
        builtin=False,
        supported_os=[SupportedOS.Windows],
    )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID, Success=True,
        )
        pid = taskData.args.get_arg("pid")
        file_id = taskData.args.get_arg("dll_data")
        # Fetch the file bytes and carry them in-task (b64 on the wire)
        file_content = await SendMythicRPCFileGetContent(MythicRPCFileGetContentMessage(
            AgentFileId=file_id,
        ))
        if not file_content.Success:
            response.Success = False
            response.Error = f"Failed to get DLL content: {file_content.Error}"
            return response
        if not file_content.Content or file_content.Content[:2] != b"MZ":
            response.Success = False
            response.Error = "Selected file is not a PE (MZ missing)"
            return response
        taskData.args.add_arg(
            "dll_data", base64.b64encode(file_content.Content).decode(), ParameterType.String
        )
        response.DisplayParams = f"inject DLL into pid {pid}"
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
