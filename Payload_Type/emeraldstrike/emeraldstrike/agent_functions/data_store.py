import base64
from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *


class DataStoreArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="action",
                type=ParameterType.ChooseOne,
                choices=["load", "unload", "list"],
                description="Load, unload or list stored post-ex items",
                parameter_group_info=[ParameterGroupInfo(required=True, ui_position=1)],
            ),
            CommandParameter(
                name="item_name",
                type=ParameterType.String,
                description="Item name (defaults to the uploaded file name for load)",
                parameter_group_info=[ParameterGroupInfo(required=False, ui_position=2)],
            ),
            CommandParameter(
                name="item_type",
                type=ParameterType.ChooseOne,
                choices=["bof", "dotnet", "file"],
                default_value="file",
                description="Item type (bof = Beacon Object File, dotnet = .NET assembly, file = arbitrary)",
                parameter_group_info=[ParameterGroupInfo(required=False, ui_position=3)],
            ),
            CommandParameter(
                name="item_data",
                type=ParameterType.File,
                description="File to store (load action)",
                parameter_group_info=[ParameterGroupInfo(required=False, ui_position=4)],
            ),
        ]

    async def parse_arguments(self):
        if len(self.command_line) > 0 and self.command_line[0] == "{":
            self.load_args_from_json_string(self.command_line)
        else:
            # data-store list | data-store unload <name>
            parts = self.command_line.strip().split(None, 1)
            if parts and parts[0] in ("list", "unload"):
                self.add_arg("action", parts[0])
                if len(parts) > 1:
                    self.add_arg("item_name", parts[1])
                else:
                    self.add_arg("item_name", "")
            else:
                raise Exception("Usage: data-store list | data-store unload <name> | data-store load (UI)")


class DataStoreCommand(CommandBase):
    cmd = "data_store"
    needs_admin = False
    help_cmd = "data-store load"
    description = "Store post-ex items (BOFs, .NET assemblies, arbitrary files) on the agent; repeat executions never re-transfer the payload (CS data-store semantics)"
    version = 1
    supported_ui_features = []
    author = "@Lavender-exe"
    attackmapping = []
    argument_class = DataStoreArguments
    attributes = CommandAttributes(
        builtin=False,
        supported_os=[SupportedOS.Windows],
    )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID, Success=True,
        )
        action = taskData.args.get_arg("action")
        item_name = taskData.args.get_arg("item_name") or ""
        item_type = taskData.args.get_arg("item_type") or "file"
        file_id = taskData.args.get_arg("item_data")

        if action == "load":
            if not file_id:
                response.Success = False
                response.Error = "load requires a file"
                return response
            file_content = await SendMythicRPCFileGetContent(MythicRPCFileGetContentMessage(
                AgentFileId=file_id,
            ))
            if not file_content.Success:
                response.Success = False
                response.Error = f"Failed to get file content: {file_content.Error}"
                return response
            # name defaults to the uploaded file name (CS: "If the name is
            # omitted, then the file name is used")
            if not item_name:
                search = await SendMythicRPCFileSearch(MythicRPCFileSearchMessage(
                    CallbackID=taskData.Callback.ID,
                    LimitByCallback=False,
                    Filename="",
                ))
                if search.Success:
                    match = next((f for f in search.Files if f.AgentFileId == file_id), None)
                    if match:
                        item_name = match.Filename
            if not item_name:
                response.Success = False
                response.Error = "load requires an item name (upload a named file)"
                return response
            taskData.args.add_arg(
                "item_data", base64.b64encode(file_content.Content).decode(), ParameterType.String
            )
            taskData.args.add_arg("item_name", item_name)
            response.DisplayParams = f"load {item_name} [{item_type}]"
        elif action == "unload":
            response.DisplayParams = f"unload {item_name}"
        else:
            response.DisplayParams = "list data store"
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
