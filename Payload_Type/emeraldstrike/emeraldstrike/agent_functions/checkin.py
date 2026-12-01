from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *


class CheckinArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = []

    async def parse_arguments(self):
        self.load_args_from_json_string(self.command_line)


class CheckinCommand(CommandBase):
    cmd = "checkin"
    needs_admin = False
    help_cmd = "checkin"
    description = "Force an immediate callback cycle: the agent skips its next sleep and calls home right away (CS checkin semantics)"
    version = 1
    supported_ui_features = []
    author = "@Lavender-exe"
    attackmapping = ["T1095"]
    argument_class = CheckinArguments
    attributes = CommandAttributes(
        builtin=False,
        supported_os=[SupportedOS.Windows],
    )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID, Success=True,
        )
        response.DisplayParams = "forcing checkin"
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
