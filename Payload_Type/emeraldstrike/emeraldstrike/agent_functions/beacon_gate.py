from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *


class BeaconGateArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="action",
                type=ParameterType.ChooseOne,
                choices=["enable", "disable"],
                description="Enable or disable BeaconGate at runtime (bare beacon_gate = status)",
                parameter_group_info=[ParameterGroupInfo(required=False, ui_position=1)],
            ),
        ]

    async def parse_arguments(self):
        if len(self.command_line) > 0 and self.command_line[0] == "{":
            self.load_args_from_json_string(self.command_line)
        else:
            parts = self.command_line.strip().split()
            if parts and parts[0] in ("enable", "disable"):
                self.add_arg("action", parts[0])
            elif not parts:
                self.add_arg("action", "status")
            else:
                raise Exception("Usage: beacon_gate [enable|disable]")


class BeaconGateCommand(CommandBase):
    cmd = "beacon_gate"
    needs_admin = False
    help_cmd = "beacon_gate [enable|disable]"
    description = "Change the use of BeaconGate at runtime to disable/enable the functionality (CS beacon_gate semantics)"
    version = 1
    supported_ui_features = []
    author = "@Lavender-exe"
    attackmapping = []
    argument_class = BeaconGateArguments
    attributes = CommandAttributes(
        builtin=False,
        supported_os=[SupportedOS.Windows],
    )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID, Success=True,
        )
        action = taskData.args.get_arg("action") or "status"
        response.DisplayParams = f"beacon_gate: {action}"
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
