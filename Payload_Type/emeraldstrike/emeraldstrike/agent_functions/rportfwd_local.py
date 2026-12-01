from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *


class RportfwdLocalArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="action",
                type=ParameterType.ChooseOne,
                choices=["start", "stop"],
                default_value="start",
                description="Start or stop a local reverse port forward",
                parameter_group_info=[ParameterGroupInfo(required=True, ui_position=1)],
            ),
            CommandParameter(
                name="bind_port",
                type=ParameterType.Number,
                description="Port to listen on (on the target)",
                parameter_group_info=[ParameterGroupInfo(required=True, ui_position=2)],
            ),
            CommandParameter(
                name="forward_host",
                type=ParameterType.String,
                description="Host the TARGET itself connects to (onward relay is agent-side; no C2 data)",
                default_value="127.0.0.1",
                parameter_group_info=[ParameterGroupInfo(required=False, ui_position=3)],
            ),
            CommandParameter(
                name="forward_port",
                type=ParameterType.Number,
                description="Port on the forward host to relay to",
                parameter_group_info=[ParameterGroupInfo(required=False, ui_position=4)],
            ),
        ]

    async def parse_arguments(self):
        if len(self.command_line) > 0 and self.command_line[0] == "{":
            self.load_args_from_json_string(self.command_line)
        else:
            # rportfwd_local <bind port> <forward host> <forward port>
            parts = self.command_line.strip().split()
            if len(parts) == 3:
                self.add_arg("action", "start")
                self.add_arg("bind_port", int(parts[0]))
                self.add_arg("forward_host", parts[1])
                self.add_arg("forward_port", int(parts[2]))
            elif len(parts) == 1:
                self.add_arg("action", "stop")
                self.add_arg("bind_port", int(parts[0]))
            else:
                raise Exception("Usage: rportfwd_local <bind port> <forward host> <forward port> | rportfwd_local stop <bind port>")


class RportfwdLocalCommand(CommandBase):
    cmd = "rportfwd_local"
    needs_admin = False
    help_cmd = "rportfwd_local 8081 10.5.99.6 7443"
    description = "Bind a port on the target and relay connections onward from the target itself (agent-side relay; traffic never rides the C2)"
    version = 1
    supported_ui_features = []
    author = "@Lavender-exe"
    attackmapping = ["T1572"]
    argument_class = RportfwdLocalArguments
    attributes = CommandAttributes(
        builtin=False,
        supported_os=[SupportedOS.Windows],
    )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID, Success=True,
        )
        action = taskData.args.get_arg("action")
        bind_port = taskData.args.get_arg("bind_port")
        forward_host = taskData.args.get_arg("forward_host") or "127.0.0.1"
        forward_port = taskData.args.get_arg("forward_port") or 0
        if action == "start":
            response.DisplayParams = f"bind {bind_port} -> {forward_host}:{forward_port} (agent-side)"
        else:
            response.DisplayParams = f"stop bind {bind_port}"
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
