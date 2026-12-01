from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *


class ArgueArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="command",
                type=ParameterType.String,
                description="Program name to spoof arguments for (e.g. cmd.exe)",
                parameter_group_info=[ParameterGroupInfo(required=False, ui_position=1)],
            ),
            CommandParameter(
                name="fake_args",
                type=ParameterType.String,
                description="Fake arguments to display for the program (empty = remove entry)",
                parameter_group_info=[ParameterGroupInfo(required=False, ui_position=2)],
            ),
        ]

    async def parse_arguments(self):
        if len(self.command_line) > 0 and self.command_line[0] == "{":
            self.load_args_from_json_string(self.command_line)
        else:
            # CS semantics: argue [command] [fake arguments]
            #   bare argue          -> list entries
            #   argue <cmd> <args>  -> set entry
            #   argue <cmd>         -> remove entry
            parts = self.command_line.strip().split(None, 1)
            if not parts:
                self.add_arg("command", "")
                self.add_arg("fake_args", "")
            elif len(parts) == 1:
                self.add_arg("command", parts[0])
                self.add_arg("fake_args", "")
            else:
                self.add_arg("command", parts[0])
                self.add_arg("fake_args", parts[1])


class ArgueCommand(CommandBase):
    cmd = "argue"
    needs_admin = False
    help_cmd = 'argue notepad.exe "notepad.exe secret.txt"'
    description = "Spoof arguments for matching processes launched by the agent (CS per-program table; bare argue lists)"
    version = 2
    supported_ui_features = []
    author = "@Lavender-exe"
    attackmapping = ["T1564.010"]
    argument_class = ArgueArguments
    attributes = CommandAttributes(
        builtin=False,
        supported_os=[SupportedOS.Windows],
    )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID, Success=True,
        )
        command = taskData.args.get_arg("command") or ""
        fake_args = taskData.args.get_arg("fake_args") or ""
        if not command:
            response.DisplayParams = "list spoofed arguments"
        elif not fake_args:
            response.DisplayParams = f"remove argue entry: {command}"
        else:
            response.DisplayParams = f"{command} -> {fake_args}"
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)
