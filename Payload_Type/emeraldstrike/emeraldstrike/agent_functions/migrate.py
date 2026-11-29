from mythic_container.MythicCommandBase import *
from mythic_container.MythicRPC import *


class MigrateArguments(TaskArguments):
    def __init__(self, command_line, **kwargs):
        super().__init__(command_line, **kwargs)
        self.args = [
            CommandParameter(
                name="pid",
                type=ParameterType.Number,
                description="Target process ID to migrate into",
                parameter_group_info=[ParameterGroupInfo(required=True)],
            ),
        ]

    async def parse_arguments(self):
        if len(self.command_line) > 0 and self.command_line[0] == "{":
            self.load_args_from_json_string(self.command_line)
        else:
            raise Exception("Require JSON arguments.\n\tUsage: {}".format(MigrateCommand.help_cmd))


class MigrateCommand(CommandBase):
    # P2 W3: migrate re-delivers the agent's own mapped image into a target
    # process as [RDI bootstrap][16-byte descriptor][XOR image] via
    # OpenProcess -> VirtualAllocEx(RW) -> WriteProcessMemory ->
    # VirtualProtectEx(RX) -> CreateRemoteThread. Zero RWX in the target;
    # the migrated DLL re-checkins with the SAME embedded config uuid, so
    # the server updates the existing callback.
    #
    # CFG caveat (frozen decision): CreateRemoteThread fail-fasts on a
    # CFG-enabled target (0xC0000409); like shinject/CRT this is a
    # documented-plain primitive and the operator picks a non-CFG
    # sacrificial process.
    cmd = "migrate"
    needs_admin = False
    help_cmd = "migrate -pid <PID>"
    description = "Inject the agent's own DLL image into a remote process and start it (RDI bootstrap, zero RWX; the current beacon stops after)"
    version = 1
    supported_ui_features = []
    author = "@Lavender-exe"
    attackmapping = ["T1055"]
    argument_class = MigrateArguments
    attributes = CommandAttributes(
        builtin=False,
        supported_os=[SupportedOS.Windows],
    )

    async def create_go_tasking(self, taskData: PTTaskMessageAllData) -> PTTaskCreateTaskingMessageResponse:
        response = PTTaskCreateTaskingMessageResponse(
            TaskID=taskData.Task.ID, Success=True,
        )
        pid = taskData.args.get_arg("pid")
        response.DisplayParams = f"PID {pid}"
        return response

    async def process_response(self, task: PTTaskMessageAllData, response: any) -> PTTaskProcessResponseMessageResponse:
        return PTTaskProcessResponseMessageResponse(TaskID=task.Task.ID, Success=True)