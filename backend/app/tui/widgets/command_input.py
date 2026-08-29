from textual.widgets import Input


class CommandInput(Input):
    """Single safe entry point for allowlisted SusDuck actions."""

    def __init__(self) -> None:
        super().__init__(
            placeholder="Type a command or ask SusDuck something",
            id="command-input",
        )

