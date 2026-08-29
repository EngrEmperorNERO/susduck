from __future__ import annotations

from rich.text import Text
from textual.widgets import Static


MASCOT_MARKUP = r"""[bold #ff8a1f]          .-----------.
        _/   S E C   \\\_
       /_____.---._____\\
          /  o o  \\
         (     >   )__
      .---\\  -  / /  )
     /  .---`---' /  /
    /__/  .-----. /_/
      |  /  S  /|  [bold #ffc14d]>>[/]
      | /_____/ |  [#ffc14d]shield[/]
      \\___V___/
        /_/ \\_\\[/]"""


def render_mascot() -> Text:
    return Text.from_markup(MASCOT_MARKUP)


class DefenderDuck(Static):
    """Original terminal-native SusDuck defender mascot."""

    def __init__(self, **kwargs: object) -> None:
        super().__init__(render_mascot(), id="mascot", **kwargs)
