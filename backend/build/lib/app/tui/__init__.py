"""Interactive SusDuck terminal application."""


def launch_tui() -> int:
    from .app import SusDuckApp

    SusDuckApp().run()
    return 0


__all__ = ["launch_tui"]

