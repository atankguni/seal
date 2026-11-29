import tkinter
from collections.abc import Callable

class DnDEvent:
    """Passed to drop handlers. `data` is a Tcl list of the dropped paths."""

    data: str
    action: str
    widget: tkinter.Misc

class DnDWrapper:
    """Mixin adding drop-target methods to a Tk widget or window."""

    def drop_target_register(self, *dndtypes: str) -> None: ...
    def dnd_bind(
        self, sequence: str, func: Callable[[DnDEvent], object], add: str | None = ...
    ) -> str: ...

def require(tkroot: tkinter.Misc) -> str: ...
