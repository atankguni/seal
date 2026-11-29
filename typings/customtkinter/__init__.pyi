# Type stubs for the parts of CustomTkinter that Seal uses (checked against
# customtkinter 6.0.0). CustomTkinter ships no `py.typed` marker, so without
# these every widget would be `Any` and mypy couldn't check widget code.
#
# Options are keyword-only and spelled exactly as CustomTkinter accepts them,
# so a misspelled option or a wrong value type is a mypy error. Add options
# here (copied from CustomTkinter's own signatures) when the app needs them.

import tkinter
import tkinter.font
from collections.abc import Callable
from typing import Literal, overload

Color = str | tuple[str, str]
"""One color, or (light mode, dark mode)."""

State = Literal["normal", "disabled"]

class AppearanceModeTracker:
    update_loop_interval: int  # ms between checks for a light/dark mode switch

class ScalingTracker:
    update_loop_interval: int  # ms between checks for a screen scaling change

def set_appearance_mode(mode_string: Literal["system", "light", "dark"]) -> None: ...
def set_default_color_theme(color_string: str) -> None: ...

class CTkFont(tkinter.font.Font):
    def __init__(
        self,
        family: str | None = ...,
        size: int | None = ...,
        weight: Literal["normal", "bold"] = ...,
        slant: Literal["italic", "roman"] = ...,
        underline: bool = ...,
        overstrike: bool = ...,
    ) -> None: ...

Font = CTkFont | tuple[str, int] | tuple[str, int, str]

class CTk(tkinter.Tk):
    def __init__(self, fg_color: Color | None = ...) -> None: ...

class CTkBaseClass(tkinter.Frame):
    # Option names whose values Seal reads back.
    @overload  # type: ignore[override]
    def cget(self, attribute_name: Literal["text", "state", "placeholder_text"]) -> str: ...
    @overload
    def cget(self, attribute_name: Literal["text_color", "fg_color"]) -> Color: ...

class CTkFrame(CTkBaseClass):
    def __init__(
        self,
        master: tkinter.Misc,
        *,
        width: int = ...,
        height: int = ...,
        corner_radius: int | None = ...,
        border_width: int | None = ...,
        bg_color: Color = ...,
        fg_color: Color | None = ...,
        border_color: Color | None = ...,
    ) -> None: ...

class CTkLabel(CTkBaseClass):
    def __init__(
        self,
        master: tkinter.Misc,
        *,
        width: int = ...,
        height: int = ...,
        corner_radius: int | None = ...,
        bg_color: Color = ...,
        fg_color: Color | None = ...,
        text_color: Color | None = ...,
        text_color_disabled: Color | None = ...,
        text: str = ...,
        font: Font | None = ...,
        anchor: str = ...,
        wraplength: int = ...,
        justify: Literal["left", "center", "right"] = ...,
    ) -> None: ...
    def configure(  # type: ignore[override]
        self,
        *,
        text: str = ...,
        text_color: Color | None = ...,
        font: Font | None = ...,
        wraplength: int = ...,
    ) -> None: ...

class CTkButton(CTkBaseClass):
    def __init__(
        self,
        master: tkinter.Misc,
        *,
        width: int = ...,
        height: int = ...,
        corner_radius: int | None = ...,
        border_width: int | None = ...,
        bg_color: Color = ...,
        fg_color: Color | None = ...,
        hover_color: Color | None = ...,
        border_color: Color | None = ...,
        text_color: Color | None = ...,
        text_color_disabled: Color | None = ...,
        text: str = ...,
        font: Font | None = ...,
        state: State = ...,
        hover: bool = ...,
        command: Callable[[], object] | None = ...,
        anchor: str = ...,
    ) -> None: ...
    def configure(  # type: ignore[override]
        self,
        *,
        text: str = ...,
        state: State = ...,
        command: Callable[[], object] | None = ...,
    ) -> None: ...

class CTkEntry(CTkBaseClass):
    def __init__(
        self,
        master: tkinter.Misc,
        *,
        width: int = ...,
        height: int = ...,
        corner_radius: int | None = ...,
        border_width: int | None = ...,
        bg_color: Color = ...,
        fg_color: Color | None = ...,
        border_color: Color | None = ...,
        text_color: Color | None = ...,
        placeholder_text_color: Color | None = ...,
        textvariable: tkinter.Variable | None = ...,
        placeholder_text: str | None = ...,
        font: Font | None = ...,
        state: State | Literal["readonly"] = ...,
        show: str = ...,
    ) -> None: ...
    def configure(  # type: ignore[override]
        self,
        *,
        state: State | Literal["readonly"] = ...,
        show: str = ...,
        placeholder_text: str | None = ...,
    ) -> None: ...
    def get(self) -> str: ...
    def insert(self, index: int | Literal["end"], string: str) -> None: ...
    def delete(self, first_index: int, last_index: int | Literal["end"] | None = ...) -> None: ...

class CTkCheckBox(CTkBaseClass):
    def __init__(
        self,
        master: tkinter.Misc,
        *,
        width: int = ...,
        height: int = ...,
        text_color: Color | None = ...,
        text: str = ...,
        font: Font | None = ...,
        state: State = ...,
        command: Callable[[], object] | None = ...,
        variable: tkinter.BooleanVar | tkinter.IntVar | None = ...,
    ) -> None: ...
    def configure(self, *, state: State = ..., text: str = ...) -> None: ...  # type: ignore[override]
    def get(self) -> int | str: ...
    def select(self, from_variable_callback: bool = ...) -> None: ...
    def deselect(self, from_variable_callback: bool = ...) -> None: ...
    def toggle(self, event: int = ...) -> None: ...

class CTkSegmentedButton(CTkFrame):
    def __init__(
        self,
        master: tkinter.Misc,
        *,
        width: int = ...,
        height: int = ...,
        font: Font | None = ...,
        values: list[str] | None = ...,
        command: Callable[[str], object] | None = ...,
        state: State = ...,
    ) -> None: ...
    def configure(self, *, state: State = ..., values: list[str] = ...) -> None: ...  # type: ignore[override]
    def get(self) -> str: ...
    def set(
        self, value: str, from_variable_callback: bool = ..., from_button_callback: bool = ...
    ) -> None: ...

class CTkProgressBar(CTkBaseClass):
    def __init__(
        self,
        master: tkinter.Misc,
        *,
        width: int | None = ...,
        height: int | None = ...,
        progress_color: Color | None = ...,
        mode: Literal["determinate", "indeterminate"] = ...,
    ) -> None: ...
    def configure(self, *, mode: Literal["determinate", "indeterminate"] = ...) -> None: ...  # type: ignore[override]
    def get(self) -> float: ...
    def set(self, value: float, from_variable_callback: bool = ...) -> None: ...
    def start(self) -> None: ...
    def stop(self) -> None: ...
