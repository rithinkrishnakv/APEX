"""APEX terminal UI — zero dependencies, pure ANSI.

Design language mirrors the APEX logo: a blue hexagon emblem with a
cyan ``A``. Readability first: clear hierarchy, generous spacing,
aligned tables, plain-language summaries.

Degrades gracefully, PwnPal-style:
- ``NO_COLOR`` env, ``TERM=dumb``, ``--plain`` or ``--no-color`` -> no ANSI.
- Non-TTY stdout (pipes, CI, redirects) -> the exact plain output
  scripts already parse; no banner, no spinner.
- ``--color always`` forces the pretty UI (tests / screenshots).
- Spinner writes to stderr only, and only on a real TTY.
"""
from __future__ import annotations

import os
import shutil
import sys
import textwrap
import threading
import time
from types import TracebackType
from typing import ClassVar, TextIO

from apex import __version__

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
BLUE = "\033[94m"       # logo hexagon
CYAN = "\033[96m"       # logo A highlight
CYAN_DEEP = "\033[36m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
WHITE = "\033[97m"
GREY = "\033[90m"

STATE_COLORS = {"CONFIRMED": RED, "LIKELY": YELLOW,
                "UNPROVEN": GREY, "FALSE_POSITIVE": GREEN}
STATE_ICONS = {"CONFIRMED": "✘", "LIKELY": "◆",
               "UNPROVEN": "?", "FALSE_POSITIVE": "✔"}
# Plain-language meaning of each state, for summary lines.
STATE_MEANING = {
    "CONFIRMED": "proven cross-session access — act on these",
    "LIKELY": "strong evidence — validate by hand",
    "UNPROVEN": "signal only — not enough evidence",
    "FALSE_POSITIVE": "ruled out",
}

# Hexagon emblem: half-block art generated offline from
# assets/apex-logo.png (34x18 cells, palette-quantised). Each row is
# (top, bottom); a space is transparent, any other char's codepoint
# minus 0x100 indexes _LOGO_PALETTE (1-based). No image dependencies.
_LOGO_PALETTE = [(51, 204, 255), (0, 102, 204), (0, 153, 255), (0, 204, 255), (0, 255, 255), (102, 255, 255), (0, 153, 204), (0, 51, 153), (0, 102, 153), (51, 102, 255), (51, 153, 255), (51, 102, 204), (0, 102, 255), (0, 51, 204), (0, 51, 102), (51, 51, 204), (51, 51, 153), (0, 153, 153), (0, 51, 255), (0, 0, 102), (51, 51, 102), (51, 102, 153), (153, 204, 255), (153, 255, 255), (102, 153, 204), (102, 204, 255), (51, 0, 102), (0, 0, 51), (0, 51, 51), (102, 204, 204), (51, 255, 255), (51, 153, 204), (51, 102, 102), (51, 153, 153), (0, 102, 102), (0, 204, 204), (102, 153, 153), (0, 0, 0), (51, 0, 153)]
_LOGO_ROWS = [
    ('', '                āā') ,
    ('              ăĄĆāăć', '             ĂĄąāĄăăĂ') ,
    ('           ĈĂăăĂāċĈăăĂĎ', '          ĈĂăĉĈĊāāČĈĂčĂĈ') ,
    ('         ĈččďđČĂăăĂČđĈččĈ', '       ĉĎčĎďĐĎĈĎăčĎĈĎđďĎčĎĒ') ,
    ('      ĂĂĎďđĐĈĈĈĈčĂĈĈĈĈĐĕĈēĂć', '    ĄĂēĎĔđĈďďďĈĈČĂĈĈďďĈđđĔĎēĂĄ') ,
    ('   ĄčĎĈĕđďďďďďďĈėęĈďďďďďĈđěĈēč', '   ćĂĔđĈďďďďďďďĖĘĚđďďďďďďďđđĈĂ') ,
    ('   ćĎĈđĔďďďďďďďĞĆğĠďďďďďďďďđĈĂ', ' ă  ĎĈĕĜďĝďďďĜĖąğĄĄġĔďďďďďďđĈĂ ăă') ,
    ('  Ď ĎĈĕĜĜĜĝĝĜĕāąğĄĄĠďďďďďďĔđĈĂ Ď', '  ĎĂĂĈĕĜĜĜĜĝĜĢĄąģĉĄĄĖĜďĝĝĔĔđĈĂĂ') ,
    ('Ă  ĂčĈĕĜĜĜĜĜďĄĄĤĜĝĄĄćĝĜĜĜĜĔđĎčĂ  Ă', 'Ĉ  ĂčĈěĜĜĜĜĜćăĄďĜĜĉĄăĉĜĜĜĜĜđĂčĂ ĈĈ') ,
    (' Ĉ ăĄĂěĜĜĜĜďăăćĜĝĜĜćăăďĜĜĜĜđĂĄĂĎĈ', '  ĎăĄĂěĜĜĜĜĂčăĝĜĥĖĦģăčĉĜĜĜĜħĂĄĂĈ') ,
    ('Ĉ  ĂčĎěĜĜĜĉččĉĦġğāĝĦĂččďĜĜĜěĂčĎ  Ĉ', 'Ĉ   čĈěĜĜĝĂččĜĜāąăĂĦďčēĂĜĜĜěĎč Ĉ') ,
    ('Ĉ  ĈĂĈěĜĜĈĎčĈĦćĄĉĉăďĦĎĎĎďĜĜěĈĂď  Ĉ', 'ćĈ ĈĎĈěĜďĎĎĎĦďćģćďďĂĝĜĎĎĎĜĜěĈĎ  Ĉć') ,
    (' ć  ĎĈěĜĎĎĎĔĜďďčăďďďďĦĈĎĎĈĜěĈĎ Ĕć', '  ĂĈĎĈěĈēĎĔĦĜďĂĂĂďďďĜĜĜďĎēďħĈĎĈć') ,
    ('   ĂĂĈđčĈĜĦĜďĈĈĎĎďďďďĜĜĦĜĎĂđĈĂĂ', '   ĄčĎĈďħĔĜďďďĈĈĈĜĜĜĜďĜĜĔěĈĈĎĂć') ,
    ('    ăĂĎĎĈđđďďďďĈĈĜĜĔĔĔďđđĈĎĎĂĄ', '      ĂĈĎĈĈđĈďďďĈďďĔďĈđĈĂĎĈĉ') ,
    ('       ĉĈĎĂĈđĐĈĈĈďďĈĐĈĉčĎĈĉ', '         ďĎčĂĈĐĎĎĎĎĐĉččĈĔ') ,
    ('           ĈčăĂĎĊĊĎĂăĂĈ', '             ĂăăċăăăĂ') ,
    ('               ĄğĄă', 'ċă     Ġċćććăă  āċČăććăăćăĂ Ăăă') ,
]

def _fg(rgb: tuple[int, int, int]) -> str:
    return f"\033[38;2;{rgb[0]};{rgb[1]};{rgb[2]}m"


def _bg(rgb: tuple[int, int, int]) -> str:
    return f"\033[48;2;{rgb[0]};{rgb[1]};{rgb[2]}m"


def color_enabled(stream: TextIO | None = None, *, plain: bool = False,
                  no_color: bool = False, color: str = "auto") -> bool:
    """Decide whether ANSI colour is welcome on ``stream``."""
    if plain or no_color or color == "never":
        return False
    if "NO_COLOR" in os.environ or os.environ.get("TERM") == "dumb":
        return color == "always" and "NO_COLOR" not in os.environ
    if color == "always":
        return True
    out = stream if stream is not None else sys.stdout
    return bool(getattr(out, "isatty", lambda: False)())


def pretty_enabled(stream: TextIO | None = None, *, plain: bool = False,
                   json_mode: bool = False, color: str = "auto") -> bool:
    """Pretty cards/banner only for humans: TTY, or explicitly forced."""
    if plain or json_mode:
        return False
    if color == "always":
        return True
    out = stream if stream is not None else sys.stdout
    return bool(getattr(out, "isatty", lambda: False)())


class Style:
    """Tiny ANSI painter; every method is a no-op when disabled."""

    def __init__(self, enabled: bool = False, width: int | None = None) -> None:
        self.enabled = enabled
        cols = width or shutil.get_terminal_size((100, 24)).columns
        self.width = max(60, min(cols, 104))

    def paint(self, text: str, *codes: str) -> str:
        if not self.enabled or not codes:
            return text
        return "".join(codes) + text + RESET

    def title(self, text: str) -> str:
        return self.paint(text, BOLD, WHITE)

    def heading(self, text: str) -> str:
        return self.paint(f"▸ {text}", BOLD, CYAN)

    def accent(self, text: str) -> str:
        return self.paint(text, CYAN)

    def dim(self, text: str) -> str:
        return self.paint(text, DIM)

    def success(self, text: str) -> str:
        return self.paint(f"✔ {text}", GREEN)

    def warn(self, text: str) -> str:
        return self.paint(f"⚠ {text}", YELLOW)

    def error(self, text: str) -> str:
        return self.paint(f"✘ {text}", BOLD, RED)

    def badge(self, state: str) -> str:
        icon = STATE_ICONS.get(state, "◆")
        return self.paint(f"{icon} {state}", BOLD,
                          STATE_COLORS.get(state, CYAN))

    def kv(self, label: str, value: object, label_width: int = 24) -> str:
        """Aligned ``label   value`` row — the readability workhorse."""
        return f"{self.dim(label.ljust(label_width))} {value}"

    def banner(self) -> str:
        wordmark = [
            self.paint("APEX", BOLD, WHITE) + self.dim(f"  v{__version__}"),
            self.paint("Authorization Pentesting Explorer", CYAN),
            self.dim("evidence-first API authorization testing"),
            "",
            self.paint("BOLA · BFLA · tenant isolation", BLUE),
            self.paint("GraphQL · gRPC inventory · chains", BLUE),
            "",
            self.dim("a finding is CONFIRMED only with"),
            self.dim("reproducible ownership evidence"),
        ]
        lines: list[str] = []
        for i, row in enumerate(_LOGO_ROWS):
            art = self._logo_row(row)
            right = wordmark[i - 4] if 0 <= i - 4 < len(wordmark) else ""
            lines.append(f"  {art}   {right}".rstrip())
        return "\n".join(lines)

    def _logo_row(self, row: tuple[str, str]) -> str:
        top, bottom = row[0].ljust(34), row[1].ljust(34)
        out: list[str] = []
        for t, b in zip(top, bottom, strict=True):
            ti = 0 if t == " " else ord(t) - 0x100
            bi = 0 if b == " " else ord(b) - 0x100
            if not self.enabled:
                out.append("█" if ti and bi else "▀" if ti
                           else "▄" if bi else " ")
            elif ti and bi:
                out.append(_fg(_LOGO_PALETTE[ti - 1])
                           + _bg(_LOGO_PALETTE[bi - 1]) + "▀" + RESET)
            elif ti:
                out.append(_fg(_LOGO_PALETTE[ti - 1]) + "▀" + RESET)
            elif bi:
                out.append(_fg(_LOGO_PALETTE[bi - 1]) + "▄" + RESET)
            else:
                out.append(" ")
        return "".join(out).rstrip()

    def card(self, title: str, body: list[str], *, accent: str = BLUE) -> str:
        inner = self.width - 4
        head = f" {title} "
        top = "╭─" + head + "─" * max(0, self.width - 3 - len(head)) + "╮"
        lines = [self.paint(top, accent)]
        for raw in body:
            for piece in raw.splitlines() or [""]:
                for wrapped in self._wrap(piece, inner):
                    pad = inner - _visible_len(wrapped)
                    lines.append(self.paint("│ ", accent) + wrapped
                                 + " " * max(0, pad)
                                 + self.paint(" │", accent))
        lines.append(self.paint("╰" + "─" * (self.width - 2) + "╯", accent))
        return "\n".join(lines)

    def table(self, headers: list[str], rows: list[list[str]]) -> str:
        widths = [len(h) for h in headers]
        for row in rows:
            for i, cell in enumerate(row):
                widths[i] = max(widths[i], _visible_len(cell))
        while sum(widths) + 3 * len(widths) + 1 > self.width and max(widths) > 12:
            widths[widths.index(max(widths))] -= 1

        def fmt(cells: list[str], header: bool = False) -> str:
            parts = []
            for i, cell in enumerate(cells):
                text = _truncate(cell, widths[i])
                pad = widths[i] - _visible_len(text)
                if header:
                    text = self.paint(text, BOLD, CYAN)
                parts.append(text + " " * pad)
            return "  ".join(parts).rstrip()

        rule = self.paint("─" * min(self.width,
                                     sum(widths) + 3 * len(widths) - 2), GREY)
        return "\n".join([fmt(headers, header=True), rule,
                          *[fmt(r) for r in rows]])

    def _wrap(self, raw: str, width: int) -> list[str]:
        if not raw:
            return [""]
        if _visible_len(raw) <= width:
            return [raw]
        return textwrap.wrap(raw, width=width, replace_whitespace=False,
                             drop_whitespace=True) or [raw[:width]]


def _visible_len(text: str) -> int:
    length, i = 0, 0
    while i < len(text):
        if text[i] == "\033":
            end = text.find("m", i)
            i = len(text) if end == -1 else end + 1
        else:
            length += 1
            i += 1
    return length


def _truncate(text: str, width: int) -> str:
    if _visible_len(text) <= width:
        return text
    out, shown, i = [], 0, 0
    while i < len(text) and shown < width - 1:
        if text[i] == "\033":
            end = text.find("m", i)
            end = len(text) if end == -1 else end + 1
            out.append(text[i:end])
            i = end
        else:
            out.append(text[i])
            shown += 1
            i += 1
    return "".join(out) + "…" + (RESET if "\033" in text else "")


class Spinner:
    """Hexagon spinner on stderr; silent unless stderr is a real TTY.

    No-op when disabled, daemon thread, always clears its line, never
    writes to stdout (JSON/SARIF stay pure).
    """

    FRAMES: ClassVar[list[str]] = ["⬡", "⬢", "⬡", "⬢"]

    def __init__(self, label: str = "scanning", *, enabled: bool = False,
                 stream: TextIO | None = None) -> None:
        self.label = label
        self.stream = stream if stream is not None else sys.stderr
        self.enabled = enabled and bool(
            getattr(self.stream, "isatty", lambda: False)())
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __enter__(self) -> Spinner:
        if self.enabled:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        return self

    def __exit__(self, exc_type: type[BaseException] | None,
                 exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1)
            self.stream.write("\r\033[K")
            self.stream.flush()

    def _spin(self) -> None:
        i = 0
        while not self._stop.is_set():
            frame = self.FRAMES[i % len(self.FRAMES)]
            self.stream.write(f"\r{BLUE}{frame}{RESET} {self.label}…")
            self.stream.flush()
            i += 1
            time.sleep(0.18)
