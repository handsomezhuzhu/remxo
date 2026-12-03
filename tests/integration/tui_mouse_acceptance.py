#!/usr/bin/env python3
"""Real SGR mouse input through a Linux PTY, using only generated local fixtures.

The small terminal observer locates visible controls by text. Terminal contents
remain in memory and are never included in failures. No SSH server, Vault,
credential, user home, or external terminal library is needed.
"""

from __future__ import annotations

import codecs
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import struct
import sys
import tempfile
import termios
import time
import unicodedata
import unittest

from pty_acceptance import (
    _exit_code, _kill_and_reap, _poll_child, _stop_broker, _wait_for_echo_off, _write_all,
)


class MouseFailure(AssertionError):
    """Fixed diagnostics only: never append a terminal transcript."""


class Screen:
    """Observe cursor-addressed UTF-8 output; retain terminal-cell coordinates."""

    CSI = re.compile(r"\x1b\[([0-?]*)([ -/]*)([@-~])")

    def __init__(self, columns: int, rows: int) -> None:
        self.columns, self.rows = columns, rows
        self.grid = [[" "] * columns for _ in range(rows)]
        self.x = self.y = 0
        self.saved = (0, 0)
        self.modes: dict[int, bool] = {}
        self.responses: list[bytes] = []
        self.pending = ""
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def _advance(self) -> None:
        self.y += 1
        if self.y >= self.rows:
            self.grid.pop(0)
            self.grid.append([" "] * self.columns)
            self.y = self.rows - 1

    def _put(self, character: str) -> None:
        width = 0 if unicodedata.combining(character) else (
            2 if unicodedata.east_asian_width(character) in ("W", "F") else 1
        )
        if width == 0:
            if self.x > 0:
                index = self.x - 1
                if not self.grid[self.y][index] and index:
                    index -= 1
                self.grid[self.y][index] += character
            return
        if self.x + width > self.columns:
            self.x = 0
            self._advance()
        self.grid[self.y][self.x] = character
        if width == 2:
            self.grid[self.y][self.x + 1] = ""
        self.x += width

    def _csi(self, parameters: str, command: str) -> None:
        private = parameters.startswith("?")
        if any(value and not value.isdecimal() for value in parameters.lstrip("?").split(";")):
            return
        values = [int(value or "0") for value in parameters.lstrip("?").split(";")]
        first = values[0] if values else 0
        distance = first or 1
        if private and command in ("h", "l"):
            for mode in values:
                self.modes[mode] = command == "h"
                if mode == 1049:
                    self.grid = [[" "] * self.columns for _ in range(self.rows)]
                    self.x = self.y = 0
        elif command in ("H", "f"):
            self.y = min(self.rows - 1, (first or 1) - 1)
            self.x = min(self.columns - 1, ((values[1] if len(values) > 1 else 1) or 1) - 1)
        elif command == "A":
            self.y = max(0, self.y - distance)
        elif command == "B":
            self.y = min(self.rows - 1, self.y + distance)
        elif command == "C":
            self.x = min(self.columns - 1, self.x + distance)
        elif command == "D":
            self.x = max(0, self.x - distance)
        elif command == "G":
            self.x = min(self.columns - 1, distance - 1)
        elif command == "d":
            self.y = min(self.rows - 1, distance - 1)
        elif command in ("E", "F"):
            self.y = min(self.rows - 1, self.y + distance) if command == "E" else max(0, self.y - distance)
            self.x = 0
        elif command == "J":
            if first in (2, 3):
                self.grid = [[" "] * self.columns for _ in range(self.rows)]
            elif first == 0:
                self.grid[self.y][self.x:] = [" "] * (self.columns - self.x)
                for row in range(self.y + 1, self.rows):
                    self.grid[row] = [" "] * self.columns
            elif first == 1:
                for row in range(self.y):
                    self.grid[row] = [" "] * self.columns
                self.grid[self.y][:self.x + 1] = [" "] * (self.x + 1)
        elif command == "K":
            start = 0 if first in (1, 2) else self.x
            end = self.columns if first in (0, 2) else self.x + 1
            self.grid[self.y][start:end] = [" "] * (end - start)
        elif command == "s":
            self.saved = (self.x, self.y)
        elif command == "u":
            self.x, self.y = self.saved
        elif command == "n" and first == 6 and not private:
            # Ratatui asks for DSR when restoring a suspended terminal. A real
            # terminal answers this query; the PTY fixture must do so as well.
            self.responses.append(
                f"\x1b[{self.y + 1};{min(self.x, self.columns - 1) + 1}R".encode("ascii")
            )

    def feed(self, data: bytes) -> None:
        self.pending += self.decoder.decode(data)
        index = 0
        while index < len(self.pending):
            character = self.pending[index]
            if character == "\x1b":
                tail = self.pending[index:]
                if len(tail) < 2:
                    break
                if tail.startswith("\x1b["):
                    match = self.CSI.match(tail)
                    if match is None:
                        break
                    # Color parameters may use colon syntax; colors do not
                    # change coordinates and are deliberately not inspected.
                    if match[3] != "m":
                        self._csi(match[1], match[3])
                    index += match.end()
                    continue
                if tail.startswith("\x1b]"):
                    ends = [position for marker in ("\x07", "\x1b\\") if (position := tail.find(marker)) >= 0]
                    if not ends:
                        break
                    end = min(ends)
                    index += end + (2 if tail[end] == "\x1b" else 1)
                    continue
                if tail[1] in "()":
                    if len(tail) < 3:
                        break
                    index += 3
                    continue
                if tail[1] == "7":
                    self.saved = (self.x, self.y)
                elif tail[1] == "8":
                    self.x, self.y = self.saved
                index += 2
                continue
            if character == "\r":
                self.x = 0
            elif character == "\n":
                self._advance()
            elif character == "\b":
                self.x = max(0, self.x - 1)
            elif character == "\t":
                self.x = min(self.columns - 1, (self.x // 8 + 1) * 8)
            elif ord(character) >= 32 and character != "\x7f":
                self._put(character)
            index += 1
        self.pending = self.pending[index:]

    def find(self, text: str, *, row: int | None = None, max_x: int | None = None,
             plain_save: bool = False) -> tuple[int, int] | None:
        for y in range(self.rows) if row is None else [row]:
            characters, columns = [], []
            for x, cell in enumerate(self.grid[y]):
                for character in cell:
                    characters.append(character)
                    columns.append(x)
            line = "".join(characters)
            for match in re.finditer(re.escape(text), line):
                x = columns[match.start()]
                if max_x is not None and x >= max_x:
                    continue
                if plain_save and line[match.end():].lstrip().startswith("&"):
                    continue
                return x, y
        return None


class MouseSession:
    def __init__(self, binary: str, config: Path, arguments: list[str], environment: dict[str, str],
                 directory: Path) -> None:
        self.screen = Screen(120, 36)
        self.raw = bytearray()
        self.status: int | None = None
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 120, 0, 0))
                os.chdir(directory)
                os.execve(binary, [binary, "--config", str(config), *arguments], environment)
            except BaseException:
                os._exit(127)

    def close(self) -> None:
        self.status = _kill_and_reap(self.pid, self.status)
        os.close(self.fd)

    def pump(self, timeout: float = 0.05) -> bool:
        if self.status is None:
            self.status = _poll_child(self.pid)
        readable, _, _ = select.select([self.fd], [], [], timeout)
        if not readable:
            return False
        try:
            data = os.read(self.fd, 65536)
        except OSError as error:
            if error.errno == errno.EIO:
                return False
            raise
        self.raw.extend(data)
        if len(self.raw) > 2 * 1024 * 1024:
            raise MouseFailure("mouse fixture exceeded its terminal output bound")
        self.screen.feed(data)
        while self.screen.responses:
            _write_all(self.fd, self.screen.responses.pop(0))
        return bool(data)

    def wait(self, predicate, stage: str, timeout: float = 8) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.pump()
            if predicate():
                return
            if self.status is not None:
                raise MouseFailure(f"{stage}: terminal child exited before expected state")
        raise MouseFailure(f"{stage}: expected terminal state was not observed")

    def visible(self, text: str, **options) -> bool:
        return self.screen.find(text, **options) is not None

    def text(self, text: str, **options) -> tuple[int, int]:
        point = self.screen.find(text, **options)
        if point is None:
            raise MouseFailure("mouse fixture expected a visible control")
        return point

    def send(self, data: bytes) -> None:
        _write_all(self.fd, data)

    def click(self, point: tuple[int, int]) -> None:
        x, y = point
        self.send(f"\x1b[<0;{x + 1};{y + 1}M\x1b[<0;{x + 1};{y + 1}m".encode("ascii"))

    def click_text(self, text: str, **options) -> None:
        self.click(self.text(text, **options))

    def wheel(self, point: tuple[int, int], count: int) -> None:
        x, y = point
        self.send((f"\x1b[<65;{x + 1};{y + 1}M" * count).encode("ascii"))

    def resize(self, columns: int, rows: int) -> None:
        while self.pump(0):
            pass
        previous = self.screen
        self.screen = Screen(columns, rows)
        self.screen.modes = previous.modes.copy()
        self.screen.x = min(previous.x, columns - 1)
        self.screen.y = min(previous.y, rows - 1)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))

    def finish(self) -> None:
        self.wait(lambda: self.status is not None, "mouse fixture exit")
        while self.pump(0):
            pass
        if _exit_code(self.status) != 0:
            raise MouseFailure("mouse fixture terminal child failed")
        if self.screen.modes.get(1006) or self.screen.modes.get(1000):
            raise MouseFailure("mouse capture remained enabled after exit")
        if not self.screen.modes.get(25):
            raise MouseFailure("terminal cursor was not restored after exit")


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux PTY required")
class TuiMouseAcceptance(unittest.TestCase):
    def setUp(self) -> None:
        configured = os.environ.get("REMXO_BIN", "")
        self.binary = str(Path(configured).resolve())
        if not configured or not Path(self.binary).is_file() or not os.access(self.binary, os.X_OK):
            raise MouseFailure("REMXO_BIN must name the isolated executable under test")
        self.temporary = tempfile.TemporaryDirectory(prefix="remxo-mouse-acceptance-")
        self.root = Path(self.temporary.name)
        self.data = self.root / "data"
        self.data.mkdir(mode=0o700)
        self.config = self.data / "config.toml"
        contents = "version = 1\n[settings]\nlanguage = 'en'\nallow_ad_hoc = false\n"
        for number in range(1, 41):
            contents += (
                f"\n[hosts.mouse-{number:02}]\nnumber = {number}\ntransport = 'ssh'\n"
                f"ssh_alias = 'test-mouse-{number:02}'\nusername = 'test-user'\n"
                "platform = 'linux'\nshell = 'posix'\nauth = 'openssh-config'\n"
                "environment = 'mouse-fixture'\nraw_mode = 'allow'\napproval = 'never'\n"
            )
        self.config.write_text(contents)
        self.config.chmod(0o600)
        self.initial_config = self.config.read_bytes()
        self.calls = self.root / "fake-calls.jsonl"
        fake = self.root / "fake-ssh"
        fake.write_text(
            f"#!{sys.executable}\nimport json, os, sys\n"
            "with open(os.environ['REMXO_TEST_MOUSE_CALLS'], 'a') as output:\n"
            "    output.write(json.dumps(sys.argv[1:]) + '\\n')\n"
            "print('REMXO_MOUSE_SSH_READY', flush=True)\n"
            "sys.stdin.readline()\n"
            "print('REMXO_MOUSE_SSH_DONE', flush=True)\n"
        )
        fake.chmod(0o700)
        self.environment = {
            "HOME": str(self.root / "home"), "XDG_CONFIG_HOME": str(self.root / "xdg"),
            "XDG_RUNTIME_DIR": str(self.root / "runtime"), "TMPDIR": str(self.root),
            "PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
            "TERM": "xterm-256color", "NO_COLOR": "1", "REMXO_SSH": str(fake),
            "REMXO_TEST_MOUSE_CALLS": str(self.calls),
        }
        for name in ("home", "xdg", "runtime"):
            (self.root / name).mkdir(mode=0o700)
        self.sessions: list[MouseSession] = []
        self.addCleanup(self.cleanup)

    def cleanup(self) -> None:
        for session in self.sessions:
            session.close()
        _stop_broker(self.data)
        self.temporary.cleanup()

    def session(self, arguments: list[str]) -> MouseSession:
        session = MouseSession(self.binary, self.config, arguments, self.environment, self.root)
        self.sessions.append(session)
        return session

    def test_vertical_sidebar_keyboard_and_pointer_focus(self) -> None:
        session = self.session(["tui"])
        session.wait(lambda: session.visible("mouse-02") and session.visible("Navigation:"), "keyboard host list")
        session.send(b"\x1b[B")
        session.wait(lambda: session.visible("No active tunnels."), "sidebar Down changes page")
        self.assertFalse(self.calls.exists(), "sidebar navigation unexpectedly ran SSH")
        session.send(b"\x1b[A")
        session.wait(lambda: session.visible("mouse-02"), "sidebar Up returns to hosts")

        def connect_selected(number: int, count: int) -> None:
            start = len(session.raw)
            session.click_text("Connect")
            session.wait(lambda: b"REMXO_MOUSE_SSH_READY" in session.raw[start:], "focus-selected SSH")
            calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
            self.assertTrue(len(calls) == count and f"test-mouse-{number:02}" in calls[-1],
                            "keyboard or pointer focus selected the wrong fixture host")
            session.send(b"return\n")
            session.wait(lambda: session.screen.modes.get(1006) and session.visible("Connect"),
                         "focus-selected SSH return")

        session.send(b"\x1b[C\x1b[B")
        connect_selected(2, 1)
        # Enter in the sidebar enters the content. It must not connect the
        # selected host; Down selects host three for an explicit button action.
        session.send(b"\x1b[D\r\x1b[B")
        connect_selected(3, 2)
        session.send(b"\x1b[D\x1b[B\x1b[B")
        session.wait(lambda: session.visible("No tasks yet."), "Left restores sidebar page navigation")
        session.send(b"\x1b[C\x1b[D\x1b[A")
        session.wait(lambda: session.visible("No active tunnels."), "Right enters content and Left returns")

        # Move from content to a sidebar with the pointer, then back to the
        # list. Subsequent arrow keys must follow the area actually clicked.
        session.send(b"\x1b[C")
        session.wait(lambda: session.visible("Sessions · content"), "content focus before sidebar click")
        session.click_text("Hosts", max_x=24)
        session.wait(lambda: session.visible("mouse-02"), "pointer sidebar from content")
        session.send(b"\x1b[B")
        session.wait(lambda: session.visible("No active tunnels."), "sidebar click restores navigation focus")
        session.click_text("Hosts", max_x=24)
        session.wait(lambda: session.visible("mouse-02"), "pointer returns to host list")
        session.click_text("mouse-02", max_x=70)
        session.send(b"\x1b[B")
        connect_selected(3, 3)

        session.send(b"\x1b[D7")
        session.wait(lambda: session.visible("Language:") and session.visible("Timeout:"), "settings sidebar")
        session.send(b"\r")
        session.wait(lambda: session.visible("Settings · content"), "Enter enters settings content")
        self.assertTrue(self.config.read_bytes() == self.initial_config,
                        "sidebar Enter unexpectedly changed settings")
        session.send(b"1")
        session.wait(lambda: session.visible("mouse-02"), "sidebar Enter does not edit settings")
        self.assertTrue(self.config.read_bytes() == self.initial_config,
                        "sidebar Enter unexpectedly changed settings")

        session.resize(80, 30)
        session.wait(lambda: session.visible("1 Hosts"), "horizontal navigation after resize")
        session.send(b"\x1b[C")
        session.wait(lambda: session.visible("No active tunnels."), "narrow Right changes page")
        session.send(b"\x1b[D")
        session.wait(lambda: session.visible("mouse-02"), "narrow Left returns to hosts")
        session.send(b"q")
        session.finish()
        self.assertTrue(self.config.read_bytes() == self.initial_config,
                        "keyboard focus regression changed the saved configuration")

    def test_main_mouse_navigation_unicode_search_scroll_and_capture_lifecycle(self) -> None:
        session = self.session(["tui"])
        session.wait(lambda: session.visible("mouse-02"), "host list")
        self.assertTrue(session.screen.modes.get(1006), "SGR mouse capture was not enabled")
        session.click_text("Tasks", max_x=24)
        session.wait(lambda: session.visible("No tasks yet."), "mouse page navigation")
        session.click_text("Hosts", max_x=24)
        session.wait(lambda: session.visible("mouse-02"), "mouse return to hosts")

        session.click_text("Search")
        session.send("鼠2".encode())
        session.wait(lambda: session.visible("鼠2"), "Unicode search entry")
        x, y = session.text("鼠2")
        session.click((x + 2, y))
        session.send("标".encode())
        session.wait(lambda: session.visible("鼠标2"), "mouse search cursor at a wide character")
        session.click_text("Clear")
        session.wait(lambda: session.visible("mouse-02") and not session.visible("鼠标2"), "mouse clear search")

        session.wheel(session.text("mouse-02"), 9)
        session.wait(lambda: not session.visible("mouse-01") and session.visible("mouse-28"),
                     "mouse wheel list offset")
        visible = [(number, session.screen.find(f"mouse-{number:02}", max_x=70)) for number in range(1, 41)]
        candidates = [(number, point) for number, point in visible if point is not None]
        self.assertTrue(candidates, "mouse wheel left no visible host rows")
        # Select the first visible row after scrolling, rather than the row
        # selected by the wheel, so an ignored click cannot satisfy this check.
        number, point = min(candidates)
        self.assertTrue(number >= 15, "mouse wheel did not expose rows beyond the initial viewport")
        session.click(point)
        connect = session.text("Connect")
        session.click_text("Help")
        session.wait(lambda: session.visible("Close help"), "mouse help")
        session.click(connect)
        session.click_text("Close help")
        session.wait(lambda: not session.visible("Close help") and session.visible("Connect"), "mouse help close")
        self.assertFalse(self.calls.exists(), "row or help-background clicks unexpectedly started SSH")

        prompt_start = len(session.raw)
        session.click_text("Unlock")
        session.wait(lambda: b"Master password: " in session.raw[prompt_start:], "hidden prompt suspension")
        prompt = bytes(session.raw[prompt_start:])
        self.assertTrue(prompt.find(b"\x1b[?1006l") < prompt.find(b"Master password: ") and b"\x1b[?1006l" in prompt,
                        "mouse capture was not disabled before the hidden prompt")
        _wait_for_echo_off(session.fd, time.monotonic() + 8)
        self.assertFalse(session.screen.modes.get(1006), "hidden prompt returned before cancellation input")
        session.send(b"\x1b")
        session.wait(lambda: session.screen.modes.get(1006) and session.visible("Connect"), "hidden prompt return")

        ssh_start = len(session.raw)
        session.click_text("Connect")
        session.wait(lambda: b"REMXO_MOUSE_SSH_READY" in session.raw[ssh_start:], "explicit mouse SSH")
        ssh = bytes(session.raw[ssh_start:])
        self.assertTrue(b"\x1b[?1006l" in ssh and ssh.find(b"\x1b[?1006l") < ssh.find(b"REMXO_MOUSE_SSH_READY"),
                        "mouse capture was not disabled before inherited-stdio SSH")
        self.assertFalse(session.screen.modes.get(1006), "SSH retained SGR capture")
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertTrue(len(calls) == 1 and f"test-mouse-{number:02}" in calls[0],
                        "mouse row selection did not connect to the selected fixture")
        session.send(b"return\n")
        session.wait(lambda: session.screen.modes.get(1006) and session.visible("Connect"), "SSH return capture")
        session.send(b"q")
        session.finish()
        self.assertTrue(self.config.read_bytes() == self.initial_config, "monitoring mouse flow changed configuration")

    def test_wizard_mouse_field_cursor_scroll_and_modal_safety(self) -> None:
        session = self.session(["host", "edit", "mouse-01"])
        session.wait(lambda: session.visible("Username (optional)"), "host edit form")
        session.click_text("Username (optional)")
        session.send(b"\x0c" + "鼠-user".encode())
        session.wait(lambda: session.visible("鼠-user"), "mouse input focus")
        x, y = session.text("鼠-user")
        session.click((x + 2, y))
        session.send("标".encode())
        session.wait(lambda: session.visible("鼠标-user"), "wizard mouse cursor at a wide character")

        session.click_text("03 Review & save")
        session.wheel((x, y), 6)
        session.wait(lambda: session.visible("Exit") and session.visible("Save", plain_save=True), "wizard mouse scroll")
        save = session.text("Save", plain_save=True)
        session.click_text("Exit")
        session.wait(lambda: session.visible("Leave host setup"), "wizard mouse exit modal")
        session.click(save)
        session.click_text("Cancel")
        session.wait(lambda: not session.visible("Leave host setup"), "wizard mouse modal cancel")
        self.assertTrue(self.config.read_bytes() == self.initial_config, "wizard modal background click saved the draft")
        session.click_text("01 Connection")
        session.wait(lambda: session.visible("鼠标-user"), "cancelled exit preserves draft")
        session.click_text("03 Review & save")
        session.wheel((x, y), 6)
        session.wait(lambda: session.visible("Exit"), "wizard review after return")
        session.click_text("Exit")
        session.wait(lambda: session.visible("Leave host setup"), "wizard discard modal")
        session.click_text("Discard")
        session.finish()
        self.assertTrue(self.config.read_bytes() == self.initial_config, "discarded mouse edit changed the saved host")
        self.assertFalse(self.calls.exists(), "wizard mouse focus or modal clicks unexpectedly ran SSH")
        self.assertFalse((self.data / "vault.json").exists(), "mouse edit fixture unexpectedly created a Vault")


if __name__ == "__main__":
    unittest.main(verbosity=2)
