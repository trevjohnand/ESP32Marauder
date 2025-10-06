#!/usr/bin/env python3
"""
Marauder AutoLogger — Omega Build v2.4

Automates a repeatable series of ESP32 Marauder scans/sniffs, captures all output,
and logs each cycle to paired JSONL/TXT files:
  marauder_log_YYYYMMDD_HHMMSS.jsonl
  marauder_log_YYYYMMDD_HHMMSS.txt

Key capabilities
----------------
* Robust serial reconnection with exponential backoff and signal-aware shutdown
* Structured JSONL logging alongside Eastern-time TXT transcripts with per-line timestamps
* Explicit ``stopscan`` after every command, heartbeat newlines during long silences,
  and optional idle cutoffs
* 15-second warm-up banner before each scan cycle plus per-command console banners
* Post-cycle reports that run ``list -a`` and ``list -c`` with per-cycle summaries
* Manual interface mode between cycles for ad-hoc commands or automatic restart after idle
* Junk ASCII-art style output is filtered while important firmware messages remain visible
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import queue
import re
import signal
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

try:  # pragma: no cover - dependency is required at runtime
    import serial
    from serial import SerialException
    from serial.tools import list_ports
    SERIAL_IMPORT_ERROR: Optional[ImportError] = None
except ImportError as exc:  # pragma: no cover - dependency is required at runtime
    serial = None  # type: ignore[assignment]
    SerialException = Exception  # type: ignore[assignment]
    list_ports = None  # type: ignore[assignment]
    SERIAL_IMPORT_ERROR = exc

APP_NAME = "Marauder AutoLogger"
BUILD_LABEL = "Omega Build v2.4"
VERSION = "2.4"

# Default command sequence and dwell times (seconds)
DEFAULT_COMMANDS: List[Tuple[str, float]] = [
    ("scanap", 45.0),
    ("scansta", 60.0),
    ("sniffprobe", 60.0),
    ("sniffbeacon", 30.0),
    ("sniffesp", 30.0),
    ("sniffraw", 20.0),
    ("sniffdeauth", 45.0),
    ("sniffpwn", 20.0),
]

DEFAULT_CYCLE_DELAY = 1800.0  # 30-minute downtime window before auto-restart
DEFAULT_PROMPT_TIMEOUT = 15.0
DEFAULT_IDLE_TIMEOUT = 0.0  # disabled unless > 0 provided
DEFAULT_POST_STOP_TIMEOUT = 5.0
DEFAULT_HEARTBEAT_INTERVAL = 30.0
DEFAULT_RECONNECT_MAX_DELAY = 60.0
DEFAULT_VERBOSITY = "info"
MAX_LOG_WRITE_FAILURES = 3

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_LOG_DIR = SCRIPT_DIR / "logs"

LOG_LEVELS = {
    "debug": 10,
    "info": 20,
    "warning": 30,
    "error": 40,
}

PORT_KEYWORDS = ("Silicon", "CH340", "CP210", "USB Serial", "ESP32", "Marauder")
MAC_RE = r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"
ASCII_ART_EXACT = {
    "ESP32 Marauder",
    "By: justcallmekoko",
    "v1.0.0",
}


@dataclass
class CommandConfig:
    """Represents a single CLI command and its maximum dwell time."""

    command: str
    duration: float

    @classmethod
    def from_entry(cls, entry: object) -> "CommandConfig":
        if isinstance(entry, dict):
            command = entry.get("command") or entry.get("cmd")
            duration = entry.get("duration") or entry.get("time") or entry.get("wait")
        elif isinstance(entry, (list, tuple)) and len(entry) == 2:
            command, duration = entry
        else:
            raise ValueError(f"Unsupported command entry format: {entry!r}")

        if not command or not isinstance(command, str):
            raise ValueError(f"Invalid command value in entry: {entry!r}")
        try:
            duration_value = float(duration)
        except (TypeError, ValueError):
            raise ValueError(f"Invalid duration for command '{command}': {duration!r}") from None

        if duration_value <= 0:
            raise ValueError(f"Duration for command '{command}' must be positive")
        return cls(command=command.strip(), duration=duration_value)


class CommandSerialError(RuntimeError):
    """Signals a serial failure tied to a specific command."""

    def __init__(self, command: str, original: SerialException) -> None:
        super().__init__(f"Serial error while executing '{command}': {original}")
        self.command = command
        self.original = original


class InputThread(threading.Thread):
    """Background line reader from stdin into a queue for manual mode."""

    def __init__(self, out_queue: "queue.Queue[str]"):
        super().__init__(daemon=True)
        self.out_queue = out_queue
        self._stop_evt = threading.Event()

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:  # pragma: no cover - interactive
        while not self._stop_evt.is_set():
            try:
                line = input()
            except EOFError:
                break
            except KeyboardInterrupt:
                # Let the main thread handle the signal
                continue
            self.out_queue.put(line)


class MarauderAutoLogger:
    """Automates ESP32 Marauder scanning, logging, and manual downtime operation."""

    def __init__(
        self,
        port: str,
        baud_rate: int,
        commands: Sequence[CommandConfig],
        cycle_delay: float,
        log_dir: str,
        prompt_timeout: float,
        idle_timeout: float,
        post_stop_timeout: float,
        heartbeat_interval: float,
        reconnect_max_delay: float,
        max_cycles: Optional[int],
        verbosity: str,
    ) -> None:
        self.port = port
        self.baud_rate = baud_rate
        self.commands = list(commands)
        self._command_names = {cfg.command.lower() for cfg in self.commands}
        self.cycle_delay = cycle_delay
        self.prompt_timeout = prompt_timeout
        self.idle_timeout = idle_timeout if idle_timeout and idle_timeout > 0 else None
        self.post_stop_timeout = max(0.0, post_stop_timeout)
        self.heartbeat_interval = heartbeat_interval if heartbeat_interval and heartbeat_interval > 0 else None
        self.reconnect_max_delay = reconnect_max_delay
        self.max_cycles = max_cycles if max_cycles and max_cycles > 0 else None

        try:
            self.console_level = LOG_LEVELS[verbosity.lower()]
        except KeyError as exc:
            raise ValueError(f"Unsupported verbosity level: {verbosity}") from exc

        self.stop_requested = False
        self.serial: Optional[serial.Serial] = None

        # Per-cycle logging state
        self.log_dir = os.fspath(Path(log_dir))
        os.makedirs(self.log_dir, exist_ok=True)
        self.jsonl_file: Optional[object] = None
        self.txt_file: Optional[object] = None
        self._log_write_failures = 0
        self._pending_log_paths: Optional[Tuple[str, str]] = None
        self._startup_banner_printed = False

        # Cycle metrics
        self._in_cycle = False
        self.seen_aps: set[str] = set()
        self.seen_clients: set[str] = set()
        self.channel_counts: Counter[str] = Counter()
        self.ap_signals: dict[str, int] = {}
        self.ap_labels: dict[str, str] = {}
        self.client_signals: dict[str, int] = {}
        self.client_labels: dict[str, str] = {}

        self._install_signal_handlers()

    # ------------------------------------------------------------------
    # Lifecycle helpers
    # ------------------------------------------------------------------
    def close(self) -> None:
        if self.serial and self.serial.is_open:
            try:
                self.serial.close()
            except SerialException:
                pass
            self.serial = None
        self._close_cycle_logs()

    def __enter__(self) -> "MarauderAutoLogger":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _install_signal_handlers(self) -> None:
        def handler(signum, _frame) -> None:
            self._log_status("info", f"Signal {signum} received. Preparing to shut down.")
            self.stop_requested = True

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, handler)
            except (ValueError, AttributeError):  # Signals not available in this context
                continue

    # ------------------------------------------------------------------
    # Logging helpers
    # ------------------------------------------------------------------
    def _make_log_base(self) -> str:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        return os.path.join(self.log_dir, f"marauder_log_{ts}")

    def _open_cycle_logs(self) -> None:
        base = self._make_log_base()
        jsonl_path = base + ".jsonl"
        txt_path = base + ".txt"
        self._log_write_failures = 0

        try:
            self.jsonl_file = open(jsonl_path, "a", encoding="utf-8")
            self.txt_file = open(txt_path, "a", encoding="utf-8")
            self._pending_log_paths = (jsonl_path, txt_path)
        except OSError as exc:
            self.jsonl_file = None
            self.txt_file = None
            raise RuntimeError(f"Unable to open log files in '{self.log_dir}': {exc}") from exc


    def _close_cycle_logs(self) -> None:
        try:
            self._write_event({"type": "cycle_log_close"})
        except Exception:
            pass

        for handle in (self.jsonl_file, self.txt_file):
            if handle:
                try:
                    handle.close()
                except OSError:
                    pass
        self.jsonl_file = None
        self.txt_file = None
        self._pending_log_paths = None

    def _utc_iso(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _eastern_offset_hours(dt_utc: datetime) -> int:
        dt_utc = dt_utc.astimezone(timezone.utc)
        year = dt_utc.year

        def nth_weekday(month: int, weekday: int, n: int) -> datetime:
            first = datetime(year, month, 1)
            first_weekday = first.weekday()
            delta = (weekday - first_weekday) % 7
            day = 1 + delta + 7 * (n - 1)
            return first.replace(day=day, hour=0, minute=0, second=0, microsecond=0)

        dst_start_local = nth_weekday(3, 6, 2).replace(hour=2)
        dst_start_utc = dst_start_local + timedelta(hours=5)

        dst_end_local = nth_weekday(11, 6, 1).replace(hour=2)
        dst_end_utc = dst_end_local + timedelta(hours=4)

        dt_naive = dt_utc.replace(tzinfo=None)

        if dst_start_utc <= dt_naive < dst_end_utc:
            return -4
        return -5

    def _now_local_str(self) -> str:
        now_utc = datetime.now(timezone.utc)
        offset_hours = self._eastern_offset_hours(now_utc)
        local_tz = timezone(timedelta(hours=offset_hours))
        local_time = now_utc.astimezone(local_tz)
        return local_time.strftime("%Y-%m-%d %H:%M:%S")

    def _should_filter_line(self, line: str) -> bool:
        stripped = line.strip()
        if not stripped:
            return False

        lower = stripped.lower()
        if lower.startswith("idle >"):
            return True

        normalized = stripped
        if normalized.startswith(">"):
            normalized = normalized[1:].lstrip()

        if normalized.startswith("#"):
            candidate = normalized.lstrip("#").strip().lower()
            if candidate in self._command_names or candidate == "stopscan":
                return True

        if stripped in ASCII_ART_EXACT:
            return True

        if not any(char.isalnum() for char in stripped):
            return True

        return False

    def _emit_banner_lines(self, lines: Sequence[str], event_type: str, extra: Optional[dict] = None) -> None:
        for line in lines:
            print(line)
            self._write_txt(line)
            if self.jsonl_file:
                payload = {"type": event_type, "line": line}
                if extra:
                    payload.update(extra)
                self._write_event(payload)

    def _emit_startup_banner(self) -> None:
        banner_lines = [
            APP_NAME,
            BUILD_LABEL,
            "-----Initializing Recon-----",
        ]
        if not self._startup_banner_printed:
            banner_lines.extend(
                [
                    "",
                    "Core Features",
                    "",
                    "Automatic Recon Cycles",
                    "",
                    "Each cycle runs all configured scan/sniff commands sequentially:",
                    "  scanap",
                    "  scansta",
                    "  sniffprobe (minimum 60s, adaptive +30s if >20 lines in 25s)",
                    "  sniffbeacon",
                    "  sniffesp",
                    "  sniffraw",
                    "  sniffdeauth",
                    "  sniffpwn",
                    "",
                    "After all commands, cycle ends and manual mode begins.",
                ]
            )
        self._emit_banner_lines(banner_lines, "startup_banner")
        self._startup_banner_printed = True

    def _emit_command_banner(self, command: str) -> None:
        self._write_txt("")
        print()
        banner = f"=============== START: {command} ==============="
        self._emit_banner_lines([banner], "command_banner", {"command": command})

    def _emit_manual_banner(self) -> None:
        self._write_txt("")
        print()
        lines = [
            "============ MANUAL INTERFACE MODE ============",
            "~~~~~~Type a command or type 'help' to list commands.~~~~~~",
        ]
        self._emit_banner_lines(lines, "manual_banner")

    def _write_event(self, event: dict) -> None:
        if not self.jsonl_file:
            return
        event.setdefault("timestamp", self._utc_iso())
        event.setdefault("version", VERSION)
        try:
            self.jsonl_file.write(json.dumps(event, ensure_ascii=False) + "\n")
            self.jsonl_file.flush()
            self._log_write_failures = 0
        except OSError as exc:
            self._log_write_failures += 1
            print(f"[ERROR] Failed to write JSONL log entry: {exc}", file=sys.stderr)
            if self._log_write_failures >= MAX_LOG_WRITE_FAILURES:
                print("[ERROR] Log write failures exceeded limit; stopping logger.", file=sys.stderr)
                self.stop_requested = True

    def _write_txt(self, line: str) -> None:
        if not self.txt_file:
            return
        try:
            self.txt_file.write(f"[{self._now_local_str()}] {line}\n")
            self.txt_file.flush()
        except OSError as exc:
            print(f"[ERROR] Failed to write TXT log entry: {exc}", file=sys.stderr)

    def _log_status(
        self,
        level: str,
        message: str,
        *,
        console: bool = True,
        txt: bool = True,
        event: bool = True,
        **extra: object,
    ) -> None:
        level_lower = level.lower()
        payload = {"type": level_lower, "message": message}
        payload.update(extra)

        if event:
            self._write_event(payload)

        if console and LOG_LEVELS.get(level_lower, 100) >= self.console_level:
            print(f"[{level.upper()}] {message}")

        if txt:
            self._write_txt(f"[{level.upper()}] {message}")

    def _log_device_line(self, raw_line: str, command: Optional[str] = None) -> None:
        line = raw_line.rstrip("\r\n")
        if self._should_filter_line(line):
            return

        event = {"type": "device_output", "line": line}
        if command:
            event["command"] = command
        self._write_event(event)

        if self.console_level <= LOG_LEVELS["info"]:
            if command:
                timestamp = self._now_local_str()
                if line:
                    print(f"[{timestamp}] {line}")
                else:
                    print()
            else:
                print(raw_line, end="")
        if line:
            self._write_txt(f"> {line}")
        else:
            self._write_txt("")

        if self._in_cycle and line:
            for match in re.finditer(r"BSSID:\s*(" + MAC_RE + r")", line):
                self.seen_aps.add(match.group(1).lower())
            for match in re.finditer(r"\bap:\s*(" + MAC_RE + r")", line, flags=re.IGNORECASE):
                self.seen_aps.add(match.group(1).lower())
            for match in re.finditer(r"\bsta:\s*(" + MAC_RE + r")", line, flags=re.IGNORECASE):
                self.seen_clients.add(match.group(1).lower())
            for match in re.finditer(r"\bClient:\s*(" + MAC_RE + r")", line, flags=re.IGNORECASE):
                self.seen_clients.add(match.group(1).lower())

            rssi_match = re.search(r"RSSI:\s*(-?\d+)", line)
            if rssi_match:
                rssi = int(rssi_match.group(1))
                channel_match = re.search(r"Ch:\s*(\d+)", line, flags=re.IGNORECASE)
                if channel_match:
                    ch = channel_match.group(1)
                    self.channel_counts[ch] += 1

                essid_match = re.search(r"ESSID:\s*(.+)", line)
                requesting_match = re.search(r"Requesting:\s*(.*)", line)

                for match in re.finditer(r"BSSID:\s*(" + MAC_RE + r")", line, flags=re.IGNORECASE):
                    mac = match.group(1).lower()
                    prev = self.ap_signals.get(mac)
                    if prev is None or rssi > prev:
                        self.ap_signals[mac] = rssi
                    if essid_match:
                        essid = essid_match.group(1).strip()
                        if essid:
                            self.ap_labels[mac] = essid

                for match in re.finditer(r"Client:\s*(" + MAC_RE + r")", line, flags=re.IGNORECASE):
                    mac = match.group(1).lower()
                    prev = self.client_signals.get(mac)
                    if prev is None or rssi > prev:
                        self.client_signals[mac] = rssi
                    if requesting_match:
                        requested = requesting_match.group(1).strip()
                        if requested:
                            self.client_labels[mac] = requested

                for match in re.finditer(r"\bsta:\s*(" + MAC_RE + r")", line, flags=re.IGNORECASE):
                    mac = match.group(1).lower()
                    prev = self.client_signals.get(mac)
                    if prev is None or rssi > prev:
                        self.client_signals[mac] = rssi

    def _log_session_metadata(self) -> None:
        metadata = {
            "type": "session_start",
            "host": {
                "platform": platform.platform(),
                "python_version": platform.python_version(),
            },
            "port": self.port,
            "baud_rate": self.baud_rate,
            "cycle_delay": self.cycle_delay,
            "prompt_timeout": self.prompt_timeout,
            "idle_timeout": self.idle_timeout if self.idle_timeout is not None else "disabled",
            "post_stop_timeout": self.post_stop_timeout,
            "heartbeat_interval": self.heartbeat_interval,
            "commands": [{"command": cfg.command, "duration": cfg.duration} for cfg in self.commands],
            "version": VERSION,
        }
        self._write_event(metadata)

    # ------------------------------------------------------------------
    # Serial helpers
    # ------------------------------------------------------------------
    def _ensure_connection(self) -> Optional[serial.Serial]:
        if self.serial and self.serial.is_open:
            return self.serial

        attempt = 0
        backoff = 1.0
        while not self.stop_requested:
            try:
                self.serial = serial.Serial(
                    self.port,
                    self.baud_rate,
                    timeout=0.2,
                    write_timeout=2,
                )
                self.serial.reset_input_buffer()
                self._log_status("info", f"Connected to {self.port} at {self.baud_rate} baud.")
                return self.serial
            except SerialException as exc:
                attempt += 1
                wait_time = min(self.reconnect_max_delay, backoff)
                self._log_status(
                    "warning",
                    f"Failed to open serial port {self.port}: {exc}. Retrying in {wait_time:.1f}s (attempt {attempt}).",
                )
                self._sleep_with_interrupt(wait_time)
                backoff = min(self.reconnect_max_delay, backoff * 2)
        return None

    def _sleep_with_interrupt(self, duration: float) -> None:
        deadline = time.monotonic() + duration
        while not self.stop_requested:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(1.0, remaining))

    def _drain_serial_until_idle(
        self,
        ser: serial.Serial,
        command: Optional[str] = None,
        idle_timeout: float = 1.0,
        max_duration: float = 10.0,
    ) -> List[str]:
        start = time.monotonic()
        last_activity = start
        buffer = bytearray()
        collected: List[str] = []

        while not self.stop_requested:
            now = time.monotonic()
            if now - last_activity >= idle_timeout or now - start >= max_duration:
                break
            try:
                chunk = ser.read(ser.in_waiting or 1)
            except SerialException as exc:
                self._log_status("error", f"Serial read error while draining output: {exc}")
                break

            if chunk:
                buffer.extend(chunk)
                while b"\n" in buffer:
                    idx = buffer.index(b"\n")
                    piece = buffer[: idx + 1]
                    del buffer[: idx + 1]
                    line = piece.decode("utf-8", errors="replace")
                    collected.append(line.rstrip("\r\n"))
                    self._log_device_line(line, command)
                    last_activity = time.monotonic()
                continue

            time.sleep(0.05)

        if buffer:
            line = buffer.decode("utf-8", errors="replace")
            for partial in line.splitlines() or [""]:
                collected.append(partial)
            if not line.endswith("\n"):
                line += "\n"
            self._log_device_line(line, command)
        return collected

    # ------------------------------------------------------------------
    # High-level operations
    # ------------------------------------------------------------------
    def wait_for_prompt(self, ser: serial.Serial) -> bool:
        self._log_status("info", "Waiting for CLI Ready prompt...", console=False, txt=False)
        deadline = time.monotonic() + self.prompt_timeout
        saw_prompt = False
        buffer = bytearray()

        while not self.stop_requested and time.monotonic() < deadline:
            try:
                chunk = ser.read(ser.in_waiting or 1)
            except SerialException as exc:
                self._log_status("error", f"Serial read error while waiting for prompt: {exc}")
                return False

            if chunk:
                buffer.extend(chunk)
                while b"\n" in buffer:
                    idx = buffer.index(b"\n")
                    piece = buffer[: idx + 1]
                    del buffer[: idx + 1]
                    line = piece.decode("utf-8", errors="replace")
                    self._log_device_line(line)
                    if "CLI Ready" in line:
                        saw_prompt = True
                        break
                if saw_prompt:
                    break
                continue

            time.sleep(0.05)

        if buffer and not saw_prompt:
            line = buffer.decode("utf-8", errors="replace")
            if line:
                if not line.endswith("\n"):
                    line += "\n"
                self._log_device_line(line)

        if not saw_prompt:
            self._log_status("warning", "CLI Ready banner not observed within timeout.")
        else:
            self._log_status("info", "CLI Ready detected.", console=False, txt=False)
        return saw_prompt

    def _send_heartbeat(self, ser: serial.Serial, command: str) -> None:
        try:
            ser.write(b"\n")
            ser.flush()
            self._log_status("debug", f"Heartbeat sent during '{command}'.")
        except SerialException as exc:
            self._log_status("warning", f"Failed to send heartbeat during '{command}': {exc}")

    def _stop_scan(self, ser: serial.Serial, command: str) -> None:
        try:
            ser.write(b"stopscan\n")
            ser.flush()
            self._log_status("info", f"stopscan issued after '{command}'.")
        except SerialException as exc:
            raise CommandSerialError(command, exc) from exc
        self._drain_serial_until_idle(
            ser,
            command,
            idle_timeout=max(0.1, self.post_stop_timeout),
            max_duration=max(0.1, self.post_stop_timeout + 2.0),
        )

    def send_command(self, ser: serial.Serial, config: CommandConfig) -> None:
        if self.stop_requested:
            return

        command = config.command
        command_lower = command.lower()
        max_duration = config.duration
        adaptive_applied = False

        self._emit_command_banner(command)
        self._write_event({"type": "command_start", "command": command, "max_duration": max_duration})

        try:
            ser.reset_input_buffer()
            ser.reset_output_buffer()
        except (SerialException, AttributeError):
            pass

        try:
            ser.write((command + "\n").encode("utf-8"))
            ser.flush()
        except SerialException as exc:
            raise CommandSerialError(command, exc) from exc

        start = time.monotonic()
        sniffprobe_window_end = start + 25.0 if command_lower == "sniffprobe" else None
        sniffprobe_lines_in_window = 0
        last_activity = start
        echoed = False
        saw_output = False
        buffer = bytearray()
        echo_pattern = re.compile(rf"^\s*[#>]*\s*{re.escape(command)}\b", re.IGNORECASE)

        while not self.stop_requested:
            now = time.monotonic()
            if now - start >= max_duration:
                break

            try:
                raw = ser.read(ser.in_waiting or 1)
            except SerialException as exc:
                raise CommandSerialError(command, exc) from exc

            if raw:
                buffer.extend(raw)
                while b"\n" in buffer:
                    idx = buffer.index(b"\n")
                    chunk = buffer[: idx + 1]
                    del buffer[: idx + 1]
                    line = chunk.decode("utf-8", errors="replace")
                    self._log_device_line(line, command)
                    stripped = line.strip()
                    if echo_pattern.match(stripped):
                        echoed = True
                    if stripped:
                        last_activity = now
                        saw_output = True
                        if (
                            command_lower == "sniffprobe"
                            and not adaptive_applied
                            and sniffprobe_window_end is not None
                            and now <= sniffprobe_window_end
                        ):
                            sniffprobe_lines_in_window += 1
                            if sniffprobe_lines_in_window > 20:
                                max_duration += 30.0
                                adaptive_applied = True
                                self._log_status(
                                    "info",
                                    "sniffprobe produced >20 lines within 25s. Extending by 30s once.",
                                )
                continue

            if self.idle_timeout is not None and saw_output and now - last_activity >= self.idle_timeout:
                self._log_status(
                    "info",
                    f"No device output for {self.idle_timeout:.1f}s during '{command}'. Moving to stopscan.",
                )
                break

            if (
                self.heartbeat_interval
                and now - last_activity >= self.heartbeat_interval
                and (start + max_duration) - now > 1.0
            ):
                self._send_heartbeat(ser, command)
                last_activity = now

            time.sleep(0.05)

        if buffer:
            line = buffer.decode("utf-8", errors="replace")
            if line:
                if not line.endswith("\n"):
                    line = line + "\n"
                self._log_device_line(line, command)
                if echo_pattern.match(line.strip()):
                    echoed = True

        if not echoed:
            self._log_status("warning", f"Command echo for '{command}' was not observed.")

        self._stop_scan(ser, command)
        try:
            ser.reset_input_buffer()
        except (SerialException, AttributeError):
            pass
        duration = time.monotonic() - start
        self._write_event({"type": "command_end", "command": command, "duration": duration})
        self._log_status("info", f"Command '{command}' completed in {duration:.1f}s.")
        print()
        self._write_txt("")

    def _quick_cmd(self, ser: Optional[serial.Serial], cmd: str, idle: float = 1.0, max_dur: float = 10.0) -> List[str]:
        ser = ser if ser and ser.is_open else self._ensure_connection()
        if not ser:
            return []
        try:
            ser.write((cmd + "\n").encode("utf-8"))
            ser.flush()
            self._log_status("info", f"Quick command '{cmd}' sent.")
        except SerialException as exc:
            self._log_status("error", f"Failed to send quick command '{cmd}': {exc}")
            return []
        return self._drain_serial_until_idle(ser, cmd, idle_timeout=max(idle, 0.1), max_duration=max(max_dur, idle))

    def _write_cycle_summary(self) -> None:
        aps = len(self.seen_aps)
        clients = len(self.seen_clients)

        top_channels = self.channel_counts.most_common(3)
        top_channel_text = (
            ", ".join(f"Ch {ch} ({count})" for ch, count in top_channels)
            if top_channels
            else "none"
        )

        def format_entry(mac: str, rssi: int, label_lookup: dict[str, str]) -> str:
            label = label_lookup.get(mac)
            label_part = f" [{label}]" if label else ""
            return f"{mac}{label_part} ({rssi} dBm)"

        top_ap = sorted(self.ap_signals.items(), key=lambda item: item[1], reverse=True)[:5]
        top_ap_text = (
            ", ".join(format_entry(mac, rssi, self.ap_labels) for mac, rssi in top_ap)
            if top_ap
            else "none"
        )

        top_clients = sorted(self.client_signals.items(), key=lambda item: item[1], reverse=True)[:5]
        top_client_text = (
            ", ".join(format_entry(mac, rssi, self.client_labels) for mac, rssi in top_clients)
            if top_clients
            else "none"
        )

        summary_lines = [
            f"[SUMMARY] Unique APs this cycle: {aps}. Unique clients/STA this cycle: {clients}.",
            f"[SUMMARY] Top channels: {top_channel_text}.",
            f"[SUMMARY] Strongest AP signals: {top_ap_text}.",
            f"[SUMMARY] Strongest client signals: {top_client_text}.",
        ]

        print()
        self._write_txt("")
        for line in summary_lines:
            self._log_status("info", line, event=False)

        self._write_event(
            {
                "type": "cycle_summary",
                "unique_aps": aps,
                "unique_clients": clients,
                "top_channels": [{"channel": ch, "count": count} for ch, count in top_channels],
                "strongest_aps": [
                    {
                        "mac": mac,
                        "rssi": rssi,
                        "label": self.ap_labels.get(mac),
                    }
                    for mac, rssi in top_ap
                ],
                "strongest_clients": [
                    {
                        "mac": mac,
                        "rssi": rssi,
                        "label": self.client_labels.get(mac),
                    }
                    for mac, rssi in top_clients
                ],
            }
        )

    def _reset_cycle_stats(self) -> None:
        self.seen_aps.clear()
        self.seen_clients.clear()
        self.channel_counts.clear()
        self.ap_signals.clear()
        self.ap_labels.clear()
        self.client_signals.clear()
        self.client_labels.clear()

    def run_cycle(self) -> None:
        self._open_cycle_logs()
        self._reset_cycle_stats()
        self._in_cycle = True

        self._emit_startup_banner()
        if self._pending_log_paths:
            jsonl_path, txt_path = self._pending_log_paths
            self._log_status(
                "info",
                "Cycle logs opened: "
                + f"{os.path.basename(jsonl_path)}, {os.path.basename(txt_path)}",
            )
            self._pending_log_paths = None
        self._log_session_metadata()

        ser = self._ensure_connection()
        if not ser:
            self._log_status("error", "Unable to establish serial connection for this cycle.")
            self._in_cycle = False
            self._close_cycle_logs()
            return

        self.wait_for_prompt(ser)
        self._log_status("info", APP_NAME, console=False, txt=False)
        self._log_status("info", f"Version {VERSION}", console=False, txt=False)
        self._log_status("info", BUILD_LABEL, console=False, txt=False)
        self._log_status(
            "info",
            "Initialization complete. Warming up for 15 seconds before scanning.",
            console=False,
            txt=False,
        )
        self._sleep_with_interrupt(15.0)

        for cfg in self.commands:
            if self.stop_requested:
                break
            try:
                self.send_command(ser, cfg)
            except CommandSerialError as exc:
                self._log_status("error", str(exc), command=exc.command)
                if self.serial:
                    try:
                        self.serial.close()
                    except SerialException:
                        pass
                    self.serial = None
                ser = self._ensure_connection()
                if not ser:
                    break

        if not self.stop_requested:
            self._log_status("info", "Running post cycle reports: list -a, list -c.")
            self._quick_cmd(ser, "list -a", idle=2.0, max_dur=10.0)
            self._quick_cmd(ser, "list -c", idle=2.0, max_dur=10.0)

        self._write_cycle_summary()
        self._in_cycle = False
        self._log_status("info", "Cycle automated section complete.")

    # ------------------------------------------------------------------
    # Manual mode between cycles
    # ------------------------------------------------------------------
    def manual_mode_until_next_cycle(self, since_cycle_end: float) -> None:
        ser = self.serial if self.serial and self.serial.is_open else self._ensure_connection()
        if not ser:
            self._log_status("warning", "Manual mode skipped. No serial connection available.")
            return

        self._write_event({"type": "manual_mode_start"})
        self._emit_manual_banner()
        self._log_status(
            "info",
            "Enter commands directly. Type 'start' to begin the next cycle immediately or 'exit' to wait for auto-start.",
        )

        input_queue: "queue.Queue[str]" = queue.Queue()
        reader = InputThread(input_queue)
        reader.start()

        last_input_time = time.time()
        try:
            while not self.stop_requested:
                now = time.time()

                try:
                    if ser.is_open and ser.in_waiting:
                        raw = ser.readline()
                        if raw:
                            line = raw.decode("utf-8", errors="replace")
                            self._log_device_line(line)
                except SerialException as exc:
                    self._log_status("warning", f"Serial read error in manual mode: {exc}")
                    ser = self._ensure_connection()
                    if not ser:
                        break
                    continue

                try:
                    user_line = input_queue.get_nowait()
                except queue.Empty:
                    user_line = None

                if user_line is not None:
                    text = user_line.strip()
                    last_input_time = now
                    if text.lower() in {"start", "s"}:
                        self._log_status("info", "User requested to start the next cycle now.")
                        self._write_event({"type": "manual_start_next_cycle"})
                        break
                    if text.lower() in {"exit", "quit"}:
                        self._log_status("info", "Manual mode exit requested; waiting for auto start window.")
                        # Do not break; continue with auto-start checks only.
                    else:
                        try:
                            ser.write((text + "\n").encode("utf-8"))
                            ser.flush()
                            self._write_event({"type": "manual_command", "command": text})
                            self._write_txt(f"MANUAL> {text}")
                        except SerialException as exc:
                            self._log_status("warning", f"Failed to send manual command: {exc}")
                            ser = self._ensure_connection()

                elapsed_since_end = now - since_cycle_end
                idle_since_input = now - last_input_time
                if elapsed_since_end >= self.cycle_delay and idle_since_input >= 60.0:
                    self._log_status("info", "Auto starting next cycle after downtime window and idle period.")
                    self._write_event({"type": "auto_start_next_cycle"})
                    break

                time.sleep(0.05)
        finally:
            reader.stop()
            reader.join(timeout=1.0)
            self._write_event({"type": "manual_mode_end"})

    # ------------------------------------------------------------------
    # Orchestrator
    # ------------------------------------------------------------------
    def run(self) -> None:
        cycle = 1
        try:
            while not self.stop_requested and (self.max_cycles is None or cycle <= self.max_cycles):
                self.run_cycle()
                if self.stop_requested:
                    break

                cycle_end_mark = time.time()
                self.manual_mode_until_next_cycle(since_cycle_end=cycle_end_mark)

                self._close_cycle_logs()
                cycle += 1
        finally:
            self._log_status("info", "Logger shutting down.")
            self.close()


# ----------------------------------------------------------------------
# Utility functions
# ----------------------------------------------------------------------

def detect_marauder_port(requested: Optional[str] = None, allow_fallback: bool = False) -> str:
    if list_ports is None:
        raise RuntimeError("pyserial is required for serial port detection. Install it with 'pip install pyserial'.")
    ports = list(list_ports.comports())
    if requested:
        for port in ports:
            if port.device == requested:
                return requested
        raise ValueError(f"Specified port '{requested}' not found. Available ports: {[p.device for p in ports]}")

    candidates: List[str] = []
    for port in ports:
        description = (port.description or "") + " " + (port.manufacturer or "")
        if any(keyword.lower() in description.lower() for keyword in PORT_KEYWORDS):
            candidates.append(port.device)

    if len(candidates) == 1:
        return candidates[0]
    if len(candidates) > 1:
        raise RuntimeError(
            "Multiple candidate Marauder ports detected: "
            + ", ".join(candidates)
            + ". Use --port to specify the device."
        )
    if not ports:
        raise RuntimeError("No serial ports detected. Connect the ESP32 Marauder and try again.")
    if len(ports) == 1 and allow_fallback:
        only_port = ports[0].device
        print(
            f"[INFO] No Marauder-specific descriptors found. Using the only available serial port: {only_port}"
        )
        return only_port

    available = ", ".join(port.device for port in ports)
    raise RuntimeError(
        "Unable to automatically identify the Marauder serial port. Available: "
        + available
        + ". Specify the port explicitly with --port."
    )


def load_command_configs(source: Optional[str]) -> List[CommandConfig]:
    if source is None:
        return [CommandConfig(command=cmd, duration=dur) for cmd, dur in DEFAULT_COMMANDS]

    with open(source, "r", encoding="utf-8") as handle:
        data = json.load(handle)

    commands_data = data.get("commands") if isinstance(data, dict) else data
    if not isinstance(commands_data, Iterable):
        raise ValueError("Command configuration must contain a list of commands.")

    commands = [CommandConfig.from_entry(entry) for entry in commands_data]
    if not commands:
        raise ValueError("No commands found in configuration file.")
    return commands


def summarize_commands(commands: Sequence[CommandConfig]) -> str:
    return ", ".join(f"{cfg.command} ({cfg.duration:.1f}s)" for cfg in commands)


def parse_arguments(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} {BUILD_LABEL}")
    parser.add_argument("--port", help="Serial port for the ESP32 Marauder (e.g., COM7 or /dev/ttyUSB0).")
    parser.add_argument("--baud", type=int, default=115200, help="Serial baud rate (default: 115200).")
    parser.add_argument("--config", help="Path to JSON file containing command configuration.")
    parser.add_argument(
        "--cycle-delay",
        type=float,
        default=DEFAULT_CYCLE_DELAY,
        help="Downtime window between cycles in seconds before auto restart (default: 1800).",
    )
    parser.add_argument("--log-dir", default=str(DEFAULT_LOG_DIR), help="Directory for output logs.")
    parser.add_argument(
        "--prompt-timeout",
        type=float,
        default=DEFAULT_PROMPT_TIMEOUT,
        help="Seconds to wait for the 'CLI Ready' prompt before proceeding.",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=DEFAULT_IDLE_TIMEOUT,
        help="Seconds of inactivity before issuing stopscan. Set 0 to disable.",
    )
    parser.add_argument(
        "--post-stop-timeout",
        type=float,
        default=DEFAULT_POST_STOP_TIMEOUT,
        help="Seconds to continue capturing output after stopscan (default: 5).",
    )
    parser.add_argument(
        "--heartbeat-interval",
        type=float,
        default=DEFAULT_HEARTBEAT_INTERVAL,
        help="Seconds of inactivity before sending a heartbeat newline (default: 30).",
    )
    parser.add_argument(
        "--reconnect-max-delay",
        type=float,
        default=DEFAULT_RECONNECT_MAX_DELAY,
        help="Maximum delay between reconnection attempts (default: 60).",
    )
    parser.add_argument("--max-cycles", type=int, help="Stop after N cycles.")
    parser.add_argument(
        "--verbosity",
        choices=list(LOG_LEVELS.keys()),
        default=DEFAULT_VERBOSITY,
        help="Console logging verbosity (default: info).",
    )
    parser.add_argument(
        "--allow-fallback",
        action="store_true",
        help="Allow auto-detection to fall back to the only available serial port if no keywords match.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate configuration and print the planned sequence without opening the serial port.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_arguments(argv)

    if SERIAL_IMPORT_ERROR and not args.dry_run:
        print("pyserial is required. Install it with: pip install pyserial", file=sys.stderr)
        return 1

    try:
        commands = load_command_configs(args.config)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Failed to load command configuration: {exc}", file=sys.stderr)
        return 1

    if args.dry_run:
        if SERIAL_IMPORT_ERROR:
            print("[DRY RUN] Warning: pyserial not installed; serial detection unavailable.")
        if args.port:
            port_summary = args.port
        else:
            try:
                port_summary = detect_marauder_port(None, allow_fallback=args.allow_fallback)
            except RuntimeError as exc:
                port_summary = f"(auto-detect unavailable: {exc})"
                print(f"[DRY RUN] Warning: {exc}")
        idle_summary = (
            "disabled"
            if not args.idle_timeout or args.idle_timeout <= 0
            else f"{args.idle_timeout}s"
        )
        print(f"[DRY RUN] {APP_NAME} {BUILD_LABEL} configuration:")
        print(f"  Port: {port_summary}")
        print(f"  Baud: {args.baud}")
        print(f"  Cycle delay: {args.cycle_delay}")
        print(f"  Idle timeout: {idle_summary}")
        print(f"  Max cycles: {args.max_cycles if args.max_cycles else 'unlimited'}")
        print(f"  Verbosity: {args.verbosity}")
        print(f"  Commands: {summarize_commands(commands)}")
        return 0

    try:
        port = detect_marauder_port(args.port, allow_fallback=args.allow_fallback)
    except (RuntimeError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1

    with MarauderAutoLogger(
        port=port,
        baud_rate=args.baud,
        commands=commands,
        cycle_delay=args.cycle_delay,
        log_dir=args.log_dir,
        prompt_timeout=args.prompt_timeout,
        idle_timeout=args.idle_timeout,
        post_stop_timeout=args.post_stop_timeout,
        heartbeat_interval=args.heartbeat_interval,
        reconnect_max_delay=args.reconnect_max_delay,
        max_cycles=args.max_cycles,
        verbosity=args.verbosity,
    ) as logger:
        try:
            logger.run()
        except KeyboardInterrupt:
            logger.stop_requested = True
            logger._log_status("info", "Keyboard interrupt received. Shutting down.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
