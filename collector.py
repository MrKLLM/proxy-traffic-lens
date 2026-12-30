from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from config import (
    DEFAULT_DB_PATH,
    DEFAULT_LOG_PATH,
    DEFAULT_PID_PATH,
    classify_connection,
    load_rule_aliases,
    load_runtime_config,
)
from storage import TrafficDB

try:
    import websocket  # type: ignore
except ImportError:
    websocket = None


def setup_logging(log_path: Path, console: bool = False) -> logging.Logger:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("proxy_traffic_lens")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
    fh = RotatingFileHandler(str(log_path), maxBytes=2 * 1024 * 1024, backupCount=2, encoding="utf-8")
    fh.setFormatter(fmt)
    logger.addHandler(fh)
    if console and sys.stderr is not None:
        sh = logging.StreamHandler(sys.stderr)
        sh.setFormatter(fmt)
        logger.addHandler(sh)
    return logger


def _is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":
        try:
            out = subprocess.check_output(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                timeout=5,
            )
            return f'"{pid}"'.encode("ascii") in out
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def acquire_pid_file(pid_path: Path, logger: logging.Logger) -> bool:
    pid_path.parent.mkdir(parents=True, exist_ok=True)
    if pid_path.exists():
        try:
            existing_pid = int(pid_path.read_text(encoding="utf-8").strip())
        except ValueError:
            existing_pid = 0
        if existing_pid and existing_pid != os.getpid() and _is_pid_running(existing_pid):
            logger.info("Collector already running with PID %s; exiting.", existing_pid)
            return False
    pid_path.write_text(str(os.getpid()), encoding="utf-8")
    return True


def release_pid_file(pid_path: Path) -> None:
    try:
        if pid_path.exists():
            txt = pid_path.read_text(encoding="utf-8").strip()
            if txt == str(os.getpid()):
                pid_path.unlink(missing_ok=True)
    except OSError:
        pass


class CollectorState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = datetime.now().isoformat(timespec="seconds")
        self.connected = False
        self.controller = ""
        self.config_source = ""
        self.core_hint = "auto"
        self.active_conns = 0
        self.last_message_at = ""
        self.last_flush_at = ""
        self.last_error = ""
        self.speed: dict[str, float] = {
            "direct_bps": 0.0,
            "proxy_bps": 0.0,
            "reject_bps": 0.0,
            "up_bps": 0.0,
            "down_bps": 0.0,
            "total_bps": 0.0,
        }
        self._sparkline: deque[dict[str, Any]] = deque(maxlen=60)
        self.reload_event = threading.Event()
        self.stop_event = threading.Event()

    def update_connection_meta(self, connected: bool, controller: str, source: str, core_hint: str, error: str = "") -> None:
        with self._lock:
            self.connected = connected
            self.controller = controller
            self.config_source = source
            self.core_hint = core_hint
            if error or connected:
                self.last_error = error
            if not connected:
                self.active_conns = 0
                self.speed = {
                    "direct_bps": 0.0,
                    "proxy_bps": 0.0,
                    "reject_bps": 0.0,
                    "up_bps": 0.0,
                    "down_bps": 0.0,
                    "total_bps": 0.0,
                }

    def record_tick(self, active_conns: int, direct_bps: float, proxy_bps: float, reject_bps: float, up_bps: float, down_bps: float) -> None:
        now = datetime.now()
        total_bps = direct_bps + proxy_bps + reject_bps
        point = {
            "ts": now.strftime("%H:%M:%S"),
            "direct_bps": round(direct_bps, 1),
            "proxy_bps": round(proxy_bps, 1),
            "reject_bps": round(reject_bps, 1),
            "total_bps": round(total_bps, 1),
        }
        with self._lock:
            self.connected = True
            self.active_conns = active_conns
            self.last_message_at = now.isoformat(timespec="seconds")
            self.speed = {
                "direct_bps": round(direct_bps, 1),
                "proxy_bps": round(proxy_bps, 1),
                "reject_bps": round(reject_bps, 1),
                "up_bps": round(up_bps, 1),
                "down_bps": round(down_bps, 1),
                "total_bps": round(total_bps, 1),
            }
            self._sparkline.append(point)

    def mark_flushed(self) -> None:
        with self._lock:
            self.last_flush_at = datetime.now().isoformat(timespec="seconds")

    def request_reload(self) -> None:
        self.reload_event.set()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "connected": self.connected,
                "controller": self.controller,
                "config_source": self.config_source,
                "core_hint": self.core_hint,
                "active_conns": self.active_conns,
                "last_message_at": self.last_message_at,
                "last_flush_at": self.last_flush_at,
                "started_at": self.started_at,
                "last_error": self.last_error,
                "speed": dict(self.speed),
                "sparkline": list(self._sparkline),
            }


def _new_batch() -> dict[str, Any]:
    return {
        "daily_totals": {},
        "daily_rules": {},
        "daily_rule_hosts": {},
        "daily_nodes": {},
        "hourly_totals": {},
    }


class DeltaTracker:
    def __init__(self, settings: dict[str, Any] | None = None, aliases: list[dict[str, Any]] | None = None) -> None:
        self.settings = settings or {}
        self.aliases = aliases
        self.initialized = False
        self.prev_core_up = 0
        self.prev_core_down = 0
        self.prev_tick_mono: float | None = None
        self.seen: dict[str, tuple[int, int, dict[str, Any]]] = {}
        self._batch = _new_batch()

    def reset_connection(self) -> None:
        self.initialized = False
        self.prev_core_up = 0
        self.prev_core_down = 0
        self.prev_tick_mono = None
        self.seen.clear()

    def update_config(self, settings: dict[str, Any], aliases: list[dict[str, Any]] | None = None) -> None:
        self.settings = settings
        self.aliases = aliases

    def _add_daily_total(self, day: str, key: str, amount: int) -> None:
        if amount <= 0:
            return
        entry = self._batch["daily_totals"].setdefault(
            day,
            {
                "up_bytes": 0,
                "down_bytes": 0,
                "direct_up": 0,
                "direct_down": 0,
                "proxy_up": 0,
                "proxy_down": 0,
                "reject_up": 0,
                "reject_down": 0,
                "fallback_up": 0,
                "fallback_down": 0,
                "core_up": 0,
                "core_down": 0,
            },
        )
        entry[key] += amount

    def process_snapshot(
        self,
        msg: dict[str, Any],
        now: datetime | None = None,
        mono: float | None = None,
    ) -> dict[str, float]:
        conns = msg.get("connections") or []
        core_up = int(msg.get("uploadTotal") or 0)
        core_down = int(msg.get("downloadTotal") or 0)
        ts = now or datetime.now()
        day = ts.strftime("%Y-%m-%d")
        hour = ts.hour
        now_mono = mono if mono is not None else time.monotonic()

        rates = {
            "direct_bps": 0.0,
            "proxy_bps": 0.0,
            "reject_bps": 0.0,
            "up_bps": 0.0,
            "down_bps": 0.0,
        }

        if not self.initialized:
            self.prev_core_up = core_up
            self.prev_core_down = core_down
            self.prev_tick_mono = now_mono
            self.seen.clear()
            for c in conns:
                cid = str(c.get("id") or "")
                if not cid:
                    continue
                up = int(c.get("upload") or 0)
                down = int(c.get("download") or 0)
                info = classify_connection(c, self.settings, self.aliases)
                self.seen[cid] = (up, down, info)
            self.initialized = True
            return rates

        dt = max(0.25, now_mono - (self.prev_tick_mono if self.prev_tick_mono is not None else now_mono))
        self.prev_tick_mono = now_mono

        # Core restart detection
        if core_up < self.prev_core_up or core_down < self.prev_core_down:
            self.seen.clear()
            self.prev_core_up = 0
            self.prev_core_down = 0

        delta_core_up = max(0, core_up - self.prev_core_up)
        delta_core_down = max(0, core_down - self.prev_core_down)
        self.prev_core_up = core_up
        self.prev_core_down = core_down

        if delta_core_up > 0:
            self._add_daily_total(day, "core_up", delta_core_up)
        if delta_core_down > 0:
            self._add_daily_total(day, "core_down", delta_core_down)

        tick_direct = 0
        tick_proxy = 0
        tick_reject = 0
        tick_up = 0
        tick_down = 0

        new_seen: dict[str, tuple[int, int, dict[str, Any]]] = {}
        for c in conns:
            cid = str(c.get("id") or "")
            if not cid:
                continue
            up = int(c.get("upload") or 0)
            down = int(c.get("download") or 0)
            prev = self.seen.get(cid)
            if prev is not None:
                prev_up, prev_down, info = prev
                du = max(0, up - prev_up)
                dd = max(0, down - prev_down)
                is_new = False
            else:
                info = classify_connection(c, self.settings, self.aliases)
                du = max(0, up)
                dd = max(0, down)
                is_new = True
            new_seen[cid] = (up, down, info)

            if du == 0 and dd == 0 and not is_new:
                continue

            flow_type = info["flow_type"]
            is_fallback = int(info["is_fallback"])
            policy_group = info["policy_group"]
            outbound_node = info["outbound_node"]
            rule_label = info["rule_label"]
            raw_rule = info["raw_rule"]
            host = info["host"]
            process_name = info["process_name"]
            total = du + dd
            conn_inc = 1 if is_new else 0

            tick_up += du
            tick_down += dd
            if flow_type == "direct":
                tick_direct += total
            elif flow_type == "reject":
                tick_reject += total
            else:
                tick_proxy += total

            if total > 0:
                self._add_daily_total(day, "up_bytes", du)
                self._add_daily_total(day, "down_bytes", dd)
                self._add_daily_total(day, f"{flow_type}_up", du)
                self._add_daily_total(day, f"{flow_type}_down", dd)
                if is_fallback:
                    self._add_daily_total(day, "fallback_up", du)
                    self._add_daily_total(day, "fallback_down", dd)

                h_entry = self._batch["hourly_totals"].setdefault(
                    (day, hour),
                    {"direct_bytes": 0, "proxy_bytes": 0, "fallback_bytes": 0, "reject_bytes": 0},
                )
                h_entry[f"{flow_type}_bytes"] += total
                if is_fallback:
                    h_entry["fallback_bytes"] += total

                n_entry = self._batch["daily_nodes"].setdefault(
                    (day, flow_type, policy_group, outbound_node),
                    {"up_bytes": 0, "down_bytes": 0},
                )
                n_entry["up_bytes"] += du
                n_entry["down_bytes"] += dd

            r_entry = self._batch["daily_rules"].setdefault(
                (day, flow_type, policy_group, rule_label),
                {"is_fallback": 0, "raw_rule": "", "up_bytes": 0, "down_bytes": 0, "conn_count": 0},
            )
            r_entry["is_fallback"] = max(r_entry["is_fallback"], is_fallback)
            if not r_entry["raw_rule"] and raw_rule:
                r_entry["raw_rule"] = raw_rule
            r_entry["up_bytes"] += du
            r_entry["down_bytes"] += dd
            r_entry["conn_count"] += conn_inc

            rh_entry = self._batch["daily_rule_hosts"].setdefault(
                (day, flow_type, policy_group, rule_label, host, process_name),
                {"up_bytes": 0, "down_bytes": 0, "conn_count": 0},
            )
            rh_entry["up_bytes"] += du
            rh_entry["down_bytes"] += dd
            rh_entry["conn_count"] += conn_inc

        self.seen = new_seen

        rates["direct_bps"] = tick_direct / dt
        rates["proxy_bps"] = tick_proxy / dt
        rates["reject_bps"] = tick_reject / dt
        rates["up_bps"] = tick_up / dt
        rates["down_bps"] = tick_down / dt
        return rates

    def has_pending(self) -> bool:
        return bool(
            self._batch["daily_totals"]
            or self._batch["daily_rules"]
            or self._batch["daily_rule_hosts"]
            or self._batch["daily_nodes"]
            or self._batch["hourly_totals"]
        )

    def pop_batch(self) -> dict[str, Any]:
        out = self._batch
        self._batch = _new_batch()
        return out


def _flush_if_needed(tracker: DeltaTracker, db: TrafficDB, state: CollectorState, logger: logging.Logger) -> None:
    if not tracker.has_pending():
        return
    batch = tracker.pop_batch()
    try:
        db.flush_batch(batch)
        state.mark_flushed()
    except Exception as e:
        logger.error("Failed to flush traffic batch to SQLite: %s", e)


def _run_http_poll_loop(
    controller: str,
    secret: str,
    tracker: DeltaTracker,
    db: TrafficDB,
    state: CollectorState,
    flush_interval: float,
    logger: logging.Logger,
) -> None:
    url = f"http://{controller}/connections"
    headers = {"Authorization": f"Bearer {secret}"} if secret else {}
    last_flush = time.monotonic()
    while not state.stop_event.is_set() and not state.reload_event.is_set():
        t0 = time.monotonic()
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=5) as resp:
            msg = json.loads(resp.read().decode("utf-8", errors="replace"))
        rates = tracker.process_snapshot(msg)
        state.record_tick(
            len(msg.get("connections") or []),
            rates["direct_bps"],
            rates["proxy_bps"],
            rates["reject_bps"],
            rates["up_bps"],
            rates["down_bps"],
        )
        if time.monotonic() - last_flush >= flush_interval:
            _flush_if_needed(tracker, db, state, logger)
            last_flush = time.monotonic()
        sleep_s = max(0.1, 1.0 - (time.monotonic() - t0))
        state.stop_event.wait(sleep_s)


def run_collector_loop(
    db: TrafficDB,
    state: CollectorState,
    logger: logging.Logger,
    cli_config_path: str | None = None,
    cli_controller: str | None = None,
    cli_secret: str | None = None,
    flush_interval_override: int | None = None,
) -> None:
    tracker = DeltaTracker()
    backoffs = (2, 5, 10)
    attempt = 0

    while not state.stop_event.is_set():
        state.reload_event.clear()
        try:
            cfg = load_runtime_config(
                cli_config_path=cli_config_path,
                cli_controller=cli_controller,
                cli_secret=cli_secret,
            )
            aliases = load_rule_aliases()
            tracker.update_config(cfg, aliases)
            controller = str(cfg.get("controller") or "").strip()
            secret = str(cfg.get("secret") or "")
            source = str(cfg.get("resolved_source") or "auto")
            core_hint = str(cfg.get("core_hint") or "auto")
            flush_interval = float(flush_interval_override or cfg.get("flush_interval") or 10)
        except Exception as e:
            state.update_connection_meta(False, "", "error", "auto", str(e))
            logger.error("Failed to load runtime config: %s", e)
            state.stop_event.wait(5)
            continue

        if not controller:
            state.update_connection_meta(False, "", source, core_hint, "No controller address configured")
            state.stop_event.wait(5)
            continue

        state.update_connection_meta(False, controller, source, core_hint, "")
        tracker.reset_connection()

        try:
            if websocket is not None:
                query = f"?token={urllib.parse.quote(secret, safe='')}" if secret else ""
                ws_url = f"ws://{controller}/connections{query}"
                headers = [f"Authorization: Bearer {secret}"] if secret else None
                logger.info("Connecting to WebSocket controller %s (source=%s)", controller, source)
                ws = websocket.create_connection(ws_url, header=headers, timeout=15)
                ws.settimeout(5)
                attempt = 0
                last_flush = time.monotonic()
                try:
                    while not state.stop_event.is_set() and not state.reload_event.is_set():
                        try:
                            raw = ws.recv()
                        except websocket.WebSocketTimeoutException:
                            if time.monotonic() - last_flush >= flush_interval:
                                _flush_if_needed(tracker, db, state, logger)
                                last_flush = time.monotonic()
                            continue
                        if not raw:
                            break
                        msg = json.loads(raw)
                        # Refresh aliases if local file changed
                        tracker.aliases = load_rule_aliases()
                        rates = tracker.process_snapshot(msg)
                        state.record_tick(
                            len(msg.get("connections") or []),
                            rates["direct_bps"],
                            rates["proxy_bps"],
                            rates["reject_bps"],
                            rates["up_bps"],
                            rates["down_bps"],
                        )
                        if time.monotonic() - last_flush >= flush_interval:
                            _flush_if_needed(tracker, db, state, logger)
                            last_flush = time.monotonic()
                finally:
                    try:
                        ws.close()
                    except Exception:
                        pass
            else:
                logger.info("websocket-client not installed; polling HTTP controller %s", controller)
                attempt = 0
                _run_http_poll_loop(controller, secret, tracker, db, state, flush_interval, logger)
        except Exception as e:
            err_msg = type(e).__name__ + (f": {e}" if str(e) else "")
            if secret and secret in err_msg:
                err_msg = err_msg.replace(secret, "***")
            state.update_connection_meta(False, controller, source, core_hint, err_msg)
            logger.warning("Disconnected from %s (%s); will retry.", controller, err_msg)
        finally:
            _flush_if_needed(tracker, db, state, logger)

        if state.stop_event.is_set():
            break
        if state.reload_event.is_set():
            logger.info("Reload requested; reconnecting immediately.")
            continue

        wait_s = backoffs[min(attempt, len(backoffs) - 1)]
        attempt += 1
        state.stop_event.wait(wait_s)


def main() -> int:
    parser = argparse.ArgumentParser(description="Proxy Traffic Lens collector")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite database")
    parser.add_argument("--pid-file", default=str(DEFAULT_PID_PATH), help="Path to PID file")
    parser.add_argument("--log-file", default=str(DEFAULT_LOG_PATH), help="Path to log file")
    parser.add_argument("--singbox-config", default=None, help="Read-only path to sing-box JSON or Mihomo YAML config")
    parser.add_argument("--controller", default=None, help="Clash API host:port (e.g. 127.0.0.1:9090)")
    parser.add_argument("--secret", default=None, help="Clash API secret")
    parser.add_argument("--flush-interval", type=int, default=None, help="SQLite flush interval in seconds")
    parser.add_argument("--web", action="store_true", help="Serve the local web dashboard in the same process")
    parser.add_argument("--port", type=int, default=None, help="Local web dashboard port (default 20129)")
    parser.add_argument("--console", action="store_true", help="Also write logs to stderr")
    args = parser.parse_args()

    logger = setup_logging(Path(args.log_file), console=args.console)
    pid_path = Path(args.pid_file)
    if not acquire_pid_file(pid_path, logger):
        return 0

    db = TrafficDB(args.db)
    state = CollectorState()

    def _handle_signal(_sig: int, _frame: Any) -> None:
        logger.info("Shutdown signal received.")
        state.stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except Exception:
                pass

    web_server = None
    if args.web:
        from config import load_local_settings
        from web import start_web_server_in_thread

        local_cfg = load_local_settings()
        port = args.port or int(local_cfg.get("web_port") or 20129)
        web_server, _ = start_web_server_in_thread(db=db, state=state, port=port, logger=logger)
        logger.info("Web dashboard listening at http://127.0.0.1:%s", port)

    try:
        run_collector_loop(
            db=db,
            state=state,
            logger=logger,
            cli_config_path=args.singbox_config,
            cli_controller=args.controller,
            cli_secret=args.secret,
            flush_interval_override=args.flush_interval,
        )
    finally:
        if web_server is not None:
            try:
                web_server.shutdown()
                web_server.server_close()
            except Exception:
                pass
        db.close()
        release_pid_file(pid_path)
        logger.info("Collector stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
