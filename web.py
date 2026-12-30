from __future__ import annotations

import argparse
import csv
import io
import json
import logging
import threading
import urllib.parse
from datetime import date
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from config import (
    APP_DIR,
    DEFAULT_DB_PATH,
    DEFAULT_SETTINGS,
    get_autostart_status,
    get_sanitized_settings,
    load_local_settings,
    load_runtime_config,
    normalize_controller,
    parse_external_config,
    save_local_settings,
    set_autostart,
    test_api_connection,
)
from storage import TrafficDB, resolve_range

STATIC_DIR = APP_DIR / "static"
INDEX_HTML = STATIC_DIR / "index.html"


def _is_localhost_host(host_header: str) -> bool:
    h = (host_header or "").strip().lower()
    if not h:
        return True
    if h.startswith("[::1]"):
        return True
    hostname = h.split(":", 1)[0]
    return hostname in ("127.0.0.1", "localhost")


def _is_allowed_origin(origin_header: str) -> bool:
    o = (origin_header or "").strip().lower()
    if not o:
        return True
    parsed = urllib.parse.urlparse(o)
    host = (parsed.hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _format_csv_bytes(rows: list[dict[str, Any]], scope: str) -> bytes:
    buf = io.StringIO()
    if scope == "hosts":
        fieldnames = ["host", "process_name", "flow_type", "is_fallback", "policy_group", "rule_label", "down_bytes", "up_bytes", "total_bytes", "conn_count"]
    else:
        fieldnames = ["flow_type", "is_fallback", "policy_group", "rule_label", "down_bytes", "up_bytes", "total_bytes", "conn_count"]
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return ("\ufeff" + buf.getvalue()).encode("utf-8")


def _make_handler(db: TrafficDB, state: Any | None, logger: logging.Logger | None):
    class DashboardHandler(BaseHTTPRequestHandler):
        server_version = "ProxyTrafficLens/0.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            if logger is not None:
                logger.debug("HTTP %s", format % args)

        def _send_bytes(self, status: int, content_type: str, body: bytes, extra_headers: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, payload: Any, status: int = 200) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", raw)

        def _read_json_body(self) -> dict[str, Any]:
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = 0
            if length <= 0 or length > 1024 * 1024:
                return {}
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            return data

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

            def q(name: str, default: str = "") -> str:
                vals = qs.get(name)
                return vals[0] if vals else default

            try:
                if path in ("/", "/index.html"):
                    if not INDEX_HTML.is_file():
                        self._send_json({"error": "index.html missing"}, status=500)
                        return
                    self._send_bytes(200, "text/html; charset=utf-8", INDEX_HTML.read_bytes())
                    return

                if path == "/api/status":
                    snap = (
                        state.snapshot()
                        if state is not None
                        else {
                            "connected": False,
                            "controller": load_runtime_config().get("controller", ""),
                            "config_source": "standalone",
                            "core_hint": "auto",
                            "active_conns": 0,
                            "last_message_at": "",
                            "last_flush_at": "",
                            "started_at": "",
                            "last_error": "",
                            "speed": {
                                "direct_bps": 0.0,
                                "proxy_bps": 0.0,
                                "reject_bps": 0.0,
                                "up_bps": 0.0,
                                "down_bps": 0.0,
                                "total_bps": 0.0,
                            },
                            "sparkline": [],
                        }
                    )
                    snap["days"] = db.list_days()
                    snap["today"] = date.today().isoformat()
                    self._send_json(snap)
                    return

                if path == "/api/summary":
                    mode = q("mode", "day")
                    date_str = q("date", "") or None
                    self._send_json(db.get_summary(mode=mode, date_str=date_str))
                    return

                if path == "/api/drilldown":
                    mode = q("mode", "day")
                    date_str = q("date", "") or None
                    start_day, end_day, _ = resolve_range(mode, date_str)
                    flow_type = q("flow_type")
                    policy_group = q("policy_group")
                    rule_label = q("rule_label")
                    limit = int(q("limit", "60") or "60")
                    self._send_json(
                        db.get_rule_drilldown(start_day, end_day, flow_type, policy_group, rule_label, limit=limit)
                    )
                    return

                if path == "/api/hosts":
                    mode = q("mode", "day")
                    date_str = q("date", "") or None
                    start_day, end_day, _ = resolve_range(mode, date_str)
                    flow_type = q("flow_type")
                    policy_group = q("policy_group")
                    fallback_only = q("fallback_only") in ("1", "true", "yes")
                    search = q("q")
                    limit = int(q("limit", "100") or "100")
                    rows = db.get_top_hosts(
                        start_day,
                        end_day,
                        flow_type=flow_type,
                        policy_group=policy_group,
                        fallback_only=fallback_only,
                        search=search,
                        limit=limit,
                    )
                    self._send_json({"start_day": start_day, "end_day": end_day, "hosts": rows})
                    return

                if path == "/api/export":
                    fmt = q("format", "csv").lower()
                    scope = q("scope", "rules").lower()
                    if scope not in ("rules", "hosts"):
                        scope = "rules"
                    mode = q("mode", "day")
                    date_str = q("date", "") or None
                    start_day, end_day, _ = resolve_range(mode, date_str)
                    flow_type = q("flow_type")
                    fallback_only = q("fallback_only") in ("1", "true", "yes")
                    rows = db.get_export_rows(scope, start_day, end_day, flow_type=flow_type, fallback_only=fallback_only)
                    tag = f"{start_day}" if start_day == end_day else f"{start_day}_to_{end_day}"
                    if fmt == "json":
                        body = json.dumps(
                            {"scope": scope, "start_day": start_day, "end_day": end_day, "rows": rows},
                            ensure_ascii=False,
                            indent=2,
                        ).encode("utf-8")
                        self._send_bytes(
                            200,
                            "application/json; charset=utf-8",
                            body,
                            {"Content-Disposition": f'attachment; filename="ptl-{scope}-{tag}.json"'},
                        )
                    else:
                        body = _format_csv_bytes(rows, scope)
                        self._send_bytes(
                            200,
                            "text/csv; charset=utf-8",
                            body,
                            {"Content-Disposition": f'attachment; filename="ptl-{scope}-{tag}.csv"'},
                        )
                    return

                if path == "/api/settings":
                    self._send_json(get_sanitized_settings())
                    return

                self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            except Exception as e:
                if logger is not None:
                    logger.warning("GET %s error: %s", path, e)
                self._send_json({"error": str(e)}, status=500)

        def do_POST(self) -> None:  # noqa: N802
            if not _is_localhost_host(self.headers.get("Host", "")) or not _is_allowed_origin(
                self.headers.get("Origin", "")
            ):
                self._send_json({"error": "Forbidden cross-origin request"}, status=HTTPStatus.FORBIDDEN)
                return

            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            try:
                body = self._read_json_body()
            except Exception as e:
                self._send_json({"error": f"Invalid JSON: {e}"}, status=HTTPStatus.BAD_REQUEST)
                return

            try:
                if path == "/api/settings":
                    saved = save_local_settings(body)
                    autostart_err = ""
                    if "autostart_enabled" in body:
                        res = set_autostart(
                            bool(body["autostart_enabled"]),
                            silent_mode=bool(saved.get("silent_mode", True)),
                            port=int(saved.get("web_port", 20129)),
                        )
                        if not res.get("ok"):
                            autostart_err = str(res.get("error") or "Autostart update failed")
                    elif get_autostart_status().get("enabled") and ("silent_mode" in body or "web_port" in body):
                        res = set_autostart(
                            True,
                            silent_mode=bool(saved.get("silent_mode", True)),
                            port=int(saved.get("web_port", 20129)),
                        )
                        if not res.get("ok"):
                            autostart_err = str(res.get("error") or "Autostart update failed")
                    if state is not None:
                        state.request_reload()
                    if autostart_err:
                        self._send_json({"ok": False, "error": autostart_err, "settings": get_sanitized_settings()}, status=400)
                        return
                    self._send_json({"ok": True, "settings": get_sanitized_settings()})
                    return

                if path == "/api/settings/test":
                    mode = str(body.get("mode") or load_local_settings()["mode"]).strip()
                    controller = ""
                    secret = ""
                    incoming_secret = str(body.get("secret") or "")
                    if mode == "external_config":
                        ext_path = str(body.get("external_config_path") or load_local_settings()["external_config_path"]).strip()
                        if not ext_path:
                            self._send_json({"ok": False, "error": "External config path is empty"})
                            return
                        parsed_ext = parse_external_config(ext_path)
                        controller = parsed_ext["controller"]
                        secret = parsed_ext["secret"]
                    elif mode == "manual":
                        controller = normalize_controller(str(body.get("controller") or ""))
                        if incoming_secret:
                            secret = incoming_secret
                        elif not body.get("clear_secret"):
                            secret = str(load_local_settings().get("secret") or "")
                    else:
                        rt = load_runtime_config()
                        controller = str(rt.get("controller") or "")
                        secret = incoming_secret or str(rt.get("secret") or "")
                    res = test_api_connection(controller, secret, timeout=3.0)
                    res["controller"] = controller
                    self._send_json(res)
                    return

                self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            except Exception as e:
                if logger is not None:
                    logger.warning("POST %s error: %s", path, e)
                self._send_json({"ok": False, "error": str(e)}, status=400)

    return DashboardHandler


def create_web_server(
    db: TrafficDB,
    state: Any | None = None,
    host: str = "127.0.0.1",
    port: int = 20129,
    logger: logging.Logger | None = None,
) -> ThreadingHTTPServer:
    class ReusableServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    handler = _make_handler(db=db, state=state, logger=logger)
    return ReusableServer((host, port), handler)


def start_web_server_in_thread(
    db: TrafficDB,
    state: Any | None = None,
    port: int = 20129,
    logger: logging.Logger | None = None,
) -> tuple[ThreadingHTTPServer, threading.Thread]:
    server = create_web_server(db=db, state=state, host="127.0.0.1", port=port, logger=logger)
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="ptl-web")
    thread.start()
    return server, thread


def main() -> int:
    parser = argparse.ArgumentParser(description="Proxy Traffic Lens standalone web dashboard")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite database")
    parser.add_argument("--port", type=int, default=int(DEFAULT_SETTINGS["web_port"]), help="Port on 127.0.0.1")
    args = parser.parse_args()

    db = TrafficDB(args.db)
    server = create_web_server(db=db, state=None, host="127.0.0.1", port=args.port)
    print(f"Proxy Traffic Lens dashboard running at http://127.0.0.1:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
