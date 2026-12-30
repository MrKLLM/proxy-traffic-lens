from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

APP_DIR = Path(__file__).resolve().parent
LOCAL_CONFIG_PATH = APP_DIR / "config.local.json"
LOCAL_ALIASES_PATH = APP_DIR / "rule_aliases.json"
DEFAULT_DB_PATH = APP_DIR / "data" / "traffic.db"
DEFAULT_PID_PATH = APP_DIR / "data" / "collector.pid"
DEFAULT_LOG_PATH = APP_DIR / "data" / "collector.log"

AUTO_PROBE_CONTROLLERS = (
    "127.0.0.1:20123",
    "127.0.0.1:9090",
    "127.0.0.1:9097",
)

DEFAULT_SETTINGS: dict[str, Any] = {
    "mode": "auto",  # "auto" | "external_config" | "manual"
    "external_config_path": "",
    "controller": "127.0.0.1:9090",
    "secret": "",
    "final_tag": "",
    "web_host": "127.0.0.1",
    "web_port": 20129,
    "flush_interval": 10,
    "silent_mode": True,
    "direct_keywords": ["direct", "直连", "国内"],
    "reject_keywords": ["reject", "block", "拦截", "广告"],
    "fallback_keywords": ["漏网之鱼", "final", "match", "fallback"],
}

_alias_cache_lock = threading.Lock()
_alias_cache: tuple[float, Path, list[dict[str, Any]]] | None = None

_RE_RULE_SET = re.compile(r"rule_set=\[([^\]]+)\]")
_RE_PROCESS_NAME = re.compile(r"process_name=\[([^\]]+)\]")
_RE_CLASH_MODE = re.compile(r"clash_mode=([^\s=>\]]+)")
_RE_NETWORK = re.compile(r"network=([^\s=>\]]+)")
_RE_YAML_CTRL = re.compile(r"^\s*external[-_]controller\s*:\s*['\"]?([^'\"#\r\n]+)", re.MULTILINE)
_RE_YAML_SECRET = re.compile(r"^\s*secret\s*:\s*['\"]?([^'\"#\r\n]*)", re.MULTILINE)


def normalize_controller(raw: str) -> str:
    value = (raw or "").strip()
    if not value:
        return ""
    value = re.sub(r"^https?://", "", value, flags=re.IGNORECASE)
    value = re.sub(r"^wss?://", "", value, flags=re.IGNORECASE)
    value = value.strip().rstrip("/")
    if value.startswith(":"):
        value = "127.0.0.1" + value
    elif value.startswith("0.0.0.0:"):
        value = "127.0.0.1:" + value.split(":", 1)[1]
    elif value.startswith("[::]:"):
        value = "127.0.0.1:" + value.split("]:", 1)[1]
    return value


def extract_process_name(process_path: str) -> str:
    raw = (process_path or "").strip()
    if not raw:
        return "(unknown)"
    name = raw.replace("\\", "/").rsplit("/", 1)[-1].strip()
    return name or "(unknown)"


def load_local_settings() -> dict[str, Any]:
    merged = dict(DEFAULT_SETTINGS)
    merged["direct_keywords"] = list(DEFAULT_SETTINGS["direct_keywords"])
    merged["reject_keywords"] = list(DEFAULT_SETTINGS["reject_keywords"])
    merged["fallback_keywords"] = list(DEFAULT_SETTINGS["fallback_keywords"])
    if not LOCAL_CONFIG_PATH.exists():
        return merged
    try:
        data = json.loads(LOCAL_CONFIG_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            for key in DEFAULT_SETTINGS:
                if key in data and data[key] is not None:
                    merged[key] = data[key]
    except (OSError, json.JSONDecodeError):
        pass
    merged["controller"] = normalize_controller(str(merged.get("controller") or "")) or "127.0.0.1:9090"
    merged["web_host"] = "127.0.0.1"
    merged["mode"] = merged["mode"] if merged.get("mode") in ("auto", "external_config", "manual") else "auto"
    return merged


def save_local_settings(payload: dict[str, Any]) -> dict[str, Any]:
    current = load_local_settings()
    mode = str(payload.get("mode", current["mode"])).strip()
    if mode not in ("auto", "external_config", "manual"):
        raise ValueError("Invalid mode; expected auto, external_config, or manual")

    web_port = int(payload.get("web_port", current["web_port"]))
    if not (1024 <= web_port <= 65535):
        raise ValueError("web_port must be between 1024 and 65535")

    flush_interval = int(payload.get("flush_interval", current["flush_interval"]))
    if not (2 <= flush_interval <= 300):
        raise ValueError("flush_interval must be between 2 and 300 seconds")

    external_config_path = str(payload.get("external_config_path", current["external_config_path"])).strip()
    controller = normalize_controller(str(payload.get("controller", current["controller"]))) or "127.0.0.1:9090"
    final_tag = str(payload.get("final_tag", current["final_tag"])).strip()

    keep_secret = bool(payload.get("keep_secret", True))
    clear_secret = bool(payload.get("clear_secret", False))
    incoming_secret = payload.get("secret")
    if clear_secret:
        secret = ""
    elif incoming_secret is not None and str(incoming_secret) != "":
        secret = str(incoming_secret)
    elif keep_secret:
        secret = str(current.get("secret") or "")
    else:
        secret = ""

    def _normalize_kw(val: Any, fallback: list[str]) -> list[str]:
        if isinstance(val, str):
            items = [x.strip() for x in val.split(",") if x.strip()]
            return items or list(fallback)
        if isinstance(val, list):
            items = [str(x).strip() for x in val if str(x).strip()]
            return items or list(fallback)
        return list(fallback)

    new_settings = {
        "mode": mode,
        "external_config_path": external_config_path,
        "controller": controller,
        "secret": secret,
        "final_tag": final_tag,
        "web_host": "127.0.0.1",
        "web_port": web_port,
        "flush_interval": flush_interval,
        "silent_mode": bool(payload.get("silent_mode", current.get("silent_mode", True))),
        "direct_keywords": _normalize_kw(payload.get("direct_keywords", current["direct_keywords"]), DEFAULT_SETTINGS["direct_keywords"]),
        "reject_keywords": _normalize_kw(payload.get("reject_keywords", current["reject_keywords"]), DEFAULT_SETTINGS["reject_keywords"]),
        "fallback_keywords": _normalize_kw(payload.get("fallback_keywords", current["fallback_keywords"]), DEFAULT_SETTINGS["fallback_keywords"]),
    }

    tmp_path = LOCAL_CONFIG_PATH.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(new_settings, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp_path, LOCAL_CONFIG_PATH)
    return new_settings


def parse_external_config(path: str | Path) -> dict[str, str]:
    p = Path(path).expanduser()
    if not p.is_file():
        raise FileNotFoundError(f"Config file not found: {p}")
    suffix = p.suffix.lower()
    raw = p.read_text(encoding="utf-8")
    if suffix == ".json":
        data = json.loads(raw)
        api = (data.get("experimental") or {}).get("clash_api") or {}
        controller = normalize_controller(str(api.get("external_controller") or ""))
        secret = str(api.get("secret") or "")
        final_tag = str((data.get("route") or {}).get("final") or "")
        return {"controller": controller, "secret": secret, "final_tag": final_tag, "core_hint": "sing-box"}

    # YAML (Mihomo / Clash Meta)
    controller = ""
    secret = ""
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(raw) or {}
        if isinstance(data, dict):
            controller = normalize_controller(
                str(data.get("external-controller") or data.get("external_controller") or "")
            )
            secret = str(data.get("secret") or "")
    except Exception:
        m_ctrl = _RE_YAML_CTRL.search(raw)
        m_sec = _RE_YAML_SECRET.search(raw)
        if m_ctrl:
            controller = normalize_controller(m_ctrl.group(1).strip())
        if m_sec:
            secret = m_sec.group(1).strip()
    return {"controller": controller, "secret": secret, "final_tag": "", "core_hint": "mihomo"}


def _probe_controller(controller: str, secret: str = "", timeout: float = 1.0) -> bool:
    url = f"http://{controller}/version"
    req = urllib.request.Request(url)
    if secret:
        req.add_header("Authorization", f"Bearer {secret}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def test_api_connection(controller: str, secret: str = "", timeout: float = 3.0) -> dict[str, Any]:
    ctrl = normalize_controller(controller)
    if not ctrl:
        return {"ok": False, "version": "", "active_conns": 0, "error": "Empty controller address"}
    headers = {"Authorization": f"Bearer {secret}"} if secret else {}
    version = ""
    try:
        req_ver = urllib.request.Request(f"http://{ctrl}/version", headers=headers)
        with urllib.request.urlopen(req_ver, timeout=timeout) as resp:
            ver_data = json.loads(resp.read().decode("utf-8", errors="replace"))
            version = str(ver_data.get("version") or ver_data.get("meta") or "ok")
    except urllib.error.HTTPError as e:
        return {"ok": False, "version": "", "active_conns": 0, "error": f"HTTP {e.code}"}
    except Exception as e:
        return {"ok": False, "version": "", "active_conns": 0, "error": str(e)}

    active_conns = 0
    try:
        req_conn = urllib.request.Request(f"http://{ctrl}/connections", headers=headers)
        with urllib.request.urlopen(req_conn, timeout=timeout) as resp:
            conn_data = json.loads(resp.read().decode("utf-8", errors="replace"))
            active_conns = len(conn_data.get("connections") or [])
    except Exception:
        pass

    return {"ok": True, "version": version, "active_conns": active_conns, "error": ""}


def load_runtime_config(
    cli_config_path: str | None = None,
    cli_controller: str | None = None,
    cli_secret: str | None = None,
) -> dict[str, Any]:
    settings = load_local_settings()
    resolved = dict(settings)
    source = "default"
    core_hint = "auto"

    env_cfg = os.environ.get("PTL_CONFIG_PATH") or os.environ.get("SINGBOX_CONFIG")
    env_ctrl = os.environ.get("PTL_CONTROLLER")
    env_secret = os.environ.get("PTL_SECRET")

    cfg_path = cli_config_path or env_cfg
    if cfg_path:
        parsed = parse_external_config(cfg_path)
        resolved["controller"] = parsed["controller"] or resolved["controller"]
        resolved["secret"] = parsed["secret"]
        if parsed["final_tag"]:
            resolved["final_tag"] = parsed["final_tag"]
        source = f"config:{Path(cfg_path).name}"
        core_hint = parsed["core_hint"]
    elif cli_controller or env_ctrl:
        resolved["controller"] = normalize_controller(cli_controller or env_ctrl or "")
        resolved["secret"] = cli_secret if cli_secret is not None else (env_secret or "")
        source = "cli/env"
    elif settings["mode"] == "external_config" and settings.get("external_config_path"):
        try:
            parsed = parse_external_config(settings["external_config_path"])
            resolved["controller"] = parsed["controller"] or resolved["controller"]
            resolved["secret"] = parsed["secret"]
            if parsed["final_tag"] and not resolved.get("final_tag"):
                resolved["final_tag"] = parsed["final_tag"]
            source = f"external:{Path(settings['external_config_path']).name}"
            core_hint = parsed["core_hint"]
        except Exception as e:
            resolved["config_error"] = str(e)
            source = "external:error"
    elif settings["mode"] == "manual":
        resolved["controller"] = normalize_controller(settings["controller"]) or "127.0.0.1:9090"
        resolved["secret"] = str(settings.get("secret") or "")
        source = "manual"
    else:
        # Auto mode: probe common local controller ports
        found = ""
        for candidate in AUTO_PROBE_CONTROLLERS:
            if _probe_controller(candidate, settings.get("secret", ""), timeout=0.6):
                found = candidate
                break
        if found:
            resolved["controller"] = found
            source = "auto:probe"
        else:
            resolved["controller"] = normalize_controller(settings["controller"]) or "127.0.0.1:9090"
            source = "auto:default"

    if cli_secret is not None:
        resolved["secret"] = cli_secret
    elif env_secret is not None and not cfg_path and not (cli_controller or env_ctrl):
        resolved["secret"] = env_secret

    resolved["resolved_source"] = source
    resolved["core_hint"] = core_hint
    return resolved


def get_sanitized_settings() -> dict[str, Any]:
    local = load_local_settings()
    runtime = load_runtime_config()
    aliases = load_rule_aliases()
    return {
        "mode": local["mode"],
        "external_config_path": local["external_config_path"],
        "controller": local["controller"],
        "has_secret": bool(local.get("secret")),
        "resolved_has_secret": bool(runtime.get("secret")),
        "resolved_controller": runtime.get("controller", ""),
        "resolved_source": runtime.get("resolved_source", ""),
        "core_hint": runtime.get("core_hint", "auto"),
        "final_tag": local["final_tag"],
        "resolved_final_tag": runtime.get("final_tag", ""),
        "web_host": "127.0.0.1",
        "web_port": local["web_port"],
        "flush_interval": local["flush_interval"],
        "silent_mode": bool(local.get("silent_mode", True)),
        "system": get_autostart_status(),
        "direct_keywords": local["direct_keywords"],
        "reject_keywords": local["reject_keywords"],
        "fallback_keywords": local["fallback_keywords"],
        "aliases_count": len(aliases),
        "aliases_path_exists": LOCAL_ALIASES_PATH.exists(),
    }


def get_startup_shortcut_path() -> Path | None:
    if os.name != "nt":
        return None
    appdata = os.environ.get("APPDATA", "")
    if not appdata:
        return None
    return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "ProxyTrafficLens.lnk"


def _find_python_executable(silent: bool = True) -> str:
    target_name = "pythonw.exe" if silent else "python.exe"
    sibling = Path(sys.executable).parent / target_name
    if sibling.is_file():
        return str(sibling)
    found = shutil.which(target_name)
    if found:
        return found
    return sys.executable


def get_autostart_status(shortcut_path: Path | None = None) -> dict[str, Any]:
    target = shortcut_path if shortcut_path is not None else get_startup_shortcut_path()
    exe_name = Path(sys.executable).name
    return {
        "supported": os.name == "nt",
        "enabled": bool(target and target.is_file()),
        "shortcut_path": str(target) if target else "",
        "running_silent": os.name == "nt" and exe_name.lower() == "pythonw.exe",
        "executable": exe_name,
    }


def set_autostart(
    enabled: bool,
    silent_mode: bool = True,
    port: int = 20129,
    shortcut_path: Path | None = None,
) -> dict[str, Any]:
    target = shortcut_path if shortcut_path is not None else get_startup_shortcut_path()
    if target is None or (os.name != "nt" and shortcut_path is None):
        return {"ok": False, "error": "Windows autostart only"}

    if not enabled:
        try:
            target.unlink(missing_ok=True)
        except OSError as e:
            return {"ok": False, "error": str(e)}
        return {"ok": True, "enabled": False, "shortcut_path": str(target)}

    py_exe = _find_python_executable(silent=silent_mode)
    collector = str(APP_DIR / "collector.py")
    args = f'-X utf8 "{collector}" --web --port {int(port)}'
    win_style = 7 if silent_mode else 1

    def _ps_quote(s: str) -> str:
        return "'" + s.replace("'", "''") + "'"

    ps_script = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$sc = $ws.CreateShortcut({_ps_quote(str(target))}); "
        f"$sc.TargetPath = {_ps_quote(py_exe)}; "
        f"$sc.Arguments = {_ps_quote(args)}; "
        f"$sc.WorkingDirectory = {_ps_quote(str(APP_DIR))}; "
        f"$sc.WindowStyle = {win_style}; "
        "$sc.Description = 'Proxy Traffic Lens background collector and dashboard'; "
        "$sc.Save()"
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        capture_output=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        timeout=10,
    )
    if res.returncode != 0:
        err = res.stderr.decode("mbcs", errors="replace").strip() or "Failed to create startup shortcut"
        return {"ok": False, "error": err}
    return {"ok": True, "enabled": True, "silent_mode": silent_mode, "shortcut_path": str(target)}


def load_rule_aliases(path: Path | None = None) -> list[dict[str, Any]]:
    global _alias_cache
    target = path or LOCAL_ALIASES_PATH
    if not target.is_file():
        return []
    try:
        mtime = target.stat().st_mtime
    except OSError:
        return []
    with _alias_cache_lock:
        if _alias_cache and _alias_cache[0] == mtime and _alias_cache[1] == target:
            return _alias_cache[2]
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
        parsed: list[dict[str, Any]] = []
        if isinstance(data, list):
            for entry in data:
                if not isinstance(entry, dict):
                    continue
                label = str(entry.get("label") or "").strip()
                if not label:
                    continue
                item: dict[str, Any] = {"label": label}
                if isinstance(entry.get("match"), list) and entry["match"]:
                    item["match"] = [str(x) for x in entry["match"] if str(x)]
                elif isinstance(entry.get("match"), str) and entry["match"].strip():
                    item["match"] = [entry["match"].strip()]
                if isinstance(entry.get("regex"), str) and entry["regex"].strip():
                    try:
                        item["regex"] = re.compile(entry["regex"])
                    except re.error:
                        continue
                if "match" in item or "regex" in item:
                    parsed.append(item)
        with _alias_cache_lock:
            _alias_cache = (mtime, target, parsed)
        return parsed
    except (OSError, json.JSONDecodeError):
        return []


def _format_generic_rule_label(raw_rule: str, rule: str, payload: str, policy_group: str, is_fallback: bool) -> str:
    if is_fallback and rule.lower() in ("", "match", "final", "default"):
        return "Fallback / Match"
    if not raw_rule:
        return f"{policy_group} · default" if policy_group else "Fallback / Match"

    # Mihomo / Clash style: rule="DomainSuffix", rulePayload="google.com"
    if payload and "rule_set=" not in rule and "=>" not in rule:
        return f"{rule} · {payload}"

    # sing-box rule_set=[a b c ...]
    m_rs = _RE_RULE_SET.search(raw_rule)
    if m_rs:
        items = [x.strip() for x in m_rs.group(1).split() if x.strip()]
        if len(items) == 1:
            return f"{policy_group} · {items[0]}"
        if 2 <= len(items) <= 3:
            return f"{policy_group} · {', '.join(items)}"
        if len(items) > 3:
            short_hash = hashlib.sha1(m_rs.group(1).encode("utf-8")).hexdigest()[:4]
            return f"{policy_group} · rule_set({len(items)}): {items[0]}, {items[1]}… [{short_hash}]"

    m_proc = _RE_PROCESS_NAME.search(raw_rule)
    if m_proc:
        procs = [x.strip() for x in m_proc.group(1).split() if x.strip()]
        return f"{policy_group} · process_name({len(procs)})"

    m_mode = _RE_CLASH_MODE.search(raw_rule)
    if m_mode:
        return f"clash_mode · {m_mode.group(1)}"

    m_net = _RE_NETWORK.search(raw_rule)
    if m_net:
        return f"network · {m_net.group(1)}"

    cond = raw_rule.split(" => ", 1)[0].strip()
    if len(cond) > 52:
        cond = cond[:51].rstrip() + "…"
    return cond or f"{policy_group} · rule"


def classify_connection(
    conn: dict[str, Any],
    settings: dict[str, Any] | None = None,
    aliases: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    cfg = settings or DEFAULT_SETTINGS
    direct_kws = [str(k).lower() for k in (cfg.get("direct_keywords") or DEFAULT_SETTINGS["direct_keywords"])]
    reject_kws = [str(k).lower() for k in (cfg.get("reject_keywords") or DEFAULT_SETTINGS["reject_keywords"])]
    fallback_kws = [str(k).lower() for k in (cfg.get("fallback_keywords") or DEFAULT_SETTINGS["fallback_keywords"])]
    final_tag = str(cfg.get("final_tag") or "").strip()

    chains = [str(x) for x in (conn.get("chains") or []) if x is not None]
    leaf_outbound = chains[0] if chains else "unknown"
    policy_group = chains[-1] if chains else "unknown"
    leaf_lower = leaf_outbound.lower()
    group_lower = policy_group.lower()

    rule = str(conn.get("rule") or "").strip()
    payload = str(conn.get("rulePayload") or "").strip()
    raw_rule = f"{rule}({payload})" if (payload and payload not in rule) else rule

    # Determine flow_type: direct | reject | proxy
    if leaf_lower in ("direct", "direct-out") or (
        len(chains) == 1 and any(kw in group_lower for kw in direct_kws)
    ):
        flow_type = "direct"
    elif leaf_lower in ("block", "reject", "reject-drop") or any(kw in group_lower for kw in reject_kws):
        flow_type = "reject"
    else:
        flow_type = "proxy"

    # Determine fallback
    rule_lower = raw_rule.strip().lower()
    is_fallback = False
    if flow_type == "proxy":
        if final_tag and policy_group == final_tag:
            is_fallback = True
        elif any(kw in group_lower for kw in fallback_kws):
            is_fallback = True
        elif rule_lower in ("", "match", "final", "default"):
            is_fallback = True
        elif rule_lower.startswith(("default ", "final ", "match ", "match(")):
            is_fallback = True

    # Resolve friendly rule label via local aliases first
    rule_label = ""
    if aliases:
        for alias in aliases:
            if "regex" in alias:
                if alias["regex"].search(raw_rule):
                    rule_label = alias["label"]
                    break
            elif "match" in alias:
                if all(tok in raw_rule for tok in alias["match"]):
                    rule_label = alias["label"]
                    break

    if not rule_label:
        rule_label = _format_generic_rule_label(raw_rule, rule, payload, policy_group, is_fallback)

    meta = conn.get("metadata") or {}
    host = str(meta.get("host") or "").strip() or str(meta.get("destinationIP") or "").strip() or "(unknown)"
    process_name = extract_process_name(str(meta.get("processPath") or meta.get("process") or ""))

    return {
        "flow_type": flow_type,
        "is_fallback": 1 if is_fallback else 0,
        "policy_group": policy_group,
        "outbound_node": leaf_outbound,
        "rule_label": rule_label,
        "raw_rule": raw_rule,
        "host": host,
        "process_name": process_name,
    }
