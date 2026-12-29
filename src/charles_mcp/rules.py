"""Hot-reloadable Charles Proxy & Proxyman rule engine + async Breakpoint coordinator."""

from __future__ import annotations

import asyncio
import copy
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import (
    AppPaths,
    DEFAULT_MAX_BODY_BYTES,
    THROTTLE_PRESETS,
    MatchSpec,
    match_host_port,
    normalize_host_pattern,
)
from .redaction import default_redaction_config


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:8]}"


def default_rules_state() -> dict[str, Any]:
    return {
        "recording": True,
        "max_body_bytes": DEFAULT_MAX_BODY_BYTES,
        "ssl_proxying": {
            "mode": "selective",  # "selective" | "all" | "off"
            "include": [],  # list of {"id", "host", "port", "enabled"}
            "exclude": [],  # list of {"id", "host", "port", "enabled"}
            "ssl_insecure_upstream": False,
            "client_certs": [],  # list of {"id", "host", "cert_path", "enabled"}
        },
        "focus_hosts": [],
        "recording_filter": {
            "include": [],  # empty = record everything
            "exclude": [],
        },
        "acl": {
            "enabled": True,
            "allowed_ips": ["127.0.0.1", "::1", "::ffff:127.0.0.1"],
        },
        "map_local": [],
        "map_remote": [],
        "rewrite_rules": [],
        "breakpoints": [],
        "script_hooks": [],
        "throttle": {
            "enabled": False,
            "preset": None,
            "download_kbps": 1600.0,
            "upload_kbps": 768.0,
            "latency_ms": 0,
            "jitter_ms": 0,
            "error_rate_percent": 0.0,
            "only_selected_hosts": False,
            "selected_hosts": [],
        },
        "block_list": [],  # {"id", "match", "action": "drop"|"403"|"404", "enabled"}
        "allow_list": {
            "enabled": False,
            "hosts": [],
        },
        "dns_spoof": [],  # {"id", "host", "target_ip", "target_port", "enabled"}
        "no_caching": {
            "enabled": False,
            "only_selected_hosts": False,
            "hosts": [],
        },
        "block_cookies": {
            "enabled": False,
            "block_request_cookies": True,
            "block_response_set_cookie": True,
            "only_selected_hosts": False,
            "hosts": [],
        },
        "mirror": {
            "enabled": False,
            "save_dir": None,
            "hosts": [],
        },
        "reverse_proxies": [],  # {"id", "local_port", "target_url", "enabled"}
        "upstream_proxy": {
            "enabled": False,
            "url": None,
            "auth": None,
        },
        "protocol_listeners": {
            "socks5": {"enabled": False, "port": 1080},
            "dns": {"enabled": False, "port": 5353},
            "services": [],  # {"id", "name", "protocol", "local_port", "target_host", "target_port", "tls", "enabled"}
        },
        "protocol_rules": [],  # {"id", "name", "protocol", "direction", "topic", "event", "match_text", "replace_text", "replace_payload", "regex", "action", "delay_ms", "enabled"}
        "redaction": default_redaction_config(),
    }


@dataclass
class PendingBreakpoint:
    flow_id: str
    rule_id: str
    phase: str  # "request" | "response"
    created_at: float
    timeout_seconds: float
    timeout_action: str
    snapshot: dict[str, Any]
    event: asyncio.Event = field(default_factory=asyncio.Event)
    resolution: dict[str, Any] | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "rule_id": self.rule_id,
            "phase": self.phase,
            "waiting_seconds": round(time.time() - self.created_at, 2),
            "timeout_seconds": self.timeout_seconds,
            "timeout_action": self.timeout_action,
            "snapshot": self.snapshot,
        }


class BreakpointCoordinator:
    """Coordinates live paused flows waiting for agent resolution over the Control API."""

    def __init__(self) -> None:
        self._pending: dict[str, PendingBreakpoint] = {}

    async def pause_and_wait(
        self,
        *,
        flow_id: str,
        rule_id: str,
        phase: str,
        snapshot: dict[str, Any],
        timeout_seconds: float = 30.0,
        timeout_action: str = "resume",
    ) -> dict[str, Any]:
        bp = PendingBreakpoint(
            flow_id=flow_id,
            rule_id=rule_id,
            phase=phase,
            created_at=time.time(),
            timeout_seconds=timeout_seconds,
            timeout_action=timeout_action,
            snapshot=snapshot,
        )
        self._pending[flow_id] = bp
        try:
            await asyncio.wait_for(bp.event.wait(), timeout=max(1.0, float(timeout_seconds)))
            return bp.resolution or {"action": "resume"}
        except asyncio.TimeoutError:
            return {"action": timeout_action, "timed_out": True}
        finally:
            self._pending.pop(flow_id, None)

    def list_pending(self) -> list[dict[str, Any]]:
        return [bp.to_public_dict() for bp in self._pending.values()]

    def resolve(self, flow_id: str, resolution: dict[str, Any]) -> dict[str, Any]:
        bp = self._pending.get(flow_id)
        if not bp:
            raise KeyError(f"No pending breakpoint with flow_id='{flow_id}'")
        bp.resolution = resolution
        bp.event.set()
        return {"resolved": True, "flow_id": flow_id, "action": resolution.get("action", "resume")}

    def resolve_all(self, action: str = "resume") -> dict[str, Any]:
        ids = list(self._pending.keys())
        for fid in ids:
            self.resolve(fid, {"action": action})
        return {"resolved_count": len(ids), "flow_ids": ids}


class RuleManager:
    """Persists and evaluates all Charles Proxy & Proxyman rules in real time."""

    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths.ensure()
        self._lock = threading.RLock()
        self.state: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        base = default_rules_state()
        if self.paths.rules_file.is_file():
            try:
                loaded = json.loads(self.paths.rules_file.read_text(encoding="utf-8"))
                self._deep_merge(base, loaded)
            except Exception:
                pass
        else:
            self._save_unlocked(base)
        return base

    @staticmethod
    def _deep_merge(dst: dict[str, Any], src: dict[str, Any]) -> None:
        for k, v in src.items():
            if k in dst and isinstance(dst[k], dict) and isinstance(v, dict):
                RuleManager._deep_merge(dst[k], v)
            else:
                dst[k] = v

    def _save_unlocked(self, state: dict[str, Any] | None = None) -> None:
        target = state if state is not None else self.state
        self.paths.rules_file.write_text(
            json.dumps(target, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    def save(self) -> None:
        with self._lock:
            self._save_unlocked()

    def reload(self) -> dict[str, Any]:
        with self._lock:
            self.state = self._load()
            return copy.deepcopy(self.state)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return copy.deepcopy(self.state)

    def reset(self) -> dict[str, Any]:
        with self._lock:
            self.state = default_rules_state()
            self._save_unlocked()
            return copy.deepcopy(self.state)

    def import_profile(self, profile: dict[str, Any], replace: bool = True) -> dict[str, Any]:
        with self._lock:
            if replace:
                base = default_rules_state()
                self._deep_merge(base, profile)
                self.state = base
            else:
                self._deep_merge(self.state, profile)
            self._save_unlocked()
            return copy.deepcopy(self.state)

    # ---------- SSL Proxying ----------
    def should_intercept_ssl(self, host: str, port: int = 443) -> tuple[bool, str]:
        with self._lock:
            cfg = self.state["ssl_proxying"]
            mode = cfg.get("mode", "selective")
            if mode == "off":
                return False, "ssl_proxying_off"

            for exc in cfg.get("exclude", []):
                if exc.get("enabled", True) and match_host_port(host, port, exc["host"], exc.get("port", "*")):
                    return False, f"ssl_excluded:{exc['host']}:{exc.get('port', '*')}"

            if mode == "all":
                return True, "ssl_mode_all"

            for inc in cfg.get("include", []):
                if inc.get("enabled", True) and match_host_port(host, port, inc["host"], inc.get("port", "*")):
                    return True, f"ssl_included:{inc['host']}:{inc.get('port', '*')}"

            return False, "ssl_not_in_include_list"

    def ssl_add(self, pattern: str, *, list_type: str = "include", port: str | None = None) -> dict[str, Any]:
        with self._lock:
            ph, pp = normalize_host_pattern(pattern)
            if port is not None:
                pp = str(port)
            bucket = self.state["ssl_proxying"]["exclude" if list_type == "exclude" else "include"]
            for item in bucket:
                if item["host"] == ph and item.get("port", "*") == pp:
                    item["enabled"] = True
                    self._save_unlocked()
                    return item
            entry = {"id": _new_id("ssl"), "host": ph, "port": pp, "enabled": True}
            bucket.append(entry)
            self._save_unlocked()
            return entry

    def ssl_remove(self, pattern_or_id: str, *, list_type: str = "include") -> dict[str, Any]:
        with self._lock:
            bucket_key = "exclude" if list_type == "exclude" else "include"
            bucket = self.state["ssl_proxying"][bucket_key]
            ph, pp = normalize_host_pattern(pattern_or_id)
            before = len(bucket)
            self.state["ssl_proxying"][bucket_key] = [
                it
                for it in bucket
                if it["id"] != pattern_or_id and not (it["host"] == ph and (pp == "*" or it.get("port", "*") == pp))
            ]
            self._save_unlocked()
            return {"removed": before - len(self.state["ssl_proxying"][bucket_key]), "ssl_proxying": copy.deepcopy(self.state["ssl_proxying"])}

    def ssl_set_mode(self, mode: str, ssl_insecure_upstream: bool | None = None) -> dict[str, Any]:
        if mode not in ("selective", "all", "off"):
            raise ValueError("mode must be 'selective', 'all', or 'off'")
        with self._lock:
            self.state["ssl_proxying"]["mode"] = mode
            if ssl_insecure_upstream is not None:
                self.state["ssl_proxying"]["ssl_insecure_upstream"] = bool(ssl_insecure_upstream)
            self._save_unlocked()
            return copy.deepcopy(self.state["ssl_proxying"])

    # ---------- ACL & Recording Filter ----------
    def is_client_allowed(self, ip: str) -> bool:
        with self._lock:
            acl = self.state["acl"]
            if not acl.get("enabled", True):
                return True
            allowed = acl.get("allowed_ips", [])
            if "*" in allowed or "0.0.0.0/0" in allowed:
                return True
            norm = ip.replace("::ffff:", "") if ip.startswith("::ffff:") else ip
            for entry in allowed:
                e_norm = entry.replace("::ffff:", "") if entry.startswith("::ffff:") else entry
                if e_norm == norm or (e_norm.endswith(".*") and norm.startswith(e_norm[:-1])):
                    return True
            return False

    def should_record(self, host: str, port: int = 443) -> bool:
        with self._lock:
            if not self.state.get("recording", True):
                return False
            rf = self.state["recording_filter"]
            for exc in rf.get("exclude", []):
                ph, pp = normalize_host_pattern(exc)
                if match_host_port(host, port, ph, pp):
                    return False
            inc_list = rf.get("include", [])
            if inc_list:
                return any(match_host_port(host, port, *normalize_host_pattern(inc)) for inc in inc_list)
            return True

    # ---------- Generic Rule Collection CRUD ----------
    def list_rules(self, collection: str) -> list[dict[str, Any]]:
        with self._lock:
            return copy.deepcopy(self.state[collection])

    def add_rule(self, collection: str, prefix: str, rule_data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            entry = copy.deepcopy(rule_data)
            entry.setdefault("id", _new_id(prefix))
            entry.setdefault("enabled", True)
            self.state[collection].append(entry)
            self._save_unlocked()
            return copy.deepcopy(entry)

    def update_rule(self, collection: str, rule_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            for item in self.state[collection]:
                if item.get("id") == rule_id:
                    for k, v in updates.items():
                        if k != "id":
                            item[k] = v
                    self._save_unlocked()
                    return copy.deepcopy(item)
            raise KeyError(f"Rule '{rule_id}' not found in '{collection}'")

    def remove_rule(self, collection: str, rule_id: str) -> dict[str, Any]:
        with self._lock:
            before = len(self.state[collection])
            self.state[collection] = [it for it in self.state[collection] if it.get("id") != rule_id]
            self._save_unlocked()
            return {"removed": before - len(self.state[collection]), "remaining": len(self.state[collection])}

    def toggle_rule(self, collection: str, rule_id: str, enabled: bool | None = None) -> dict[str, Any]:
        with self._lock:
            for item in self.state[collection]:
                if item.get("id") == rule_id:
                    item["enabled"] = (not item.get("enabled", True)) if enabled is None else bool(enabled)
                    self._save_unlocked()
                    return copy.deepcopy(item)
            raise KeyError(f"Rule '{rule_id}' not found in '{collection}'")

    def clear_rules(self, collection: str) -> dict[str, Any]:
        with self._lock:
            count = len(self.state[collection])
            self.state[collection] = []
            self._save_unlocked()
            return {"cleared": count}

    # ---------- Specialized Match Evaluators ----------
    def match_first(self, collection: str, *, method: str, url: str) -> dict[str, Any] | None:
        with self._lock:
            for item in self.state[collection]:
                if not item.get("enabled", True):
                    continue
                spec = MatchSpec.from_dict(item.get("match"))
                if spec.matches(method=method, url=url):
                    return copy.deepcopy(item)
            return None

    def match_all(self, collection: str, *, method: str, url: str) -> list[dict[str, Any]]:
        with self._lock:
            hits: list[dict[str, Any]] = []
            for item in self.state[collection]:
                if not item.get("enabled", True):
                    continue
                spec = MatchSpec.from_dict(item.get("match"))
                if spec.matches(method=method, url=url):
                    hits.append(copy.deepcopy(item))
            return hits

    def check_block_or_allow(self, *, method: str, url: str, host: str, port: int) -> dict[str, Any] | None:
        with self._lock:
            allow_cfg = self.state["allow_list"]
            if allow_cfg.get("enabled"):
                allowed = any(
                    match_host_port(host, port, *normalize_host_pattern(h))
                    for h in allow_cfg.get("hosts", [])
                )
                if not allowed:
                    return {"id": "allow_list", "action": "403", "reason": "Blocked by Allow List"}

            for rule in self.state["block_list"]:
                if not rule.get("enabled", True):
                    continue
                spec = MatchSpec.from_dict(rule.get("match"))
                if spec.matches(method=method, url=url):
                    return copy.deepcopy(rule)
            return None

    def resolve_dns_spoof(self, host: str, port: int) -> tuple[str, int | None, str] | None:
        with self._lock:
            for rule in self.state["dns_spoof"]:
                if not rule.get("enabled", True):
                    continue
                ph, pp = normalize_host_pattern(rule["host"])
                if match_host_port(host, port, ph, pp):
                    return rule["target_ip"], rule.get("target_port"), rule["id"]
            return None

    def get_throttle_for_host(self, host: str, port: int) -> dict[str, Any] | None:
        with self._lock:
            t = self.state["throttle"]
            if not t.get("enabled"):
                return None
            if t.get("only_selected_hosts"):
                hosts = t.get("selected_hosts", [])
                if not any(match_host_port(host, port, *normalize_host_pattern(h)) for h in hosts):
                    return None
            return copy.deepcopy(t)

    def set_throttle(
        self,
        *,
        enabled: bool | None = None,
        preset: str | None = None,
        download_kbps: float | None = None,
        upload_kbps: float | None = None,
        latency_ms: int | None = None,
        jitter_ms: int | None = None,
        error_rate_percent: float | None = None,
        only_selected_hosts: bool | None = None,
        selected_hosts: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            t = self.state["throttle"]
            if preset:
                if preset not in THROTTLE_PRESETS:
                    raise ValueError(f"Unknown preset '{preset}'. Valid: {sorted(THROTTLE_PRESETS.keys())}")
                p = THROTTLE_PRESETS[preset]
                t["preset"] = preset
                t["download_kbps"] = p["download_kbps"]
                t["upload_kbps"] = p["upload_kbps"]
                t["latency_ms"] = p["latency_ms"]
                t["jitter_ms"] = p["jitter_ms"]
                t["error_rate_percent"] = p["error_rate_percent"]
                if enabled is None:
                    t["enabled"] = True
            if enabled is not None:
                t["enabled"] = bool(enabled)
            if download_kbps is not None:
                t["download_kbps"] = float(download_kbps)
            if upload_kbps is not None:
                t["upload_kbps"] = float(upload_kbps)
            if latency_ms is not None:
                t["latency_ms"] = int(latency_ms)
            if jitter_ms is not None:
                t["jitter_ms"] = int(jitter_ms)
            if error_rate_percent is not None:
                t["error_rate_percent"] = float(error_rate_percent)
            if only_selected_hosts is not None:
                t["only_selected_hosts"] = bool(only_selected_hosts)
            if selected_hosts is not None:
                t["selected_hosts"] = list(selected_hosts)
            self._save_unlocked()
            return copy.deepcopy(t)

    def should_no_cache(self, host: str, port: int) -> bool:
        with self._lock:
            nc = self.state["no_caching"]
            if not nc.get("enabled"):
                return False
            if nc.get("only_selected_hosts"):
                return any(match_host_port(host, port, *normalize_host_pattern(h)) for h in nc.get("hosts", []))
            return True

    def get_block_cookies(self, host: str, port: int) -> dict[str, Any] | None:
        with self._lock:
            bc = self.state["block_cookies"]
            if not bc.get("enabled"):
                return None
            if bc.get("only_selected_hosts"):
                if not any(match_host_port(host, port, *normalize_host_pattern(h)) for h in bc.get("hosts", [])):
                    return None
            return copy.deepcopy(bc)

    def should_mirror(self, host: str, port: int) -> dict[str, Any] | None:
        with self._lock:
            m = self.state["mirror"]
            if not m.get("enabled"):
                return None
            hosts = m.get("hosts", [])
            if hosts and not any(match_host_port(host, port, *normalize_host_pattern(h)) for h in hosts):
                return None
            return copy.deepcopy(m)

    # ---------- Multi-Protocol Listener & Rule Helpers ----------
    def get_protocol_hint_for_port(self, target_host: str, target_port: int, local_port: int | None = None) -> str | None:
        with self._lock:
            for svc in self.state.get("protocol_listeners", {}).get("services", []):
                if not svc.get("enabled", True):
                    continue
                if local_port and int(svc.get("local_port", 0)) == int(local_port):
                    return str(svc.get("protocol", "auto")).lower()
                if svc.get("target_host") == target_host and int(svc.get("target_port", 0)) == int(target_port):
                    return str(svc.get("protocol", "auto")).lower()
            # Well-known port hints
            port_map = {1883: "mqtt", 8883: "mqtt", 6379: "redis", 5683: "coap", 5684: "coap", 61613: "stomp"}
            return port_map.get(int(target_port))

    def get_matching_protocol_rules(self, protocol: str, direction: str) -> list[dict[str, Any]]:
        with self._lock:
            out: list[dict[str, Any]] = []
            proto_l = (protocol or "").lower()
            for r in self.state.get("protocol_rules", []):
                if not r.get("enabled", True):
                    continue
                rp = (r.get("protocol") or "*").lower()
                if rp != "*" and rp != proto_l and not (rp == "mqtt" and proto_l in ("mqtt", "mqtts", "mqtt-ws")):
                    continue
                rd = (r.get("direction") or "both").lower()
                if rd != "both" and rd != direction.lower():
                    continue
                out.append(copy.deepcopy(r))
            return out

    # ---------- Secret & Token Redaction ----------
    def get_redaction_config(self) -> dict[str, Any]:
        with self._lock:
            cfg = self.state.get("redaction")
            if not isinstance(cfg, dict):
                cfg = default_redaction_config()
                self.state["redaction"] = cfg
            return copy.deepcopy(cfg)

    def set_redaction(
        self,
        *,
        enabled: bool | None = None,
        mask_headers: list[str] | None = None,
        mask_key_patterns: list[str] | None = None,
        mask_query_params: list[str] | None = None,
        add_headers: list[str] | None = None,
        add_key_patterns: list[str] | None = None,
        add_query_params: list[str] | None = None,
        mask_value_patterns: bool | None = None,
        redact_raw_files: bool | None = None,
        preserve_jwt_claims: bool | None = None,
        reset: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            if reset or not isinstance(self.state.get("redaction"), dict):
                self.state["redaction"] = default_redaction_config()
            cfg = self.state["redaction"]
            if enabled is not None:
                cfg["enabled"] = bool(enabled)
            if mask_headers is not None:
                cfg["mask_headers"] = [h.lower().strip() for h in mask_headers if h.strip()]
            if mask_key_patterns is not None:
                cfg["mask_key_patterns"] = [p.strip() for p in mask_key_patterns if p.strip()]
            if mask_query_params is not None:
                cfg["mask_query_params"] = [q.lower().strip() for q in mask_query_params if q.strip()]
            if add_headers:
                cur = list(cfg.get("mask_headers", []))
                for h in add_headers:
                    hl = h.lower().strip()
                    if hl and hl not in cur:
                        cur.append(hl)
                cfg["mask_headers"] = cur
            if add_key_patterns:
                cur = list(cfg.get("mask_key_patterns", []))
                for p in add_key_patterns:
                    ps = p.strip()
                    if ps and ps not in cur:
                        cur.append(ps)
                cfg["mask_key_patterns"] = cur
            if add_query_params:
                cur = list(cfg.get("mask_query_params", []))
                for q in add_query_params:
                    ql = q.lower().strip()
                    if ql and ql not in cur:
                        cur.append(ql)
                cfg["mask_query_params"] = cur
            if mask_value_patterns is not None:
                cfg["mask_value_patterns"] = bool(mask_value_patterns)
            if redact_raw_files is not None:
                cfg["redact_raw_files"] = bool(redact_raw_files)
            if preserve_jwt_claims is not None:
                cfg["preserve_jwt_claims"] = bool(preserve_jwt_claims)
            self._save_unlocked()
            return copy.deepcopy(cfg)
