"""Mobile Simulator, Emulator & Physical Device setup helpers (Android ADB, iOS Simulator, iOS Device, CLI snippets)."""

from __future__ import annotations

import platform
import shutil
import subprocess
from pathlib import Path
from typing import Any

from .ca import CAManager
from .config import AppPaths, detect_lan_ip


NETWORK_SECURITY_CONFIG_XML = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </debug-overrides>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
"""


def _run(cmd: list[str], timeout: int = 15) -> dict[str, Any]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return {
            "command": " ".join(cmd),
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
            "ok": proc.returncode == 0,
        }
    except FileNotFoundError:
        return {"command": " ".join(cmd), "returncode": 127, "stdout": "", "stderr": f"Binary not found: {cmd[0]}", "ok": False}
    except subprocess.TimeoutExpired:
        return {"command": " ".join(cmd), "returncode": 124, "stdout": "", "stderr": "Command timed out", "ok": False}


class MobileSetupManager:
    """Automates and guides proxy & CA setup for Android Emulator/Device, iOS Simulator/Device, and CLI tools."""

    def __init__(self, paths: AppPaths, ca_manager: CAManager) -> None:
        self.paths = paths
        self.ca = ca_manager

    def detect_environment(self, proxy_host: str, proxy_port: int) -> dict[str, Any]:
        """Inspect local OS, LAN IP, adb devices/emulators, and booted iOS simulators."""
        self.ca.ensure_ca()
        sys_name = platform.system().lower()
        lan_ip = detect_lan_ip()
        adb_bin = shutil.which("adb")
        xcrun_bin = shutil.which("xcrun")

        android_devices: list[dict[str, Any]] = []
        if adb_bin:
            res = _run([adb_bin, "devices", "-l"])
            if res["ok"]:
                for line in res["stdout"].splitlines()[1:]:
                    line = line.strip()
                    if not line:
                        continue
                    parts = line.split()
                    if len(parts) >= 2:
                        serial, state = parts[0], parts[1]
                        is_emulator = serial.startswith("emulator-")
                        android_devices.append(
                            {
                                "serial": serial,
                                "state": state,
                                "is_emulator": is_emulator,
                                "details": " ".join(parts[2:]),
                            }
                        )

        ios_simulators: list[dict[str, Any]] = []
        if xcrun_bin and sys_name == "darwin":
            res = _run([xcrun_bin, "simctl", "list", "devices", "booted"])
            if res["ok"]:
                for line in res["stdout"].splitlines():
                    if "(Booted)" in line and "(" in line:
                        ios_simulators.append({"raw": line.strip()})

        return {
            "os": sys_name,
            "lan_ip": lan_ip,
            "proxy_host": proxy_host,
            "proxy_port": proxy_port,
            "adb_available": bool(adb_bin),
            "adb_path": adb_bin,
            "android_devices": android_devices,
            "xcrun_available": bool(xcrun_bin),
            "ios_simulators_booted": ios_simulators,
            "ca_cert_pem": str(self.ca.ca_cert_pem),
            "ca_cert_crt": str(self.ca.ca_cert_crt),
            "ios_mobileconfig": str(self.ca.ios_mobileconfig_path),
            "android_subject_hash": self.ca.get_android_subject_hash(),
        }

    def setup_android(
        self,
        proxy_port: int,
        serial: str | None = None,
        mode: str = "adb_reverse",
        lan_ip: str | None = None,
        push_cert: bool = True,
        apply: bool = True,
    ) -> dict[str, Any]:
        """
        Configure an Android Emulator or USB-connected Android device to route through the proxy.

        Modes:
        - 'adb_reverse': Uses `adb reverse tcp:<port> tcp:<port>` + global http_proxy `127.0.0.1:<port>`
          (works for BOTH Android Emulator and USB physical devices without exposing LAN bind!).
        - 'emulator_loopback': Uses Android Emulator's special host alias `10.0.2.2:<port>`.
        - 'lan': Uses `<lan_ip>:<port>` (requires proxy bound to 0.0.0.0 with device IP in ACL).
        """
        self.ca.ensure_ca()
        hashed_cert = self.ca.export_android_hashed_cert()
        eff_lan = lan_ip or detect_lan_ip()
        adb_bin = shutil.which("adb")
        adb_prefix = [adb_bin or "adb"] + (["-s", serial] if serial else [])

        if mode == "adb_reverse":
            device_proxy = f"127.0.0.1:{proxy_port}"
            commands = [
                adb_prefix + ["reverse", f"tcp:{proxy_port}", f"tcp:{proxy_port}"],
                adb_prefix + ["shell", "settings", "put", "global", "http_proxy", device_proxy],
            ]
        elif mode == "emulator_loopback":
            device_proxy = f"10.0.2.2:{proxy_port}"
            commands = [
                adb_prefix + ["shell", "settings", "put", "global", "http_proxy", device_proxy],
            ]
        elif mode == "lan":
            device_proxy = f"{eff_lan}:{proxy_port}"
            commands = [
                adb_prefix + ["shell", "settings", "put", "global", "http_proxy", device_proxy],
            ]
        else:
            raise ValueError("mode must be one of: adb_reverse, emulator_loopback, lan")

        if push_cert:
            commands.append(
                adb_prefix + ["push", str(self.ca.ca_cert_crt), "/sdcard/Download/charles-proxy-mcp-ca.crt"]
            )

        executed: list[dict[str, Any]] = []
        applied = False
        if apply and adb_bin:
            env = self.detect_environment("127.0.0.1", proxy_port)
            ready_devices = [d for d in env["android_devices"] if d["state"] == "device"]
            if ready_devices or serial:
                for cmd in commands:
                    executed.append(_run(cmd))
                applied = all(r["ok"] for r in executed)

        reset_commands = [
            " ".join(adb_prefix + ["shell", "settings", "put", "global", "http_proxy", ":0"]),
            " ".join(adb_prefix + ["reverse", "--remove", f"tcp:{proxy_port}"]),
        ]

        return {
            "platform": "android",
            "mode": mode,
            "device_proxy": device_proxy,
            "applied": applied,
            "adb_available": bool(adb_bin),
            "executed": executed,
            "commands": [" ".join(c) for c in commands],
            "reset_commands": reset_commands,
            "cert_files": {
                "crt": str(self.ca.ca_cert_crt),
                "pem": str(self.ca.ca_cert_pem),
                "android_hashed": str(hashed_cert) if hashed_cert else None,
            },
            "emulator_cli_flag": f"emulator -avd <AVD_NAME> -http-proxy http://127.0.0.1:{proxy_port}",
            "network_security_config_xml": NETWORK_SECURITY_CONFIG_XML,
            "manifest_attribute": 'android:networkSecurityConfig="@xml/network_security_config"',
            "manual_steps": [
                "1. On the Android device/emulator, open Settings > Security > Encryption & credentials > Install a certificate > CA certificate.",
                "2. Select /sdcard/Download/charles-proxy-mcp-ca.crt (or browse to http://chls.pro/ssl in Chrome on Android).",
                "3. For debug builds on Android 7+ (API 24+), add the provided res/xml/network_security_config.xml so the app trusts user-installed CAs.",
            ],
        }

    def reset_android(self, proxy_port: int, serial: str | None = None) -> dict[str, Any]:
        """Clear global HTTP proxy and ADB reverse forwarding on an Android device/emulator."""
        adb_bin = shutil.which("adb")
        if not adb_bin:
            return {"ok": False, "error": "adb not found in PATH"}
        adb_prefix = [adb_bin] + (["-s", serial] if serial else [])
        r1 = _run(adb_prefix + ["shell", "settings", "put", "global", "http_proxy", ":0"])
        r2 = _run(adb_prefix + ["reverse", "--remove", f"tcp:{proxy_port}"])
        return {"ok": r1["ok"], "results": [r1, r2]}

    def setup_ios_simulator(
        self,
        proxy_port: int,
        udid: str = "booted",
        apply: bool = True,
    ) -> dict[str, Any]:
        """
        Install the Root CA into an iOS Simulator keychain via `xcrun simctl` (macOS)
        and provide macOS host proxy setup commands (iOS Simulator inherits macOS network proxy).
        """
        self.ca.ensure_ca()
        self.ca.generate_ios_mobileconfig(proxy_host="127.0.0.1", proxy_port=proxy_port)
        sys_name = platform.system().lower()
        xcrun_bin = shutil.which("xcrun")

        commands = [
            f'xcrun simctl keychain {udid} add-root-cert "{self.ca.ca_cert_pem}"',
            f'networksetup -setwebproxy "Wi-Fi" 127.0.0.1 {proxy_port}',
            f'networksetup -setsecurewebproxy "Wi-Fi" 127.0.0.1 {proxy_port}',
        ]
        reset_commands = [
            'networksetup -setwebproxystate "Wi-Fi" off',
            'networksetup -setsecurewebproxystate "Wi-Fi" off',
        ]

        executed: list[dict[str, Any]] = []
        applied = False
        if apply and sys_name == "darwin" and xcrun_bin:
            r = _run([xcrun_bin, "simctl", "keychain", udid, "add-root-cert", str(self.ca.ca_cert_pem)])
            executed.append(r)
            applied = r["ok"]

        return {
            "platform": "ios_simulator",
            "host_os": sys_name,
            "applied": applied,
            "note": (
                "iOS Simulator runs on macOS and automatically inherits macOS system HTTP/HTTPS proxy settings."
                if sys_name != "darwin"
                else "Executed xcrun simctl keychain add-root-cert on booted iOS Simulator."
            ),
            "executed": executed,
            "commands": commands,
            "reset_commands": reset_commands,
            "cert_files": {
                "pem": str(self.ca.ca_cert_pem),
                "cer": str(self.ca.ca_cert_cer),
                "mobileconfig": str(self.ca.ios_mobileconfig_path),
            },
            "manual_steps": [
                "1. On macOS, run `xcrun simctl keychain booted add-root-cert <ca_pem>` (or drag-and-drop the .pem onto the Simulator window).",
                "2. In Simulator, open Settings > General > About > Certificate Trust Settings and verify full trust.",
                "3. Enable macOS Wi-Fi Web/Secure Web Proxy pointing to 127.0.0.1:<port> (or run Charles MCP directly on macOS).",
            ],
        }

    def setup_ios_device(
        self,
        proxy_port: int,
        lan_ip: str | None = None,
    ) -> dict[str, Any]:
        """Generate iOS .mobileconfig profile and exact setup steps for a physical iPhone/iPad on LAN."""
        self.ca.ensure_ca()
        eff_lan = lan_ip or detect_lan_ip()
        mc_path = self.ca.generate_ios_mobileconfig(
            proxy_host=eff_lan, proxy_port=proxy_port, include_wifi_proxy=True
        )
        return {
            "platform": "ios_device",
            "lan_ip": eff_lan,
            "proxy_port": proxy_port,
            "proxy_address": f"{eff_lan}:{proxy_port}",
            "mobileconfig_path": str(mc_path),
            "portal_urls": [
                "http://chls.pro/ssl",
                "http://chls.pro/ssl/ios.mobileconfig",
                "http://proxy.man/ssl",
            ],
            "required_proxy_config": {
                "host": "0.0.0.0",
                "port": proxy_port,
                "tip": "Call proxy_control(action='configure', host='0.0.0.0') and network_routing(action='acl_set', allowed_ips=['127.0.0.1', '::1', '<your_iphone_lan_ip>']) so only your device can connect.",
            },
            "manual_steps": [
                f"1. Ensure the proxy is bound to 0.0.0.0:{proxy_port} and your iPhone IP is permitted in ACL.",
                f"2. On iPhone: Settings > Wi-Fi > (i) > Configure Proxy > Manual > Server: {eff_lan}, Port: {proxy_port}.",
                "3. Open Safari on iPhone and navigate to http://chls.pro/ssl -> tap 'Download iOS Profile (.mobileconfig)'.",
                "4. Open Settings > Profile Downloaded > Install.",
                "5. Open Settings > General > About > Certificate Trust Settings and toggle ON Full Trust for the Root CA.",
                "6. Add target domains via ssl_proxying(action='add', pattern='api.yourapp.com:443').",
            ],
        }

    def client_env_snippets(self, proxy_host: str, proxy_port: int) -> dict[str, Any]:
        """Return copy-paste setup snippets for curl, Python, Node.js, Go, Flutter, and shell environments."""
        self.ca.ensure_ca()
        proxy_url = f"http://{proxy_host}:{proxy_port}"
        ca_pem = str(self.ca.ca_cert_pem)
        spki = self.ca.get_spki_sha256_b64()
        return {
            "proxy_url": proxy_url,
            "ca_cert_pem": ca_pem,
            "chrome_spki_sha256": spki,
            "shell_exports": (
                f'export HTTP_PROXY="{proxy_url}"\n'
                f'export HTTPS_PROXY="{proxy_url}"\n'
                f'export SSL_CERT_FILE="{ca_pem}"\n'
                f'export REQUESTS_CA_BUNDLE="{ca_pem}"\n'
                f'export NODE_EXTRA_CA_CERTS="{ca_pem}"\n'
                f'export CURL_CA_BUNDLE="{ca_pem}"'
            ),
            "curl_example": f'curl -x "{proxy_url}" --cacert "{ca_pem}" https://example.com',
            "chrome_command": (
                f'google-chrome --proxy-server="{proxy_url}" '
                f'--ignore-certificate-errors-spki-list="{spki}" '
                f'--user-data-dir="{self.paths.chrome_profile_dir}" --no-first-run'
            ),
            "python_httpx": f'httpx.get("https://example.com", proxy="{proxy_url}", verify="{ca_pem}")',
            "node_fetch": f'NODE_EXTRA_CA_CERTS="{ca_pem}" HTTPS_PROXY="{proxy_url}" node app.js',
        }
