"""Root CA lifecycle, SPKI SHA-256 hash, Android/iOS cert exports, and chls.pro/ssl portal."""

from __future__ import annotations

import base64
import hashlib
import plistlib
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from mitmproxy import certs

from .config import AppPaths, detect_lan_ip


CA_BASENAME = "mitmproxy"
MAGIC_HOSTS = {"proxylens.local", "proxylens.ssl", "chls.pro", "proxy.man", "charles.mcp", "mitm.it"}


class CAManager:
    """Manages the local Root CA used by mitmproxy and client trust exports."""

    def __init__(self, paths: AppPaths) -> None:
        self.paths = paths.ensure()

    @property
    def ca_dir(self) -> Path:
        return self.paths.ca_dir

    @property
    def ca_key_pem(self) -> Path:
        return self.ca_dir / f"{CA_BASENAME}-ca.pem"

    @property
    def ca_cert_pem(self) -> Path:
        return self.ca_dir / f"{CA_BASENAME}-ca-cert.pem"

    @property
    def ca_cert_cer(self) -> Path:
        return self.ca_dir / f"{CA_BASENAME}-ca-cert.cer"

    @property
    def ca_cert_crt(self) -> Path:
        return self.ca_dir / "charles-proxy-mcp-ca.crt"

    @property
    def ios_mobileconfig_path(self) -> Path:
        return self.ca_dir / "charles-proxy-mcp.mobileconfig"

    def ensure_ca(self) -> dict[str, Any]:
        """Generate the Root CA if missing and keep convenience export formats synced."""
        self.ca_dir.mkdir(parents=True, exist_ok=True)
        if not self.ca_cert_pem.is_file() or not self.ca_key_pem.is_file():
            # Let mitmproxy generate a standards-compliant CA store directly in ca_dir.
            certs.CertStore.from_store(path=self.ca_dir, basename=CA_BASENAME, key_size=2048)

        # Ensure .crt copy exists for browsers/Android/Linux
        if self.ca_cert_pem.is_file():
            shutil.copy2(self.ca_cert_pem, self.ca_cert_crt)
            if not self.ca_cert_cer.is_file():
                cert = self._load_cert()
                self.ca_cert_cer.write_bytes(cert.public_bytes(serialization.Encoding.DER))

        return self.status()

    def regenerate_ca(self) -> dict[str, Any]:
        """Delete and recreate the local Root CA."""
        for p in self.ca_dir.glob("*"):
            if p.is_file():
                p.unlink()
        return self.ensure_ca()

    def _load_cert(self) -> x509.Certificate:
        if not self.ca_cert_pem.is_file():
            self.ensure_ca()
        return x509.load_pem_x509_certificate(self.ca_cert_pem.read_bytes())

    def get_spki_sha256_b64(self) -> str:
        """Compute Base64(SHA256(SubjectPublicKeyInfo)) for Chrome --ignore-certificate-errors-spki-list."""
        cert = self._load_cert()
        spki_der = cert.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")

    def get_android_subject_hash(self) -> str | None:
        """Compute OpenSSL -subject_hash_old (8-hex char filename for Android system/user cert tools)."""
        if not self.ca_cert_pem.is_file():
            self.ensure_ca()
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            return None
        proc = subprocess.run(
            [openssl_bin, "x509", "-inform", "PEM", "-subject_hash_old", "-in", str(self.ca_cert_pem), "-noout"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip().splitlines()[0]
        return None

    def export_android_hashed_cert(self, dest_dir: Path | None = None) -> Path | None:
        """Export <subject_hash_old>.0 file used by Android cert workflows."""
        sub_hash = self.get_android_subject_hash()
        if not sub_hash:
            return None
        target_dir = dest_dir or self.ca_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        out_path = target_dir / f"{sub_hash}.0"
        shutil.copy2(self.ca_cert_pem, out_path)
        return out_path

    def generate_ios_mobileconfig(
        self,
        proxy_host: str | None = None,
        proxy_port: int | None = None,
        include_wifi_proxy: bool = False,
    ) -> Path:
        """Generate an Apple .mobileconfig profile containing the Root CA for iOS/iPadOS devices."""
        cert = self._load_cert()
        cert_der = cert.public_bytes(serialization.Encoding.DER)

        payload_content: list[dict[str, Any]] = [
            {
                "PayloadCertificateFileName": "charles-proxy-mcp-ca.cer",
                "PayloadContent": cert_der,
                "PayloadDescription": "Installs the local Charles Proxy MCP Root CA certificate for HTTPS debugging.",
                "PayloadDisplayName": "Charles Proxy MCP Root CA",
                "PayloadIdentifier": f"com.charlesproxymcp.ca.{uuid.uuid4().hex[:8]}",
                "PayloadType": "com.apple.security.root",
                "PayloadUUID": str(uuid.uuid4()).upper(),
                "PayloadVersion": 1,
            }
        ]

        profile: dict[str, Any] = {
            "PayloadContent": payload_content,
            "PayloadDescription": (
                "Developer HTTPS debugging Root CA for charles-proxy-mcp. "
                "After installing, enable full trust under Settings > General > About > Certificate Trust Settings."
            ),
            "PayloadDisplayName": "Charles Proxy MCP Debugging CA",
            "PayloadIdentifier": "com.charlesproxymcp.profile",
            "PayloadOrganization": "charles-proxy-mcp (Local Developer QA)",
            "PayloadRemovalDisallowed": False,
            "PayloadType": "Configuration",
            "PayloadUUID": str(uuid.uuid4()).upper(),
            "PayloadVersion": 1,
        }
        if include_wifi_proxy and proxy_host and proxy_port:
            profile["PayloadDescription"] += f" Proxy target: {proxy_host}:{proxy_port}."

        self.ios_mobileconfig_path.write_bytes(plistlib.dumps(profile, fmt=plistlib.FMT_XML))
        return self.ios_mobileconfig_path

    def export_cert(self, dest_path: str | Path, fmt: str = "pem") -> dict[str, Any]:
        """Export Root CA to a user-specified file in pem, crt, der/cer, android_hash, or mobileconfig format."""
        self.ensure_ca()
        dest = Path(dest_path).expanduser().resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        fmt_l = fmt.lower().strip()

        if fmt_l in ("pem", "crt"):
            shutil.copy2(self.ca_cert_pem, dest)
        elif fmt_l in ("der", "cer"):
            cert = self._load_cert()
            dest.write_bytes(cert.public_bytes(serialization.Encoding.DER))
        elif fmt_l == "mobileconfig":
            mc = self.generate_ios_mobileconfig()
            shutil.copy2(mc, dest)
        elif fmt_l == "android_hash":
            hashed = self.export_android_hashed_cert(dest.parent if dest.suffix else dest)
            if not hashed:
                raise RuntimeError("openssl not found; cannot compute Android subject_hash_old")
            dest = hashed
        else:
            raise ValueError(f"Unsupported export format '{fmt}'. Use: pem, crt, der, cer, mobileconfig, android_hash.")

        return {
            "exported_path": str(dest),
            "format": fmt_l,
            "size_bytes": dest.stat().st_size,
            "spki_sha256_b64": self.get_spki_sha256_b64(),
        }

    def status(self) -> dict[str, Any]:
        """Return full metadata for the local Root CA."""
        exists = self.ca_cert_pem.is_file() and self.ca_key_pem.is_file()
        if not exists:
            return {
                "initialized": False,
                "ca_dir": str(self.ca_dir),
                "cert_pem_path": str(self.ca_cert_pem),
            }

        cert = self._load_cert()
        sha256_fp = cert.fingerprint(hashes.SHA256()).hex(":").upper()
        spki_b64 = self.get_spki_sha256_b64()
        android_hash = self.get_android_subject_hash()
        self.generate_ios_mobileconfig()

        return {
            "initialized": True,
            "ca_dir": str(self.ca_dir),
            "cert_pem_path": str(self.ca_cert_pem),
            "cert_crt_path": str(self.ca_cert_crt),
            "cert_cer_path": str(self.ca_cert_cer),
            "ios_mobileconfig_path": str(self.ios_mobileconfig_path),
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_valid_before": cert.not_valid_before_utc.isoformat(),
            "not_valid_after": cert.not_valid_after_utc.isoformat(),
            "sha256_fingerprint": sha256_fp,
            "spki_sha256_b64": spki_b64,
            "android_subject_hash": android_hash,
            "magic_urls": [
                "http://chls.pro/ssl",
                "http://proxy.man/ssl",
                "http://charles.mcp/status",
            ],
        }

    def render_portal_html(self, proxy_host: str, proxy_port: int) -> str:
        """Render the ProxyLens SSL certificate & multi-platform onboarding portal."""
        info = self.status()
        lan_ip = detect_lan_ip()
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ProxyLens — SSL Certificate &amp; Device Setup</title>
  <style>
    :root {{
      --bg: #090d16; --surface: #111827; --surface-2: #161f32; --border: #1f2b42;
      --text: #e5ecf6; --muted: #8b9bb4; --accent: #6366f1; --cyan: #22d3ee; --green: #10b981;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: radial-gradient(circle at top right, rgba(99,102,241,0.14), transparent 45%), var(--bg);
      color: var(--text); min-height: 100vh; padding: 2.25rem 1.5rem;
    }}
    .wrap {{ max-width: 920px; margin: 0 auto; }}
    .topbar {{ display: flex; align-items: center; justify-content: space-between; margin-bottom: 1.5rem; }}
    .brand {{ display: flex; align-items: center; gap: 12px; font-size: 22px; font-weight: 800; letter-spacing: -0.02em; }}
    .logo {{
      width: 36px; height: 36px; border-radius: 10px;
      background: linear-gradient(135deg, #6366f1, #22d3ee);
      display: flex; align-items: center; justify-content: center;
      box-shadow: 0 0 22px rgba(99, 102, 241, 0.45); color: #fff; font-size: 18px;
    }}
    .brand span {{ color: var(--cyan); }}
    .pill {{
      font-size: 12px; font-weight: 600; padding: 5px 12px; border-radius: 999px;
      background: rgba(16,185,129,0.14); color: #34d399; border: 1px solid rgba(16,185,129,0.32);
    }}
    .hero {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 14px;
      padding: 1.5rem; margin-bottom: 1.25rem;
    }}
    h2 {{ font-size: 16px; margin-bottom: 0.75rem; color: #fff; }}
    p.sub {{ color: var(--muted); font-size: 13.5px; margin-bottom: 1rem; }}
    .meta-grid {{
      display: grid; grid-template-columns: repeat(2, 1fr); gap: 10px; margin-bottom: 1.15rem;
    }}
    .meta-box {{
      background: var(--surface-2); border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px;
    }}
    .meta-lbl {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin-bottom: 4px; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: var(--cyan); word-break: break-all; }}
    .actions {{ display: flex; flex-wrap: wrap; gap: 10px; }}
    .btn {{
      display: inline-flex; align-items: center; gap: 8px; padding: 0.65rem 1.05rem; border-radius: 9px;
      background: linear-gradient(135deg, #4f46e5, #6366f1); color: #fff; text-decoration: none;
      font-weight: 600; font-size: 13px; border: 1px solid rgba(255,255,255,0.12);
    }}
    .btn.secondary {{ background: var(--surface-2); color: var(--text); border: 1px solid var(--border); }}
    .cards {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }}
    .card {{
      background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 1.2rem;
    }}
    .card h3 {{ font-size: 14px; margin-bottom: 0.6rem; color: #fff; }}
    .card ol {{ padding-left: 1.15rem; color: var(--muted); font-size: 12.5px; line-height: 1.65; }}
    .card li {{ margin-bottom: 4px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div class="brand"><div class="logo">◈</div><div>Proxy<span>Lens</span></div></div>
      <span class="pill">● Proxy Active · TLS 1.3 &amp; HTTP/2 Ready</span>
    </div>

    <div class="hero">
      <h2>Root CA Certificate &amp; Endpoint Trust</h2>
      <p class="sub">Install the local ProxyLens Root CA on browsers, mobile simulators, or physical devices to inspect HTTPS endpoints selectively.</p>
      <div class="meta-grid">
        <div class="meta-box">
          <div class="meta-lbl">Proxy Listener (Local / LAN)</div>
          <code>{proxy_host}:{proxy_port} &nbsp;·&nbsp; {lan_ip}:{proxy_port}</code>
        </div>
        <div class="meta-box">
          <div class="meta-lbl">Chrome SPKI SHA-256 Pin</div>
          <code>{info.get("spki_sha256_b64", "")}</code>
        </div>
        <div class="meta-box" style="grid-column: span 2;">
          <div class="meta-lbl">Root CA SHA-256 Fingerprint</div>
          <code>{info.get("sha256_fingerprint", "")}</code>
        </div>
      </div>
      <div class="actions">
        <a class="btn" href="/ssl/ios.mobileconfig">Download iOS Profile (.mobileconfig)</a>
        <a class="btn secondary" href="/ssl/charles-proxy-mcp-ca.crt">Android / Linux (.crt)</a>
        <a class="btn secondary" href="/ssl/charles-proxy-mcp-ca.pem">PEM Bundle (.pem)</a>
        <a class="btn secondary" href="/ssl/charles-proxy-mcp-ca.cer">DER Format (.cer)</a>
      </div>
    </div>

    <div class="cards">
      <div class="card">
        <h3>Google Chrome (Zero-Install)</h3>
        <ol>
          <li>Launch via <code>browser_chrome(action="launch")</code>.</li>
          <li>Uses isolated profile + SPKI hash trust (no OS cert store edits).</li>
          <li>Add endpoints live via <code>ssl_proxying(action="add")</code>.</li>
        </ol>
      </div>
      <div class="card">
        <h3>Android Emulator &amp; ADB</h3>
        <ol>
          <li>Run <code>mobile_setup(action="android_setup")</code>.</li>
          <li>Sets <code>adb reverse</code> + global <code>http_proxy</code> and pushes <code>.crt</code>.</li>
          <li>Add <code>network_security_config.xml</code> for debug builds.</li>
        </ol>
      </div>
      <div class="card">
        <h3>iOS Simulator &amp; Device</h3>
        <ol>
          <li>Simulator: <code>xcrun simctl keychain booted add-root-cert</code>.</li>
          <li>Device: Set Wi-Fi Proxy to <code>{lan_ip}:{proxy_port}</code> &amp; install <code>.mobileconfig</code>.</li>
          <li>Enable Full Trust in <em>Certificate Trust Settings</em>.</li>
        </ol>
      </div>
    </div>
  </div>
</body>
</html>
"""
