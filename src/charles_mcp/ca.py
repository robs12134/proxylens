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
MAGIC_HOSTS = {"chls.pro", "proxy.man", "charles.mcp", "mitm.it"}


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
        """Render the chls.pro/ssl & proxy.man/ssl onboarding portal page."""
        info = self.status()
        lan_ip = detect_lan_ip()
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Charles Proxy MCP — SSL Certificate & Device Setup</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 780px; margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; }}
    .card {{ border: 1px solid #d9dee3; border-radius: 10px; padding: 1.25rem; margin-bottom: 1rem; background: #fafbfc; }}
    .btn {{ display: inline-block; padding: 0.6rem 1rem; border-radius: 8px; background: #1d4ed8; color: #fff; text-decoration: none; margin-right: 0.5rem; margin-top: 0.4rem; }}
    code {{ background: #eef2f6; padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.9em; }}
  </style>
</head>
<body>
  <h1>Charles Proxy MCP — Active</h1>
  <div class="card">
    <h2>Download Root CA Certificate</h2>
    <p><strong>Proxy:</strong> <code>{proxy_host}:{proxy_port}</code> (LAN: <code>{lan_ip}:{proxy_port}</code>)</p>
    <p><strong>SHA-256:</strong> <code>{info.get("sha256_fingerprint", "")}</code></p>
    <p><strong>Chrome SPKI SHA-256:</strong> <code>{info.get("spki_sha256_b64", "")}</code></p>
    <a class="btn" href="/ssl/charles-proxy-mcp-ca.pem">Download PEM (.pem)</a>
    <a class="btn" href="/ssl/charles-proxy-mcp-ca.crt">Download Android/Linux (.crt)</a>
    <a class="btn" href="/ssl/charles-proxy-mcp-ca.cer">Download DER (.cer)</a>
    <a class="btn" href="/ssl/ios.mobileconfig">Download iOS Profile (.mobileconfig)</a>
  </div>
  <div class="card">
    <h3>iOS Physical Device Trust Steps</h3>
    <ol>
      <li>Download the <strong>iOS Profile (.mobileconfig)</strong> above in Safari.</li>
      <li>Open <em>Settings &gt; Profile Downloaded &gt; Install</em>.</li>
      <li>Open <em>Settings &gt; General &gt; About &gt; Certificate Trust Settings</em> and enable Full Trust for the Root CA.</li>
    </ol>
  </div>
  <div class="card">
    <h3>Android Device / Emulator Steps</h3>
    <ol>
      <li>Download <strong>Android (.crt)</strong> above, then install under <em>Settings &gt; Security &gt; Encryption &amp; credentials &gt; Install a certificate &gt; CA certificate</em>.</li>
      <li>For debug apps targeting Android 7+, include <code>&lt;certificates src="user" /&gt;</code> in <code>res/xml/network_security_config.xml</code>.</li>
    </ol>
  </div>
</body>
</html>
"""
