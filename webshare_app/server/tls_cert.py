"""Self-signed TLS certificate management for the Go backend (GAP-01).

The Python backend uses Werkzeug's adhoc certificates. The Go core cannot,
so the supervisor mints a persistent self-signed certificate into the app
config directory and hands the paths to ``webshare-core serve`` via
``--tls-cert/--tls-key``. The key file is created with owner-only
permissions; the pair is loopback-first (127.0.0.1/localhost SANs plus the
configured display host so LAN clients also validate the hostname).
"""

from __future__ import annotations

import datetime
import ipaddress
import os

CERT_FILENAME = "tls_cert.pem"
KEY_FILENAME = "tls_key.pem"
CERT_VALID_DAYS = 825


def cert_paths() -> tuple[str, str]:
    from webshare_app.core.app_paths import get_app_config_dir

    config_dir = get_app_config_dir()
    return (
        os.path.join(config_dir, CERT_FILENAME),
        os.path.join(config_dir, KEY_FILENAME),
    )


def _display_host_sans() -> list[str]:
    try:
        from config import conf

        host = str(conf.get("display_host", "") or "").strip()
    except Exception:
        host = ""
    sans = ["localhost", "127.0.0.1", "::1"]
    if host and host not in sans and host != "0.0.0.0":
        sans.append(host)
    return sans


def _needs_regeneration(cert_path: str, key_path: str) -> bool:
    if not (os.path.isfile(cert_path) and os.path.isfile(key_path)):
        return True
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend

        with open(cert_path, "rb") as handle:
            cert = x509.load_pem_x509_certificate(handle.read(), default_backend())
        return cert.not_valid_after_utc.replace(tzinfo=None) < datetime.datetime.now(
            datetime.timezone.utc
        ).replace(tzinfo=None) + datetime.timedelta(days=30)
    except Exception:
        return True


def ensure_self_signed_cert() -> tuple[str, str]:
    """Create (or reuse) the supervisor-managed self-signed TLS pair.

    Returns (cert_path, key_path). Raises RuntimeError when the
    ``cryptography`` package is unavailable or generation fails.
    """
    cert_path, key_path = cert_paths()
    if not _needs_regeneration(cert_path, key_path):
        return cert_path, key_path

    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except Exception as exc:
        raise RuntimeError(
            "Go 백엔드 HTTPS에 필요한 'cryptography' 패키지가 없습니다."
        ) from exc

    try:
        key = rsa.generate_private_key(
            public_exponent=65537, key_size=2048, backend=default_backend()
        )
        subject = issuer = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "WebSharePro")]
        )
        sans: list[x509.GeneralName] = []
        for name in _display_host_sans():
            try:
                sans.append(x509.IPAddress(ipaddress.ip_address(name)))
            except ValueError:
                sans.append(x509.DNSName(name))
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=CERT_VALID_DAYS))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .sign(key, hashes.SHA256(), default_backend())
        )

        config_dir = os.path.dirname(cert_path) or "."
        os.makedirs(config_dir, exist_ok=True)
        with open(key_path, "wb") as handle:
            handle.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )
        try:
            os.chmod(key_path, 0o600)
        except OSError:
            pass
        with open(cert_path, "wb") as handle:
            handle.write(cert.public_bytes(serialization.Encoding.PEM))
    except Exception as exc:
        for stale in (cert_path, key_path):
            try:
                if os.path.exists(stale):
                    os.remove(stale)
            except OSError:
                pass
        raise RuntimeError(f"자체 서명 인증서 생성 실패: {exc}") from exc
    return cert_path, key_path
