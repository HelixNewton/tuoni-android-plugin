#!/usr/bin/env python3
"""
Extract the Tuoni server's RSA-2048 public key from a live Tuoni instance
and write it into agent/jni/key.go so the agent can be compiled.

Usage:
    python3 scripts/extract-key.py \
        --tuoni https://192.168.1.100:8443 \
        --user  admin \
        --pass  password \
        --c2    http://192.168.1.100:4444

The script:
  1. Authenticates with Tuoni via /api/v1/auth/login.
  2. Lists available listeners; picks the first HTTP/HTTPS one.
  3. Lists payload templates; picks the first linux/x64 EXECUTABLE template.
  4. Creates a temporary payload bound to that listener.
  5. Downloads the ELF binary.
  6. Searches the binary for the PKIX RSA-2048 DER header (30 82 01 22 30 0d ...).
  7. Validates the extracted 294-byte blob with Python's cryptography library.
  8. Writes agent/jni/key.go.
  9. Deletes the temporary payload from Tuoni.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path

# DER header for a PKIX-encoded RSA-2048 public key (first 20 bytes are fixed
# for any RSA-2048 key with exponent 65537):
#   30 82 01 22  — SEQUENCE, 290 bytes
#   30 0d        — SEQUENCE (AlgorithmIdentifier), 13 bytes
#   06 09 2a 86 48 86 f7 0d 01 01 01  — OID rsaEncryption
#   05 00        — NULL params
RSA2048_DER_HEADER = bytes([
    0x30, 0x82, 0x01, 0x22,
    0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    0x05, 0x00,
])
DER_LEN = 294  # total length of the PKIX-encoded RSA-2048 public key


def die(msg: str) -> None:
    print(f"[!] {msg}", file=sys.stderr)
    sys.exit(1)


class TuoniClient:
    def __init__(self, base_url: str, user: str, password: str) -> None:
        self.base = base_url.rstrip("/")
        self._creds = base64.b64encode(f"{user}:{password}".encode()).decode()
        self._ctx = ssl.create_default_context()
        self._ctx.check_hostname = False
        self._ctx.verify_mode = ssl.CERT_NONE
        self._jwt: str | None = None

    def _auth_header(self) -> dict:
        if not self._jwt:
            req = urllib.request.Request(
                f"{self.base}/api/v1/auth/login",
                data=b"",
                headers={"Authorization": f"Basic {self._creds}",
                         "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, context=self._ctx, timeout=10) as r:
                self._jwt = r.read().decode().strip()
        return {"Authorization": f"Bearer {self._jwt}"}

    def get(self, path: str) -> object:
        req = urllib.request.Request(
            f"{self.base}{path}",
            headers={"Authorization": f"Basic {self._creds}"},
        )
        with urllib.request.urlopen(req, context=self._ctx, timeout=15) as r:
            return json.loads(r.read())

    def post(self, path: str, body: dict) -> object:
        data = json.dumps(body).encode()
        for attempt in range(2):
            req = urllib.request.Request(
                f"{self.base}{path}",
                data=data,
                headers={**self._auth_header(), "Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, context=self._ctx, timeout=15) as r:
                    raw = r.read()
                    return json.loads(raw) if raw.strip() else {}
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 0:
                    self._jwt = None
                    continue
                raise

    def download(self, path: str) -> bytes:
        req = urllib.request.Request(
            f"{self.base}{path}",
            headers={"Authorization": f"Basic {self._creds}"},
        )
        with urllib.request.urlopen(req, context=self._ctx, timeout=30) as r:
            return r.read()

    def delete(self, path: str) -> None:
        req = urllib.request.Request(
            f"{self.base}{path}",
            headers={"Authorization": f"Basic {self._creds}"},
            method="DELETE",
        )
        try:
            urllib.request.urlopen(req, context=self._ctx, timeout=10).close()
        except urllib.error.HTTPError:
            pass


def find_rsa_key(data: bytes) -> bytes | None:
    """Return the first 294-byte PKIX RSA-2048 DER blob found in *data*."""
    pos = 0
    while True:
        idx = data.find(RSA2048_DER_HEADER, pos)
        if idx == -1:
            return None
        end = idx + DER_LEN
        if end > len(data):
            pos = idx + 1
            continue
        blob = data[idx:end]
        # Quick sanity: last 5 bytes should be the exponent 65537: 02 03 01 00 01
        if blob[-5:] == bytes([0x02, 0x03, 0x01, 0x00, 0x01]):
            return blob
        pos = idx + 1
    return None


def der_to_go_array(der: bytes) -> str:
    """Format DER bytes as a Go []byte literal, 16 bytes per line."""
    lines = []
    for i in range(0, len(der), 16):
        chunk = der[i : i + 16]
        lines.append("\t" + ", ".join(f"0x{b:02x}" for b in chunk) + ",")
    return "\n".join(lines)


def write_key_go(der: bytes, c2_url: str, out: Path) -> None:
    go_array = der_to_go_array(der)
    content = f"""\
package main

// Code-generated by scripts/extract-key.py — do not edit by hand.

// serverURL is set at build time via -ldflags "-X main.serverURL=http://C2_IP:PORT"
var serverURL = "{c2_url}"

// rsaPubKeyDER is the RSA-2048 PKIX public key extracted from the Tuoni server.
var rsaPubKeyDER = []byte{{
{go_array}
}}
"""
    out.write_text(content)
    print(f"[+] Wrote {out} ({len(der)} bytes key, C2={c2_url})")


def _listener_url(item: dict) -> str | None:
    """Extract the C2 URL from a listener object, trying common field shapes."""
    # Direct URL field
    for field in ("url", "uri", "address", "callbackUrl", "c2Url"):
        if val := item.get(field):
            return str(val)
    # Reconstruct from protocol + host + port
    host = item.get("host") or item.get("hostname") or item.get("ip")
    port = item.get("port")
    proto = str(item.get("protocol", item.get("type", "http"))).lower()
    if "https" in proto:
        proto = "https"
    elif "http" in proto:
        proto = "http"
    else:
        proto = "http"
    if host and port:
        return f"{proto}://{host}:{port}"
    return None


def pick_linux_listener(client: TuoniClient) -> tuple[int, str | None]:
    """Return (listener_id, c2_url_or_None) for the first available listener."""
    listeners = client.get("/api/v1/listeners")
    if not listeners:
        return None, None
    if isinstance(listeners, dict):
        key = next(iter(listeners))
        item = listeners[key]
        url = _listener_url(item) if isinstance(item, dict) else None
        return int(key), url
    if isinstance(listeners, list) and listeners:
        item = listeners[0]
        if isinstance(item, dict):
            return int(item.get("id", 0)), _listener_url(item)
        return int(item), None
    return None, None


FALLBACK_LINUX_TEMPLATE = "shelldot.payload.linux-x64"


def pick_linux_template(client: TuoniClient) -> str:
    """Return a template ID suitable for a Linux x64 EXECUTABLE payload.

    Tuoni 0.14.1 does not expose /api/v1/payload-templates; fall back to the
    well-known qualifiedName for the built-in Linux x64 payload type.
    """
    try:
        templates = client.get("/api/v1/payload-templates")
    except Exception:
        templates = None

    if templates:
        candidates = []
        if isinstance(templates, list):
            for t in templates:
                tid = t.get("id") or t.get("templateId") or t.get("alias") or ""
                name = str(t.get("name", "") or t.get("alias", "") or tid).lower()
                if "linux" in name and "arm" not in name:
                    candidates.append(str(tid))
            if candidates:
                return candidates[0]
            t = templates[0]
            return str(t.get("id") or t.get("alias") or t.get("templateId", ""))
        if isinstance(templates, dict):
            for key, val in templates.items():
                name = str(val.get("name", key) if isinstance(val, dict) else val).lower()
                if "linux" in name and "arm" not in name:
                    return key
            return next(iter(templates))

    print(f"    /api/v1/payload-templates unavailable — using fallback: {FALLBACK_LINUX_TEMPLATE}")
    return FALLBACK_LINUX_TEMPLATE


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Extract Tuoni RSA public key and write agent/jni/key.go"
    )
    parser.add_argument("--tuoni", required=True,
                        help="Tuoni server URL, e.g. https://192.168.1.100:8443")
    parser.add_argument("--user", default="admin", help="Tuoni username (default: admin)")
    parser.add_argument("--pass", dest="password", default="tuoni",
                        help="Tuoni password (default: tuoni)")
    parser.add_argument("--c2", default=None,
                        help="C2 listener URL to embed in key.go (auto-detected from Tuoni if omitted)")
    parser.add_argument("--out", default=None,
                        help="Output path for key.go (default: agent/jni/key.go relative to repo root)")
    args = parser.parse_args()

    # Resolve output path relative to this script's repo root
    repo_root = Path(__file__).resolve().parent.parent
    out_path = Path(args.out) if args.out else repo_root / "agent" / "jni" / "key.go"

    client = TuoniClient(args.tuoni, args.user, args.password)

    # 1. Find a listener
    print("[*] Fetching listeners...")
    listener_id, detected_url = pick_linux_listener(client)
    if listener_id is None:
        die("No listeners found — create an HTTP listener in Tuoni first.")
    print(f"    Using listener {listener_id}")

    # Resolve C2 URL: explicit flag > auto-detected from Tuoni > placeholder
    c2_url = args.c2
    if not c2_url:
        if detected_url:
            c2_url = detected_url
            print(f"    Auto-detected C2 URL: {c2_url}")
        else:
            c2_url = "http://CHANGE_ME:4444"
            print(f"    Warning: could not detect listener URL — using placeholder. Pass --c2 to override.")

    # 2. Find a Linux template
    print("[*] Fetching payload templates...")
    template_id = pick_linux_template(client)
    if template_id is None:
        die("No payload templates found.")
    print(f"    Using template {template_id!r}")

    # 3. Create a temporary payload
    print("[*] Creating temporary Linux payload...")
    temp_id: int | None = None
    try:
        created = client.post("/api/v1/payloads", {
            "payloadTemplateId": template_id,
            "listenerId": listener_id,
            "name": "__key_extract_tmp__",
            "configuration": {"type": "EXECUTABLE"},
        })
        temp_id = created.get("id")
        if not temp_id:
            die(f"Payload creation returned no ID: {created}")
        print(f"    Created payload {temp_id}")

        # 4. Download the binary
        print("[*] Downloading payload binary...")
        binary = client.download(f"/api/v1/payloads/{temp_id}/download")
        print(f"    Downloaded {len(binary)} bytes")

    finally:
        if temp_id:
            print(f"[*] Deleting temporary payload {temp_id}")
            client.delete(f"/api/v1/payloads/{temp_id}")

    # 5. Find the RSA key in the binary
    print("[*] Searching for PKIX RSA-2048 DER header...")
    der = find_rsa_key(binary)
    if der is None:
        die(
            "RSA-2048 public key not found in the payload binary.\n"
            "    This can happen if Tuoni uses a different key format or the\n"
            "    payload was compressed/encrypted. Try a different template."
        )
    print(f"    Found: {der[:8].hex()}... ({len(der)} bytes)")

    # 6. Optional validation with cryptography library
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        pub = load_der_public_key(der)
        key_size = pub.key_size  # type: ignore[attr-defined]
        print(f"    Validated: RSA-{key_size} public key")
    except ImportError:
        print("    (cryptography library not installed — skipping validation)")
    except Exception as exc:
        die(f"Key validation failed: {exc}")

    # 7. Write key.go
    write_key_go(der, c2_url, out_path)
    print("[+] Done. Build with:")
    print(f"    ./build.sh --c2 {c2_url} --tuoni {args.tuoni} --user {args.user} --pass PASSWORD")


if __name__ == "__main__":
    main()
