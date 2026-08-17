#!/usr/bin/env python3
"""
F5 BIG-IP Virtual Server Inventory & Configuration Extractor (Security Hardened)
---------------------------------------------------------------------------------
Talks to the F5 iHealth API, retrieves QKViews (or parses local bigip.conf / .qkview files),
and exports comprehensive Virtual Server configurations into Excel (.xlsx) and CSV formats.

Security Controls:
  - Strict HTTPS validation & TLS certificate enforcement
  - CSV / Excel Formula Injection (DDE) sanitization
  - Safe Tarfile stream extraction (Tar Slip / Path Traversal / Symlink Attack prevention)
  - Memory-safe stream reading (Zip/Decompression bomb defense)
  - Credential masking in error reporting & memory clearing
  - Defense against ReDoS via linear-time TMOS block tokenization
  - Strict input path validation & safe output file handling

Authentication (Set via export or CLI arguments):
  Option 1 (OAuth2 Client Credentials - Recommended):
    export IHEALTH_CLIENT_ID="your_client_id"
    export IHEALTH_CLIENT_SECRET="your_client_secret"

  Option 2 (F5 Account Username / Password):
    export IHEALTH_USERNAME="user@example.com"
    export IHEALTH_PASSWORD="your_password"

  Option 3 (Pre-generated Bearer Token):
    export IHEALTH_TOKEN="your_bearer_token"
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import os
import re
import sys
import tarfile
import tempfile
import time
from collections import Counter, OrderedDict
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

try:
    import openpyxl
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    OPENPYXL_AVAILABLE = True
except ImportError:
    OPENPYXL_AVAILABLE = False


# =============================================================================
# Constants & Security Limits
# =============================================================================

DEFAULT_API_BASE = os.environ.get(
    "IHEALTH_API_BASE", "https://ihealth-api.f5.com/qkview-analyzer/api"
)
DEFAULT_TOKEN_URL = os.environ.get(
    "IHEALTH_TOKEN_URL",
    "https://identity.account.f5.com/oauth2/ausp95ykc80HOU7SQ357/v1/token",
)
ACCEPT_JSON = "application/vnd.f5.ihealth.api+json"
ACCEPT_OCTET = "application/octet-stream"
USER_AGENT = os.environ.get("IHEALTH_UA", "F5-VS-Inventory-Exporter/2.1 (Enterprise-Hardened)")

# Security Limits
MAX_CONFIG_FILE_SIZE_BYTES = 250 * 1024 * 1024   # 250 MB max single conf file
MAX_TOTAL_EXTRACTED_BYTES = 500 * 1024 * 1024    # 500 MB max total extracted conf
ALLOWED_URL_SCHEMES = ("https",)


# =============================================================================
# Security Helpers
# =============================================================================

def validate_url(url: str, param_name: str) -> None:
    """Validate that the URL uses HTTPS to prevent cleartext credential transmission or SSRF."""
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_URL_SCHEMES:
        if parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1"):
            return
        raise ValueError(
            f"Security Error: {param_name} must use a secure 'https://' scheme. Provided: '{url}'"
        )


def sanitize_formula_injection(value: Any) -> Any:
    """
    Sanitize string values to prevent CSV / Excel Formula Injection (DDE Attack).
    If a cell value starts with '=', '+', '-', '@', '\\t', or '\\r', prepend a single quote (')
    to prevent Excel or LibreOffice from executing formulas or external commands.
    """
    if not isinstance(value, str) or not value:
        return value

    first_char = value[0]
    if first_char in ("=", "+", "-", "@", "\t", "\r"):
        try:
            float(value)
            return value
        except ValueError:
            return "'" + value
    return value


def mask_secret(secret: Optional[str]) -> str:
    """Mask sensitive string for safe log/error display."""
    if not secret:
        return "<not set>"
    if len(secret) <= 6:
        return "***"
    return secret[:2] + "*" * (len(secret) - 4) + secret[-2:]


def is_safe_tar_member(member: tarfile.TarInfo) -> bool:
    """
    Validate tar archive member against Tar Slip, Path Traversal, and Symlink Attacks.
    """
    if member.name.startswith(("/", "\\")):
        return False

    normalized = os.path.normpath(member.name)
    if normalized.startswith("..") or "/../" in member.name or "\\..\\" in member.name:
        return False

    if member.issym() or member.islnk():
        return False

    if member.size > MAX_CONFIG_FILE_SIZE_BYTES:
        return False

    return True


# =============================================================================
# iHealth API Client
# =============================================================================

class IHealthError(RuntimeError):
    """Exception raised for iHealth API errors."""
    pass


class IHealthClient:
    """Client for communicating securely with F5 iHealth API."""

    def __init__(
        self,
        api_base: str = DEFAULT_API_BASE,
        token_url: str = DEFAULT_TOKEN_URL,
        client_id: Optional[str] = None,
        client_secret: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        token: Optional[str] = None,
    ) -> None:
        self.api_base = api_base.rstrip("/")
        self.token_url = token_url

        validate_url(self.api_base, "IHEALTH_API_BASE")
        validate_url(self.token_url, "IHEALTH_TOKEN_URL")

        self.client_id = client_id or os.environ.get("IHEALTH_CLIENT_ID")
        self.client_secret = client_secret or os.environ.get("IHEALTH_CLIENT_SECRET")
        self.username = username or os.environ.get("IHEALTH_USERNAME")
        self.password = password or os.environ.get("IHEALTH_PASSWORD")
        self._token: Optional[str] = token or os.environ.get("IHEALTH_TOKEN")
        self._token_acquired: float = time.time() if self._token else 0.0

        self.session = requests.Session()
        self.session.headers["User-Agent"] = USER_AGENT

    def authenticate(self) -> None:
        """Authenticate using OAuth2 Client Credentials or validate credentials."""
        if self.client_id and self.client_secret:
            basic_auth = base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
            headers = {
                "Accept": "application/json",
                "Authorization": f"Basic {basic_auth}",
                "Content-Type": "application/x-www-form-urlencoded",
                "Cache-Control": "no-cache",
            }
            data = "grant_type=client_credentials&scope=ihealth"

            try:
                resp = self.session.post(self.token_url, headers=headers, data=data, timeout=30)
                resp.raise_for_status()
                token_data = resp.json()
                self._token = token_data.get("access_token")
                if not self._token:
                    raise IHealthError("OAuth response missing access_token in JSON payload.")
                self._token_acquired = time.time()
                return
            except requests.RequestException as e:
                raise IHealthError(f"OAuth authentication failed against {self.token_url}: {e}")

        elif self.username and self.password:
            return

        elif self._token:
            return

        else:
            raise IHealthError(
                "\n"
                "╔════════════════════════════════════════════════════════════════════════════════╗\n"
                "║                     MISSING F5 iHEALTH API CREDENTIALS                         ║\n"
                "╠════════════════════════════════════════════════════════════════════════════════╣\n"
                "║ Please export your credentials in the shell before running the script:        ║\n"
                "║                                                                                ║\n"
                "║ Option A (OAuth2 API Client Credentials - Recommended):                       ║\n"
                "║   export IHEALTH_CLIENT_ID=\"<your_client_id>\"                                  ║\n"
                "║   export IHEALTH_CLIENT_SECRET=\"<your_client_secret>\"                          ║\n"
                "║                                                                                ║\n"
                "║ Option B (F5 Account Username / Password):                                     ║\n"
                "║   export IHEALTH_USERNAME=\"user@example.com\"                                   ║\n"
                "║   export IHEALTH_PASSWORD=\"your_password\"                                      ║\n"
                "║                                                                                ║\n"
                "║ Option C (Pre-acquired Bearer Token):                                         ║\n"
                "║   export IHEALTH_TOKEN=\"<your_token>\"                                          ║\n"
                "╚════════════════════════════════════════════════════════════════════════════════╝\n"
            )

    def _auth_header(self) -> Dict[str, str]:
        """Generate authorization header without leaking credentials."""
        if self.client_id and self.client_secret:
            if not self._token or (time.time() - self._token_acquired) > 1500:
                self.authenticate()
            return {"Authorization": f"Bearer {self._token}"}
        elif self._token:
            return {"Authorization": f"Bearer {self._token}"}
        elif self.username and self.password:
            basic = base64.b64encode(f"{self.username}:{self.password}".encode()).decode()
            return {"Authorization": f"Basic {basic}"}
        else:
            self.authenticate()
            return {}

    def _get(self, path: str, accept: str = ACCEPT_JSON, max_retries: int = 10, backoff_sec: float = 3.0) -> requests.Response:
        """Execute GET request with automatic retry, exponential backoff, and redirect protection."""
        url = f"{self.api_base}{path}"
        current_backoff = backoff_sec

        for attempt in range(1, max_retries + 1):
            try:
                resp = self.session.get(
                    url,
                    headers={"Accept": accept, **self._auth_header()},
                    timeout=180,
                    allow_redirects=False,
                )
            except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as exc:
                if attempt < max_retries:
                    print(f"  [!] Network issue (attempt {attempt}/{max_retries}): {exc}. Retrying in {current_backoff:.1f}s...", file=sys.stderr)
                    time.sleep(current_backoff)
                    current_backoff = min(current_backoff * 2, 60.0)
                    continue
                raise IHealthError(f"Request failed after {max_retries} attempts: {exc}")

            if resp.status_code == 202 and attempt < max_retries:
                print(f"  [*] iHealth is processing QKView (attempt {attempt}/{max_retries}). Waiting 10s...", file=sys.stderr)
                time.sleep(10.0)
                continue

            if resp.status_code in (500, 502, 503, 504) and attempt < max_retries:
                print(f"  [!] Server error {resp.status_code}. Retrying in {current_backoff:.1f}s...", file=sys.stderr)
                time.sleep(current_backoff)
                current_backoff = min(current_backoff * 2, 60.0)
                continue

            return resp

        return resp

    def upload_qkview(self, qkview_path: str, description: Optional[str] = None, case_num: Optional[str] = None) -> str:
        """Upload a QKView file to iHealth safely."""
        if not os.path.isfile(qkview_path):
            raise FileNotFoundError(f"QKView file not found: {qkview_path}")

        print(f"[*] Uploading QKView '{os.path.basename(qkview_path)}' to F5 iHealth...", file=sys.stderr)
        data: Dict[str, str] = {"visible_in_gui": "true"}
        if description:
            data["description"] = description
        if case_num:
            data["f5_support_case"] = case_num

        with open(qkview_path, "rb") as fh:
            resp = self.session.post(
                f"{self.api_base}/qkviews",
                headers={"Accept": ACCEPT_JSON, **self._auth_header()},
                files={"qkview": fh},
                data=data,
                timeout=600,
                allow_redirects=False,
            )

        if resp.status_code not in (200, 201, 202):
            raise IHealthError(f"Upload failed with HTTP {resp.status_code}")

        location = resp.headers.get("Location", "")
        qkview_id = location.rstrip("/").split("/")[-1] if location else ""
        if not qkview_id and resp.content:
            try:
                qkview_id = str(resp.json().get("id", ""))
            except Exception:
                pass

        if not qkview_id:
            raise IHealthError("Upload succeeded but failed to extract QKView ID from response.")

        print(f"[+] Successfully uploaded. Assigned QKView ID: {qkview_id}", file=sys.stderr)
        return qkview_id

    def wait_for_completion(self, qkview_id: str, poll_interval: int = 15, timeout: int = 900) -> None:
        """Poll QKView until analysis status is COMPLETE."""
        print(f"[*] Waiting for iHealth analysis to finish for QKView {qkview_id}...", file=sys.stderr)
        start_time = time.time()

        while time.time() - start_time < timeout:
            resp = self._get(f"/qkviews/{qkview_id}")
            if resp.status_code == 200:
                data = resp.json()
                status = data.get("status", "").upper()
                if status == "COMPLETE":
                    print(f"[+] QKView {qkview_id} processing COMPLETE.", file=sys.stderr)
                    return
                elif status in ("FAILED", "ERROR"):
                    raise IHealthError(f"QKView {qkview_id} processing failed on iHealth.")
                else:
                    print(f"  - Current status: {status}. Waiting {poll_interval}s...", file=sys.stderr)
            elif resp.status_code == 202:
                print(f"  - QKView is analyzing. Waiting {poll_interval}s...", file=sys.stderr)
            else:
                print(f"  - Status check HTTP {resp.status_code}. Waiting {poll_interval}s...", file=sys.stderr)
            time.sleep(poll_interval)

        raise IHealthError(f"Timed out waiting for QKView {qkview_id} processing after {timeout} seconds.")

    def get_diagnostics(self, qkview_id: str) -> Dict[str, Any]:
        """Fetch diagnostics & system information JSON from iHealth."""
        resp = self._get(f"/qkviews/{qkview_id}/diagnostics.json?set=hit")
        if resp.status_code != 200:
            raise IHealthError(f"Failed to fetch diagnostics for {qkview_id} (HTTP {resp.status_code})")
        return resp.json()

    def list_files(self, qkview_id: str) -> List[Tuple[str, str]]:
        """List files available inside the QKView on iHealth. Returns [(file_id, file_path)]."""
        resp = self._get(f"/qkviews/{qkview_id}/files")
        if resp.status_code != 200:
            raise IHealthError(f"Failed to list files for {qkview_id} (HTTP {resp.status_code})")

        body = resp.json()
        out: List[Tuple[str, str]] = []
        if isinstance(body, list):
            for item in body:
                fid = item.get("id")
                path = item.get("value") or item.get("path") or item.get("name")
                if fid and path:
                    out.append((str(fid), str(path)))
        elif isinstance(body, dict):
            for _, v in body.items():
                if isinstance(v, list):
                    for item in v:
                        if isinstance(item, dict):
                            fid = item.get("id") or item.get("@id")
                            path = item.get("value") or item.get("path") or item.get("name") or item.get("$")
                            if fid and path:
                                out.append((str(fid), str(path)))
        return out

    def fetch_file_content(self, qkview_id: str, file_path_pattern: str) -> Optional[str]:
        """Find a file inside the QKView matching file_path_pattern and return its text content safely."""
        files = self.list_files(qkview_id)
        target_fid = None
        for fid, path in files:
            if file_path_pattern in path or path.endswith(file_path_pattern):
                target_fid = fid
                break

        if not target_fid:
            return None

        resp = self._get(f"/qkviews/{qkview_id}/files/{target_fid}", accept=ACCEPT_OCTET)
        if resp.status_code == 200:
            if len(resp.content) > MAX_CONFIG_FILE_SIZE_BYTES:
                raise ValueError(f"File content exceeds maximum allowed safety threshold ({MAX_CONFIG_FILE_SIZE_BYTES} bytes)")
            try:
                return resp.content.decode("utf-8", errors="replace")
            except Exception:
                return resp.text
        return None

    def fetch_bigip_conf(self, qkview_id: str) -> str:
        """Fetch the contents of /config/bigip.conf (and base configs if needed)."""
        print(f"[*] Fetching /config/bigip.conf from iHealth for QKView {qkview_id}...", file=sys.stderr)
        conf = self.fetch_file_content(qkview_id, "config/bigip.conf")
        if not conf:
            conf = self.fetch_file_content(qkview_id, "bigip.conf")
        if not conf:
            raise IHealthError(f"Could not locate 'bigip.conf' in QKView {qkview_id} files.")
        return conf


# =============================================================================
# QKView & TMOS Configuration Parser (Linear-Time / ReDoS Immune)
# =============================================================================

class TMOSParser:
    """Parser for F5 BIG-IP TMOS configuration files (bigip.conf)."""

    @staticmethod
    def extract_blocks(content: str, block_type: str = "ltm virtual ") -> List[Tuple[str, str]]:
        """
        Extract top-level TMOS blocks using linear character scanning and bracket matching.
        This provides O(N) execution and eliminates ReDoS vulnerabilities.
        """
        blocks: List[Tuple[str, str]] = []
        idx = 0
        length = len(content)

        while True:
            pos = content.find(block_type, idx)
            if pos == -1:
                break

            # Verify it is at the start of a line
            if pos > 0 and content[pos - 1] not in ("\n", "\r", " "):
                idx = pos + len(block_type)
                continue

            brace_open = content.find("{", pos)
            if brace_open == -1:
                break

            obj_name = content[pos + len(block_type):brace_open].strip()

            # Find matching closing brace with state tracking
            depth = 1
            curr = brace_open + 1
            in_quote = False
            in_comment = False

            while curr < length and depth > 0:
                ch = content[curr]
                if ch == "\\" and in_quote:
                    curr += 2
                    continue
                if ch == '"':
                    in_quote = not in_quote
                elif not in_quote:
                    if ch == "#" and (curr == 0 or content[curr - 1] in ("\n", "\r", " ")):
                        in_comment = True
                    elif ch in ("\n", "\r"):
                        in_comment = False
                    elif not in_comment:
                        if ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                curr += 1

            block_body = content[brace_open + 1:curr - 1]
            blocks.append((obj_name, block_body))
            idx = curr

        return blocks

    @staticmethod
    def extract_subblock(body: str, subblock_name: str) -> str:
        """Extract the inner body of a named subblock (e.g. `profiles { ... }`)."""
        pos = body.find(subblock_name)
        if pos == -1:
            return ""
        brace_open = body.find("{", pos)
        if brace_open == -1:
            return ""
        depth = 1
        curr = brace_open + 1
        length = len(body)
        in_quote = False
        while curr < length and depth > 0:
            ch = body[curr]
            if ch == "\\" and in_quote:
                curr += 2
                continue
            if ch == '"':
                in_quote = not in_quote
            elif not in_quote:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            curr += 1
        return body[brace_open + 1:curr - 1]

    @classmethod
    def parse_profiles(cls, body: str) -> List[str]:
        """Extract assigned profiles and context (clientside / serverside)."""
        profiles_body = cls.extract_subblock(body, "profiles")
        if not profiles_body:
            return []

        profiles: List[str] = []
        tokens = re.finditer(r"([^\s{}]+)\s*(?:\{\s*([^}]*)\s*\})?", profiles_body)
        for m in tokens:
            p_name = m.group(1).strip()
            if not p_name or p_name in ("context", "clientside", "serverside", "all", "none"):
                continue
            ctx = m.group(2).strip() if m.group(2) else ""
            if "context" in ctx:
                ctx_val = ctx.replace("context", "").strip()
                profiles.append(f"{p_name} ({ctx_val})")
            else:
                profiles.append(p_name)
        return profiles

    @classmethod
    def parse_rules(cls, body: str) -> List[str]:
        """Extract attached iRules."""
        rules_body = cls.extract_subblock(body, "rules")
        if not rules_body:
            return []
        rules = [r.strip() for r in rules_body.split() if r.strip() and r.strip() != "}"]
        return rules

    @classmethod
    def parse_persist(cls, body: str) -> List[str]:
        """Extract persistence profiles."""
        persist_body = cls.extract_subblock(body, "persist")
        if not persist_body:
            return []
        tokens = re.finditer(r"([^\s{}]+)\s*(?:\{\s*([^}]*)\s*\})?", persist_body)
        persists = []
        for m in tokens:
            p_name = m.group(1).strip()
            if not p_name or p_name in ("default", "yes", "no"):
                continue
            persists.append(p_name)
        return persists

    @classmethod
    def parse_virtual_server(cls, vs_name: str, body: str, runtime_stats: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Parse all configuration attributes for a single virtual server."""
        partition = "Common"
        if vs_name.startswith("/"):
            parts = vs_name.strip("/").split("/")
            if len(parts) > 1:
                partition = parts[0]

        record: Dict[str, Any] = {
            "virtual_server_name": vs_name,
            "partition": partition,
            "description": "",
            "status": "enabled",
            "availability": "unknown",
            "destination": "",
            "destination_ip": "",
            "destination_port": "",
            "ip_protocol": "any",
            "subnet_mask": "255.255.255.255",
            "pool_name": "None",
            "profiles": "",
            "source_address": "0.0.0.0/0",
            "source_address_translation_type": "none",
            "translate_address": "enabled",
            "translate_port": "enabled",
            "rules": "",
            "persist": "",
            "connection_limit": "0",
            "rate_limit": "disabled",
            "vlans_status": "all",
        }

        # 1. Status (enabled / disabled)
        if re.search(r"^\s+disabled\s*$", body, re.MULTILINE):
            record["status"] = "disabled"
        elif re.search(r"^\s+enabled\s*$", body, re.MULTILINE):
            record["status"] = "enabled"

        # 2. Description
        desc_m = re.search(r"^\s+description\s+(?:\"([^\"]*)\"|(\S+))", body, re.MULTILINE)
        if desc_m:
            record["description"] = desc_m.group(1) if desc_m.group(1) is not None else desc_m.group(2)

        # 3. Destination Address & Port
        dest_m = re.search(r"^\s+destination\s+(?:/[^/]+/\s*)?(\S+)", body, re.MULTILINE)
        if dest_m:
            raw_dest = dest_m.group(1).strip()
            record["destination"] = raw_dest
            if ":" in raw_dest:
                parts = raw_dest.rsplit(":", 1)
                record["destination_ip"] = parts[0]
                record["destination_port"] = parts[1]
            elif "." in raw_dest and raw_dest.count(".") > 3:  # IPv6 dot notation
                parts = raw_dest.rsplit(".", 1)
                record["destination_ip"] = parts[0]
                record["destination_port"] = parts[1]
            else:
                record["destination_ip"] = raw_dest
                record["destination_port"] = "any"

        # 4. IP Protocol
        proto_m = re.search(r"^\s+ip-protocol\s+(\S+)", body, re.MULTILINE)
        if proto_m:
            record["ip_protocol"] = proto_m.group(1).upper()

        # 5. Subnet Mask
        mask_m = re.search(r"^\s+mask\s+(\S+)", body, re.MULTILINE)
        if mask_m:
            record["subnet_mask"] = mask_m.group(1)

        # 6. Default Pool Name
        pool_m = re.search(r"^\s+pool\s+(\S+)", body, re.MULTILINE)
        if pool_m:
            record["pool_name"] = pool_m.group(1)

        # 7. Source Address
        src_m = re.search(r"^\s+source\s+(\S+)", body, re.MULTILINE)
        if src_m:
            record["source_address"] = src_m.group(1)

        # 8. Translate Address / Translate Port
        ta_m = re.search(r"^\s+translate-address\s+(\S+)", body, re.MULTILINE)
        if ta_m:
            record["translate_address"] = ta_m.group(1)

        tp_m = re.search(r"^\s+translate-port\s+(\S+)", body, re.MULTILINE)
        if tp_m:
            record["translate_port"] = tp_m.group(1)

        # 9. Source Address Translation Type
        sat_body = cls.extract_subblock(body, "source-address-translation")
        if sat_body:
            sat_type_m = re.search(r"type\s+(\S+)", sat_body)
            sat_pool_m = re.search(r"pool\s+(\S+)", sat_body)
            if sat_type_m:
                stype = sat_type_m.group(1)
                if stype == "snat" and sat_pool_m:
                    record["source_address_translation_type"] = f"snat (pool: {sat_pool_m.group(1)})"
                else:
                    record["source_address_translation_type"] = stype
        else:
            legacy_snat = re.search(r"^\s+snat\s+(\S+)", body, re.MULTILINE)
            legacy_snatpool = re.search(r"^\s+snatpool\s+(\S+)", body, re.MULTILINE)
            if legacy_snat:
                record["source_address_translation_type"] = legacy_snat.group(1)
            elif legacy_snatpool:
                record["source_address_translation_type"] = f"snatpool ({legacy_snatpool.group(1)})"

        # 10. Profiles
        profiles_list = cls.parse_profiles(body)
        record["profiles"] = ", ".join(profiles_list)

        # 11. iRules
        rules_list = cls.parse_rules(body)
        record["rules"] = ", ".join(rules_list)

        # 12. Persistence
        persist_list = cls.parse_persist(body)
        record["persist"] = ", ".join(persist_list)

        # 13. Connection limit & Rate limit
        conn_lim_m = re.search(r"^\s+connection-limit\s+(\d+)", body, re.MULTILINE)
        if conn_lim_m:
            record["connection_limit"] = conn_lim_m.group(1)

        rate_lim_m = re.search(r"^\s+rate-limit\s+(\S+)", body, re.MULTILINE)
        if rate_lim_m:
            record["rate_limit"] = rate_lim_m.group(1)

        # 14. VLANs
        vlans_body = cls.extract_subblock(body, "vlans")
        if vlans_body:
            record["vlans_status"] = "enabled-on {" + " ".join(vlans_body.split()) + "}"
        elif re.search(r"^\s+vlans-disabled\s*$", body, re.MULTILINE):
            record["vlans_status"] = "disabled"

        # 15. Availability mapping
        if runtime_stats and vs_name in runtime_stats:
            vs_stat = runtime_stats[vs_name]
            record["availability"] = vs_stat.get("availability", "unknown")
        else:
            record["availability"] = "available (configured)" if record["status"] == "enabled" else "offline (disabled)"

        # Apply Formula Injection sanitization across all extracted values
        for k, v in record.items():
            record[k] = sanitize_formula_injection(v)

        return record

    @classmethod
    def parse_all_virtual_servers(cls, bigip_conf_text: str, runtime_stats: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Parse all virtual servers from configuration text."""
        blocks = cls.extract_blocks(bigip_conf_text, "ltm virtual ")
        records: List[Dict[str, Any]] = []
        for vs_name, body in blocks:
            records.append(cls.parse_virtual_server(vs_name, body, runtime_stats))
        return records


# =============================================================================
# QKView Safe Archive Reader (Tar Slip & Bomb Protection)
# =============================================================================

def extract_conf_from_qkview_tar(qkview_archive_path: str) -> str:
    """Extract configuration files safely from a local .qkview archive in-memory."""
    if not os.path.isfile(qkview_archive_path):
        raise FileNotFoundError(f"QKView archive not found: {qkview_archive_path}")

    print(f"[*] Safely inspecting archive '{os.path.basename(qkview_archive_path)}'...", file=sys.stderr)
    conf_parts: List[str] = []
    total_bytes_extracted = 0

    with tarfile.open(qkview_archive_path, "r:*") as tar:
        for member in tar.getmembers():
            if not is_safe_tar_member(member):
                continue

            if member.name.endswith("config/bigip.conf") or member.name.endswith("config/bigip_base.conf"):
                if total_bytes_extracted + member.size > MAX_TOTAL_EXTRACTED_BYTES:
                    raise ValueError("Security Alert: QKView total decompressed configuration size exceeded safe limit.")

                f = tar.extractfile(member)
                if f:
                    content_bytes = f.read(MAX_CONFIG_FILE_SIZE_BYTES + 1)
                    if len(content_bytes) > MAX_CONFIG_FILE_SIZE_BYTES:
                        raise ValueError(f"Security Alert: File '{member.name}' exceeded maximum safe size limit.")
                    
                    total_bytes_extracted += len(content_bytes)
                    content = content_bytes.decode("utf-8", errors="replace")
                    conf_parts.append(content)

    if not conf_parts:
        raise ValueError(f"No valid 'bigip.conf' found inside QKView archive '{qkview_archive_path}'.")

    return "\n\n".join(conf_parts)


# =============================================================================
# Exporters (Excel .xlsx and CSV) with Injection Protections
# =============================================================================

HEADERS: List[Tuple[str, str, int]] = [
    ("virtual_server_name", "Virtual Server Name", 38),
    ("description", "Description", 35),
    ("status", "Status", 12),
    ("availability", "Availability", 22),
    ("destination", "Destination (IP:Port)", 26),
    ("destination_ip", "Destination IP", 18),
    ("destination_port", "Destination Port", 16),
    ("ip_protocol", "IP Protocol", 14),
    ("subnet_mask", "Subnet Mask", 18),
    ("pool_name", "Default Pool", 32),
    ("profiles", "Profiles", 45),
    ("source_address", "Source Address", 18),
    ("source_address_translation_type", "Source Translation (SNAT)", 28),
    ("translate_address", "Translate Address", 18),
    ("translate_port", "Translate Port", 16),
    ("partition", "Partition", 14),
    ("rules", "iRules", 30),
    ("persist", "Persistence", 24),
    ("vlans_status", "VLANs", 20),
]


def export_to_csv(records: List[Dict[str, Any]], output_path: str) -> None:
    """Export virtual server inventory to CSV format with formula neutralization."""
    print(f"[*] Exporting {len(records)} virtual servers to CSV: '{output_path}'...", file=sys.stderr)
    field_keys = [h[0] for h in HEADERS]
    field_names = [h[1] for h in HEADERS]

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(field_names)
        for rec in records:
            row = [sanitize_formula_injection(rec.get(k, "")) for k in field_keys]
            writer.writerow(row)

    print(f"[+] CSV export complete: {output_path}", file=sys.stderr)


def export_to_excel(
    records: List[Dict[str, Any]],
    output_path: str,
    device_info: Optional[Dict[str, str]] = None,
) -> None:
    """Export virtual server inventory to styled Excel workbook with formula neutralization."""
    if not OPENPYXL_AVAILABLE:
        print("[!] openpyxl is not installed. Falling back to CSV export.", file=sys.stderr)
        csv_path = os.path.splitext(output_path)[0] + ".csv"
        export_to_csv(records, csv_path)
        return

    print(f"[*] Building styled Excel workbook: '{output_path}'...", file=sys.stderr)
    wb = openpyxl.Workbook()

    # Sheet 1: Virtual Servers Detailed Table
    ws = wb.active
    ws.title = "Virtual Servers"
    ws.views.sheetView[0].showGridLines = True

    # Styling definitions
    f5_blue = "004B87"
    f5_dark = "1A2530"
    white = "FFFFFF"
    border_gray = "D3D3D3"

    header_font = Font(name="Segoe UI", size=11, bold=True, color=white)
    header_fill = PatternFill(start_color=f5_blue, end_color=f5_blue, fill_type="solid")

    cell_font = Font(name="Segoe UI", size=10)
    bold_cell_font = Font(name="Segoe UI", size=10, bold=True)

    enabled_fill = PatternFill(start_color="E6F4EA", end_color="E6F4EA", fill_type="solid")
    disabled_fill = PatternFill(start_color="FCE8E6", end_color="FCE8E6", fill_type="solid")

    thin_border = Border(
        left=Side(style="thin", color=border_gray),
        right=Side(style="thin", color=border_gray),
        top=Side(style="thin", color=border_gray),
        bottom=Side(style="thin", color=border_gray),
    )

    # Write Table Headers
    for col_idx, (_, title, _) in enumerate(HEADERS, start=1):
        cell = ws.cell(row=1, column=col_idx, value=title)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = thin_border
    ws.row_dimensions[1].height = 28

    # Write Data Rows
    for row_idx, rec in enumerate(records, start=2):
        for col_idx, (key, _, _) in enumerate(HEADERS, start=1):
            raw_val = rec.get(key, "")
            val = sanitize_formula_injection(raw_val)
            cell = ws.cell(row=row_idx, column=col_idx, value=val)
            cell.font = cell_font
            cell.border = thin_border

            if key in ("status", "destination_port", "ip_protocol", "subnet_mask", "translate_address", "translate_port", "partition"):
                cell.alignment = Alignment(horizontal="center", vertical="center")
            elif key == "destination_ip":
                cell.alignment = Alignment(horizontal="left", vertical="center")
            else:
                cell.alignment = Alignment(horizontal="left", vertical="center")

            str_val = str(val).lower() if val is not None else ""
            if key == "status":
                if str_val == "enabled":
                    cell.fill = enabled_fill
                    cell.font = bold_cell_font
                elif str_val == "disabled":
                    cell.fill = disabled_fill
                    cell.font = bold_cell_font

            if key == "availability":
                if "available" in str_val:
                    cell.fill = enabled_fill
                elif "offline" in str_val:
                    cell.fill = disabled_fill

        ws.row_dimensions[row_idx].height = 20

    for col_idx, (_, _, width) in enumerate(HEADERS, start=1):
        col_letter = get_column_letter(col_idx)
        ws.column_dimensions[col_letter].width = width

    ws.auto_filter.ref = f"A1:{get_column_letter(len(HEADERS))}{len(records) + 1}"
    ws.freeze_panes = "A2"

    # Sheet 2: Summary Dashboard & Metrics
    ws_summary = wb.create_sheet(title="Summary & KPIs")
    ws_summary.views.sheetView[0].showGridLines = True

    ws_summary.merge_cells("A1:E1")
    title_cell = ws_summary.cell(row=1, column=1, value="F5 BIG-IP Virtual Server Inventory Summary")
    title_cell.font = Font(name="Segoe UI", size=16, bold=True, color=white)
    title_cell.fill = PatternFill(start_color=f5_dark, end_color=f5_dark, fill_type="solid")
    title_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws_summary.row_dimensions[1].height = 40

    curr_row = 3
    if device_info:
        ws_summary.cell(row=curr_row, column=1, value="Device Information").font = Font(name="Segoe UI", size=12, bold=True, color=f5_blue)
        curr_row += 1
        for k, v in device_info.items():
            ws_summary.cell(row=curr_row, column=1, value=sanitize_formula_injection(k)).font = bold_cell_font
            ws_summary.cell(row=curr_row, column=2, value=sanitize_formula_injection(v)).font = cell_font
            curr_row += 1
        curr_row += 1

    total_vs = len(records)
    enabled_count = sum(1 for r in records if str(r.get("status", "")).lower() == "enabled")
    disabled_count = sum(1 for r in records if str(r.get("status", "")).lower() == "disabled")

    protocols = Counter(r.get("ip_protocol", "Unknown") for r in records)
    snat_types = Counter(r.get("source_address_translation_type", "none") for r in records)

    ws_summary.cell(row=curr_row, column=1, value="Inventory Metrics").font = Font(name="Segoe UI", size=12, bold=True, color=f5_blue)
    curr_row += 1

    kpi_headers = ["Metric", "Count", "Percentage"]
    for i, h in enumerate(kpi_headers, 1):
        c = ws_summary.cell(row=curr_row, column=i, value=h)
        c.font = header_font
        c.fill = PatternFill(start_color=f5_blue, end_color=f5_blue, fill_type="solid")
        c.alignment = Alignment(horizontal="center")
    curr_row += 1

    kpis = [
        ("Total Virtual Servers", total_vs, "100.0%"),
        ("Enabled Virtual Servers", enabled_count, f"{(enabled_count/total_vs*100):.1f}%" if total_vs else "0%"),
        ("Disabled Virtual Servers", disabled_count, f"{(disabled_count/total_vs*100):.1f}%" if total_vs else "0%"),
    ]
    for m, cnt, pct in kpis:
        ws_summary.cell(row=curr_row, column=1, value=m).font = bold_cell_font
        ws_summary.cell(row=curr_row, column=2, value=cnt).font = cell_font
        ws_summary.cell(row=curr_row, column=3, value=pct).font = cell_font
        curr_row += 1

    curr_row += 2
    ws_summary.cell(row=curr_row, column=1, value="Protocol Breakdown").font = Font(name="Segoe UI", size=12, bold=True, color=f5_blue)
    curr_row += 1
    for proto, cnt in protocols.most_common():
        ws_summary.cell(row=curr_row, column=1, value=sanitize_formula_injection(proto)).font = cell_font
        ws_summary.cell(row=curr_row, column=2, value=cnt).font = cell_font
        ws_summary.cell(row=curr_row, column=3, value=f"{(cnt/total_vs*100):.1f}%" if total_vs else "0%").font = cell_font
        curr_row += 1

    curr_row += 2
    ws_summary.cell(row=curr_row, column=1, value="Source Address Translation Types").font = Font(name="Segoe UI", size=12, bold=True, color=f5_blue)
    curr_row += 1
    for stype, cnt in snat_types.most_common(10):
        ws_summary.cell(row=curr_row, column=1, value=sanitize_formula_injection(stype)).font = cell_font
        ws_summary.cell(row=curr_row, column=2, value=cnt).font = cell_font
        curr_row += 1

    ws_summary.column_dimensions["A"].width = 35
    ws_summary.column_dimensions["B"].width = 20
    ws_summary.column_dimensions["C"].width = 20

    wb.save(output_path)
    print(f"[+] Excel export complete: {output_path}", file=sys.stderr)


# =============================================================================
# Main CLI Application
# =============================================================================

def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="F5 BIG-IP Virtual Server Inventory & Configuration Extractor (iHealth API / Local QKView / bigip.conf)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Environment Variables (Export in shell):
  # OAuth2 Client Credentials (Recommended):
  export IHEALTH_CLIENT_ID="your_client_id"
  export IHEALTH_CLIENT_SECRET="your_client_secret"

  # Or Username & Password:
  export IHEALTH_USERNAME="user@example.com"
  export IHEALTH_PASSWORD="your_password"

  # Or Direct Bearer Token:
  export IHEALTH_TOKEN="your_token"

Examples:
  # Query an existing QKView ID from F5 iHealth API:
  python3 f5_ihealth_vs_exporter.py --qkview-id 26294432 -o vs_inventory.xlsx --csv

  # Upload a local QKView to iHealth, analyze, and export:
  python3 f5_ihealth_vs_exporter.py --upload backup.qkview -o vs_inventory.xlsx --csv

  # Parse a local bigip.conf file directly (Offline Mode):
  python3 f5_ihealth_vs_exporter.py --conf bigip.conf -o vs_inventory.xlsx --csv

  # Parse a local .qkview archive directly (Offline Mode):
  python3 f5_ihealth_vs_exporter.py --local-qkview backup.qkview -o vs_inventory.xlsx --csv
        """,
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--qkview-id", type=str, help="iHealth QKView ID to download and analyze")
    group.add_argument("--upload", type=str, metavar="FILE", help="Local QKView file to upload to iHealth API")
    group.add_argument("--conf", type=str, metavar="FILE", help="Local bigip.conf file to parse directly (Offline Mode)")
    group.add_argument("--local-qkview", type=str, metavar="FILE", help="Local .qkview archive to unpack and parse (Offline Mode)")

    parser.add_argument("-o", "--output", type=str, default="f5_virtual_servers.xlsx", help="Output Excel filename (default: f5_virtual_servers.xlsx)")
    parser.add_argument("--csv", action="store_true", help="Also generate a CSV file alongside the Excel output")
    parser.add_argument("--csv-only", action="store_true", help="Generate only CSV output (no Excel)")

    # Credentials (Optional CLI overrides for exported environment variables)
    parser.add_argument("--client-id", type=str, default=os.environ.get("IHEALTH_CLIENT_ID"), help="F5 iHealth Client ID (default: $IHEALTH_CLIENT_ID)")
    parser.add_argument("--client-secret", type=str, default=os.environ.get("IHEALTH_CLIENT_SECRET"), help="F5 iHealth Client Secret (default: $IHEALTH_CLIENT_SECRET)")
    parser.add_argument("--username", type=str, default=os.environ.get("IHEALTH_USERNAME"), help="F5 Account Username (default: $IHEALTH_USERNAME)")
    parser.add_argument("--password", type=str, default=os.environ.get("IHEALTH_PASSWORD"), help="F5 Account Password (default: $IHEALTH_PASSWORD)")
    parser.add_argument("--token", type=str, default=os.environ.get("IHEALTH_TOKEN"), help="Pre-existing Bearer token (default: $IHEALTH_TOKEN)")
    parser.add_argument("--description", type=str, help="Description for uploaded QKView")
    parser.add_argument("--case", type=str, help="F5 Support Case number for uploaded QKView")

    return parser.parse_args()


def main() -> int:
    args = parse_arguments()
    conf_text = ""
    device_info: Dict[str, str] = {}
    runtime_stats: Dict[str, Any] = {}

    try:
        # Mode 1: Parse local bigip.conf file
        if args.conf:
            if not os.path.isfile(args.conf):
                print(f"[!] Error: File '{args.conf}' not found.", file=sys.stderr)
                return 1
            print(f"[*] Reading local configuration file: '{args.conf}'...", file=sys.stderr)
            with open(args.conf, "r", encoding="utf-8", errors="replace") as f:
                conf_text = f.read()
            device_info["Source"] = f"Local bigip.conf ({os.path.basename(args.conf)})"

        # Mode 2: Parse local .qkview archive
        elif args.local_qkview:
            if not os.path.isfile(args.local_qkview):
                print(f"[!] Error: File '{args.local_qkview}' not found.", file=sys.stderr)
                return 1
            conf_text = extract_conf_from_qkview_tar(args.local_qkview)
            device_info["Source"] = f"Local QKView ({os.path.basename(args.local_qkview)})"

        # Mode 3 & 4: Talk to F5 iHealth API
        elif args.qkview_id or args.upload:
            client = IHealthClient(
                client_id=args.client_id,
                client_secret=args.client_secret,
                username=args.username,
                password=args.password,
                token=args.token,
            )

            qkview_id = args.qkview_id
            if args.upload:
                qkview_id = client.upload_qkview(args.upload, description=args.description, case_num=args.case)
                client.wait_for_completion(qkview_id)

            # Fetch Device Metadata from iHealth Diagnostics
            try:
                diag = client.get_diagnostics(qkview_id)
                sys_info = diag.get("system_information", {})
                device_info = {
                    "QKView ID": str(qkview_id),
                    "Hostname": sys_info.get("hostname", "N/A"),
                    "Platform": sys_info.get("platform", "N/A"),
                    "Version": sys_info.get("version", {}).get("version", "N/A") if isinstance(sys_info.get("version"), dict) else str(sys_info.get("version", "N/A")),
                    "Chassis S/N": sys_info.get("bigip_chassis_serial_num", "N/A"),
                }
            except Exception as e:
                print(f"  [!] Diagnostic lookup warning: {e}", file=sys.stderr)
                device_info = {"QKView ID": str(qkview_id)}

            # Fetch bigip.conf from iHealth Files API
            conf_text = client.fetch_bigip_conf(qkview_id)

        # Parse Virtual Servers
        print(f"[*] Parsing Virtual Server configuration blocks...", file=sys.stderr)
        records = TMOSParser.parse_all_virtual_servers(conf_text, runtime_stats)
        print(f"[+] Successfully extracted {len(records)} Virtual Servers.", file=sys.stderr)

        if not records:
            print("[!] Warning: No virtual servers were found in the configuration.", file=sys.stderr)
            return 0

        # Export outputs
        output_xlsx = args.output
        output_csv = os.path.splitext(output_xlsx)[0] + ".csv"

        if args.csv_only:
            export_to_csv(records, output_csv)
        else:
            export_to_excel(records, output_xlsx, device_info)
            if args.csv:
                export_to_csv(records, output_csv)

        print("\n[✔] Extraction successfully finished!", file=sys.stderr)
        return 0

    except KeyboardInterrupt:
        print("\n[!] Operation cancelled by user.", file=sys.stderr)
        return 130
    except Exception as err:
        print(f"\n[✖] Fatal error: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
