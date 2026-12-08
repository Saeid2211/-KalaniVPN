#!/usr/bin/env python3
"""Build a small, independently re-tested public server pool for KalaniVPN3. The candidate feeds are untrusted input. Nothing from a feed is executed. Each URI is parsed by the pinned unbox converter, validated by the official sing-box 1.15.0-alpha.15 binary, then tested through a local SOCKS inbound. AnyTLS support is enabled through unbox 1.1.2. The unbox project labels its AnyTLS URL parser experimental, so every candidate still fails closed through sing-box config validation, authenticated TLS policy, GeoIP checks and full transfer tests before it can enter the published pool. """
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import math
import json
import os
import random
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
SOURCES_FILE = ROOT / "sources.txt"
OUTPUT_FILE = ROOT / "server-pool.json"

SING_BOX = os.environ.get("SING_BOX_BIN", "sing-box")
UNBOX = os.environ.get("UNBOX_BIN", "unbox")
ALLOWED_COUNTRIES = ("US", "DE", "NL", "GB", "FR")
SUPPORTED_SCHEMES = {
    "vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic", "anytls"
}
SUPPORTED_OUTBOUNDS = {
    "vless", "vmess", "trojan", "shadowsocks", "hysteria2", "tuic", "anytls"
}

# Sampling targets only. These are not acceptance guarantees: a protocol is
# published only if its candidate passes every validation and traffic test.
# Every unique valid candidate is tested; protocol quotas only affect test order.
PROTOCOL_QUOTAS = {
    "anytls": 2,
    "hysteria2": 2,
    "tuic": 2,
    "trojan": 1,
    "shadowsocks": 1,
    "vmess": 1,
}
PROTOCOL_ALIASES = {"ss": "shadowsocks", "hy2": "hysteria2"}

MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "6"))
MAX_CANDIDATES = min(600, int(os.environ.get("MAX_CANDIDATES", "600")))
MAX_PREVIOUS_RETEST = int(os.environ.get("MAX_PREVIOUS_RETEST", "100"))
MAX_PER_COUNTRY = 600
TARGET_COUNTRY_CODES = ("US", "DE", "NL", "GB", "FR")
MAX_CENTRAL_POOL_NODES = 600  # Total nodes in the signed central document, not per-country Active quota.
COUNTRY_HINT_SAMPLE_PER_COUNTRY = 80
PROTOCOL_SAMPLE_MINIMUMS = {
    "anytls": 10, "hysteria2": 10, "tuic": 10,
    "trojan": 10, "shadowsocks": 10, "vmess": 10,
}
DOWNLOAD_BYTES = 1_048_576
UPLOAD_BYTES = 262_144
MIN_DOWNLOAD_BPS = 65_536
MIN_UPLOAD_BPS = 16_384
DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes=1048576"
UPLOAD_URL = "https://speed.cloudflare.com/__up"
# The third independent provider is queried only when the first two fail or disagree.
# This preserves the fast path while allowing a 2-of-3 country consensus.
GEO_URLS = (
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://get.geojs.io/v1/ip/geo.json",
    "https://ipapi.co/json/",
)
USER_AGENT = "KalaniVPN3-ServerPool/1.0"
GEOIP_VERBOSE = os.environ.get("KALANI_GEOIP_VERBOSE", "").strip().lower() in {"1", "true", "yes"}

def _geo_log(*args: Any, **kwargs: Any) -> None:
    if GEOIP_VERBOSE:
        print(*args, **kwargs)

COUNTRY_NAMES = {
    "UNITED STATES": "US", "UNITED STATES OF AMERICA": "US", "USA": "US",
    "GERMANY": "DE", "NETHERLANDS": "NL", "THE NETHERLANDS": "NL",
    "UNITED KINGDOM": "GB", "GREAT BRITAIN": "GB", "UK": "GB",
    "FRANCE": "FR",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def require_binaries() -> None:
    missing = [name for name, value in (("sing-box", SING_BOX), ("unbox", UNBOX), ("curl", "curl"))
               if shutil.which(value) is None]
    if missing:
        raise RuntimeError("Missing required executable(s): " + ", ".join(missing))


def load_sources() -> list[tuple[str, str]]:
    if not SOURCES_FILE.is_file():
        raise RuntimeError(f"Missing source list: {SOURCES_FILE}")
    result: list[tuple[str, str]] = []
    for raw in SOURCES_FILE.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "|" in line:
            url, hint = line.rsplit("|", 1)
            hint = hint.strip().upper()
        else:
            url, hint = line, ""
        url = url.strip()
        if not url.startswith("https://"):
            print("Skipping non-HTTPS source entry")
            continue
        result.append((url, hint))
    return result


def fetch_text(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=25) as response:
        raw = response.read(12 * 1024 * 1024 + 1)
    if len(raw) > 12 * 1024 * 1024:
        raise ValueError("Source exceeded 12 MiB safety limit")
    text = raw.decode("utf-8", errors="replace")
    supported_pattern = r"(?i)(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|anytls)://"
    if re.search(supported_pattern, text):
        return text
    # Some providers publish a single base64-encoded subscription document.
    compact = re.sub(r"\s+", "", text)
    if compact and re.fullmatch(r"[A-Za-z0-9_+/=-]+", compact):
        try:
            decoded = base64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "replace")
            if re.search(supported_pattern, decoded):
                return decoded
        except Exception:
            pass
    return text


def _query_flag_is_true(values: list[str]) -> bool:
    return any(str(value).strip().lower() in {"1", "true", "yes", "on"} for value in values)


def normalize_uri(raw: str) -> str | None:
    """Keep only supported links that do not explicitly disable TLS verification."""
    line = raw.strip().strip("\ufeff")
    if not line or line.startswith("#") or len(line) > 8192:
        return None
    if "://" not in line:
        return None
    scheme = line.split("://", 1)[0].lower()
    if scheme not in SUPPORTED_SCHEMES:
        return None
    try:
        parsed = urllib.parse.urlsplit(line)
        params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        transport = params.get("type", [""])[0].lower()
        if transport == "xhttp" or "xhttp" in line.lower():
            return None

        # Never spend a test slot on a URI that asks the converter to skip
        # certificate verification. The final outbound policy checks this again.
        insecure_keys = {
            "insecure", "allow_insecure", "allowinsecure", "skip_cert_verify", "skip_verify",
            "skip_certificate_verification",
        }
        for key, values in params.items():
            normalized_key = key.strip().lower().replace("-", "_")
            if normalized_key in insecure_keys and _query_flag_is_true(values):
                return None

        # unbox requires an explicit TLS option for Hysteria2. This early check
        # avoids filling the Hysteria2 sampling quota with links it cannot parse.
        if scheme in {"hysteria2", "hy2"}:
            has_sni = bool(params.get("sni", [""])[0].strip())
            has_fingerprint = bool(params.get("fp", [""])[0].strip())
            has_reality = (
                params.get("security", [""])[0].strip().lower() == "reality"
                and bool(params.get("pbk", [""])[0].strip())
            )
            if not (has_sni or has_fingerprint or has_reality):
                return None
    except Exception:
        return None
    return line


def fingerprint_uri(uri: str) -> str:
    return hashlib.sha256(uri.encode("utf-8")).hexdigest()


def protocol_for_candidate(item: dict[str, str]) -> str:
    scheme = item["uri"].split("://", 1)[0].lower()
    return PROTOCOL_ALIASES.get(scheme, scheme)


def read_previous() -> list[dict[str, Any]]:
    try:
        data = json.loads(OUTPUT_FILE.read_text(encoding="utf-8"))
        nodes = data.get("nodes", [])
        if isinstance(nodes, list):
            return [node for node in nodes if isinstance(node, dict) and isinstance(node.get("uri"), str)]
    except Exception:
        pass
    return []



def select_candidate_sample(candidates: list[dict[str, str]], limit: int) -> list[dict[str, str]]:
    """Select a bounded, repeatable-quality sample without trusting country hints.

    Source hints influence sampling only. The collector's normal GeoIP metadata
    path remains responsible for country labelling, and the handset's live Ping
    remains the final connectivity/admission test.
    """
    if limit < 1:
        raise ValueError("MAX_CANDIDATES must be at least 1")

    unique: dict[str, dict[str, str]] = {}
    for item in candidates:
        uri = normalize_uri(item.get("uri", ""))
        if not uri:
            continue
        key = fingerprint_uri(uri)
        if key not in unique:
            normalized = dict(item)
            normalized["uri"] = uri
            unique[key] = normalized

    chosen: list[dict[str, str]] = []
    chosen_hashes: set[str] = set()

    def take(rows, count: int) -> None:
        if count <= 0 or len(chosen) >= limit:
            return
        pool = [row for row in rows if fingerprint_uri(row["uri"]) not in chosen_hashes]
        random.shuffle(pool)
        for row in pool[: min(count, limit - len(chosen))]:
            key = fingerprint_uri(row["uri"])
            if key not in chosen_hashes:
                chosen.append(row)
                chosen_hashes.add(key)

    # Keep a small, country-balanced sample of the previous Pool. A large old
    # Pool can no longer force thousands of previously-published nodes into test.
    previous_rows = [row for row in unique.values() if row.get("source") == "previous-pool" and str(row.get("hint", "")).strip().upper() in TARGET_COUNTRY_CODES]
    previous_groups: dict[str, list[dict[str, str]]] = {}
    for row in previous_rows:
        code = str(row.get("hint", "")).strip().upper() or "ZZ"
        previous_groups.setdefault(code, []).append(row)
    for rows in previous_groups.values():
        random.shuffle(rows)
    previous_cap = min(MAX_PREVIOUS_RETEST, max(1, limit // 6))
    ordered_codes = [code for code in TARGET_COUNTRY_CODES if code in previous_groups]
    ordered_codes.extend(sorted(code for code in previous_groups if code not in TARGET_COUNTRY_CODES))
    while len(chosen) < previous_cap:
        progressed = False
        for code in ordered_codes:
            group = previous_groups.get(code, [])
            while group and fingerprint_uri(group[0]["uri"]) in chosen_hashes:
                group.pop(0)
            if group and len(chosen) < previous_cap:
                take(group[:1], 1)
                group.pop(0)
                progressed = True
        if not progressed:
            break

    # Reserve room for country-sharded sources, but do not treat their labels as
    # authoritative. If a feed is short, the unfilled slots return to the pool.
    per_country = min(
        COUNTRY_HINT_SAMPLE_PER_COUNTRY,
        max(1, (limit - len(chosen)) // max(1, len(TARGET_COUNTRY_CODES))),
    )
    for code in TARGET_COUNTRY_CODES:
        rows = [
            row for row in unique.values()
            if row.get("source") != "previous-pool"
            and str(row.get("hint", "")).strip().upper() == code
        ]
        take(rows, per_country)

    # Preserve some protocol diversity without making protocol quotas a hard
    # acceptance condition. Unsupported/invalid nodes still fail the usual checks.
    # The previous-Pool retest cap is strict: do not re-add excluded old nodes
    # during protocol sampling or the final fill.
    non_previous = [row for row in unique.values() if row.get("source") != "previous-pool"]
    general_candidates = [
        row for row in non_previous
        if str(row.get("hint", "")).strip().upper() not in TARGET_COUNTRY_CODES
    ]
    for protocol, minimum in PROTOCOL_SAMPLE_MINIMUMS.items():
        rows = [row for row in general_candidates if protocol_for_candidate(row) == protocol]
        take(rows, minimum)

    # Fill all remaining capacity from general/unhinted feeds only. This keeps
    # country-sharded feeds bounded to their per-country sampling slots. If fewer
    # than 600 unique inputs exist, publish the smaller real count; never pad.
    take(general_candidates, limit - len(chosen))
    return chosen

def collect_candidates(sources: list[tuple[str, str]], previous: list[dict[str, Any]]) -> list[dict[str, str]]:
    by_hash: dict[str, dict[str, str]] = {}
    hinted: dict[str, list[dict[str, str]]] = defaultdict(list)
    general: list[dict[str, str]] = []

    # Previously published entries are tested first on every cycle.
    for node in previous:
        uri = normalize_uri(node.get("uri", ""))
        if not uri:
            continue
        key = fingerprint_uri(uri)
        if key not in by_hash:
            item = {"uri": uri, "source": "previous-pool", "hint": str(node.get("country", "")).upper()}
            by_hash[key] = item

    source_ok = 0
    source_errors = 0
    for url, hint in sources:
        try:
            body = fetch_text(url)
            source_ok += 1
        except Exception as exc:
            source_errors += 1
            print(f"Source fetch failed ({urllib.parse.urlsplit(url).netloc}): {type(exc).__name__}")
            continue
        source_name = urllib.parse.urlsplit(url).netloc + urllib.parse.urlsplit(url).path[-48:]
        for raw_line in body.splitlines():
            uri = normalize_uri(raw_line)
            if not uri:
                continue
            key = fingerprint_uri(uri)
            if key in by_hash:
                continue
            item = {"uri": uri, "source": source_name, "hint": hint}
            by_hash[key] = item
            if hint:
                hinted[hint].append(item)
            else:
                general.append(item)

    # A deep-discovery run must not be reported as successful when every
    # configured source failed, even if cached previous-pool nodes exist.
    # The prior signed Pool remains untouched because publication happens later.
    if sources and source_ok == 0:
        raise RuntimeError(
            "Every configured source failed; refusing to report deep discovery "
            "from previous-pool-only candidates"
        )

    if source_ok == 0 and not by_hash:
        raise RuntimeError("Every candidate source failed; previous pool is unavailable")

    # A source country label is only a sampling hint; it is never accepted as
    # the node's country. The actual exit country is verified over the proxy.
    selected: list[dict[str, str]] = []
    selected_hashes: set[str] = set()

    # Keep previously published nodes at the front of the sample.
    for node in previous:
        uri = normalize_uri(node.get("uri", ""))
        if uri:
            key = fingerprint_uri(uri)
            item = by_hash.get(key)
            if item and key not in selected_hashes:
                selected.append(item)
                selected_hashes.add(key)

    # Retain the original country-hint sampling behaviour.
    for country in ALLOWED_COUNTRIES:
        rows = [item for item in hinted[country] if fingerprint_uri(item["uri"]) not in selected_hashes]
        random.shuffle(rows)
        for item in rows:
            key = fingerprint_uri(item["uri"])
            if key in selected_hashes:
                continue
            selected.append(item)
            selected_hashes.add(key)

    # Reserve a small number of slots for less common protocols. A quota is a
    # sampling target, not a guarantee; missing protocol candidates are skipped.
    # This only prioritizes less common protocols; it does not discard candidates.
    selected_protocol_counts: dict[str, int] = defaultdict(int)
    for item in selected:
        selected_protocol_counts[protocol_for_candidate(item)] += 1

    for protocol, quota in PROTOCOL_QUOTAS.items():
        missing = max(0, quota - selected_protocol_counts[protocol])
        if missing <= 0:
            continue

        rows = [
            item for item in by_hash.values()
            if protocol_for_candidate(item) == protocol
            and fingerprint_uri(item["uri"]) not in selected_hashes
        ]
        random.shuffle(rows)

        for item in rows[:missing]:
            key = fingerprint_uri(item["uri"])
            if key in selected_hashes:
                continue
            selected.append(item)
            selected_hashes.add(key)
            selected_protocol_counts[protocol] += 1

    # Gather all remaining unique candidates, then apply one bounded, balanced sample.
    remaining = [item for item in list(by_hash.values()) if fingerprint_uri(item["uri"]) not in selected_hashes]
    random.shuffle(remaining)
    selected.extend(remaining)
    bounded = select_candidate_sample(selected, MAX_CANDIDATES)
    print(f"Candidate sampling: {len(bounded)}/{len(selected)} retained (limit={MAX_CANDIDATES})", flush=True)
    return bounded


def make_template(path: Path) -> None:
    path.write_text(
        '{\n'
        ' "log": {"level": "error"},\n'
        ' "outbounds": [\n'
        ' {{ .Unbox_outbounds }},\n'
        ' {"type": "direct", "tag": "direct"}\n'
        ' ],\n'
        ' "route": {"final": "direct"}\n'
        '}\n',
        encoding="utf-8",
    )


SECURE_SHADOWSOCKS_METHODS = {
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
}

SECURE_VMESS_METHODS = {
    "auto",
    "aes-128-gcm",
    "chacha20-poly1305",
}

FORBIDDEN_INSECURE_KEYS = {
    "insecure",
    "allow_insecure",
    "allowinsecure",
    "skip_cert_verify",
    "skip_verify",
    "skip_certificate_verification",
}


def _security_flag_enabled(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, int) and not isinstance(value, bool):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return False


def _contains_insecure_setting(value: Any) -> bool:
    if isinstance(value, dict):
        for key, child in value.items():
            normalized = str(key).strip().lower().replace("-", "_")
            if (normalized in FORBIDDEN_INSECURE_KEYS
                    and _security_flag_enabled(child)):
                return True
            if _contains_insecure_setting(child):
                return True

    elif isinstance(value, list):
        return any(_contains_insecure_setting(item) for item in value)

    return False


def outbound_security_rejection(outbound: dict[str, Any]) -> str | None:
    """Return a non-sensitive rejection code, or None when policy is satisfied."""
    if not isinstance(outbound, dict):
        return "invalid-outbound-object"

    protocol = str(outbound.get("type", "")).strip().lower()
    if protocol not in SUPPORTED_OUTBOUNDS:
        return "unsupported-outbound-type"

    if _contains_insecure_setting(outbound):
        return "tls-verification-disabled"

    tls = outbound.get("tls")
    if tls is not None and not isinstance(tls, dict):
        return "invalid-tls-object"

    tls_enabled = isinstance(tls, dict) and tls.get("enabled") is True
    if protocol in {"vless", "trojan", "hysteria2", "tuic", "anytls"} and not tls_enabled:
        return "required-tls-not-enabled"

    if protocol == "anytls":
        password = outbound.get("password")
        if not isinstance(password, str) or not password.strip():
            return "anytls-password-missing"

    if tls_enabled:
        versions = {"1.2": 12, "1.3": 13}
        min_version = str(tls.get("min_version", "")).strip()
        max_version = str(tls.get("max_version", "")).strip()
        if min_version and min_version not in versions:
            return "unsupported-tls-min-version"
        if max_version and max_version not in versions:
            return "unsupported-tls-max-version"

        effective_min = versions.get(min_version, 12)
        effective_max = versions.get(max_version, 13)
        if effective_min > effective_max:
            return "invalid-tls-version-range"

        secure_tls12_suites = {
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        }
        cipher_suites = tls.get("cipher_suites", [])
        if not isinstance(cipher_suites, list):
            return "invalid-tls-cipher-suites"
        if any(
            not isinstance(item, str) or item.upper() not in secure_tls12_suites
            for item in cipher_suites
        ):
            return "weak-or-unknown-tls-cipher-suite"

        reality = tls.get("reality")
        if reality is not None:
            if not isinstance(reality, dict):
                return "invalid-reality-options"
            if reality.get("enabled") is True:
                public_key = str(reality.get("public_key", "")).strip()
                if not public_key:
                    return "reality-public-key-missing"

    if protocol == "shadowsocks":
        method = str(outbound.get("method", "")).strip().lower()
        if method not in SECURE_SHADOWSOCKS_METHODS:
            return "weak-or-unsupported-shadowsocks-method"

    if protocol == "vmess":
        security = str(outbound.get("security", "auto")).strip().lower()
        if security not in SECURE_VMESS_METHODS:
            return "weak-or-unsupported-vmess-security"
        try:
            alter_id = int(outbound.get("alter_id", 0))
        except (TypeError, ValueError):
            return "invalid-vmess-alter-id"
        if alter_id != 0:
            return "legacy-vmess-alter-id"

    return None


def validate_outbound_security(outbound: dict[str, Any]) -> bool:
    """Fail closed on unsupported protocols and weak or insecure encryption."""
    return outbound_security_rejection(outbound) is None


def convert_one(uri: str, temp_dir: Path) -> tuple[dict[str, Any] | None, str | None]:
    input_path = temp_dir / "one-uri.txt"
    template_path = temp_dir / "template.json"
    output_path = temp_dir / "parsed.json"
    input_path.write_text(uri + "\n", encoding="utf-8")
    make_template(template_path)

    try:
        result = subprocess.run(
            [UNBOX, "parse", "-f", str(input_path), "-t", str(template_path), "-o", str(output_path), "-j", "-n"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "unbox-timeout"
    except Exception as exc:
        return None, "unbox-exception-" + type(exc).__name__.lower()

    if result.returncode != 0:
        return None, f"unbox-exit-{result.returncode}"
    if not output_path.is_file():
        return None, "unbox-output-missing"

    try:
        parsed = json.loads(output_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, "unbox-output-invalid-" + type(exc).__name__.lower()

    if not isinstance(parsed, dict):
        return None, "unbox-output-not-object"
    outbound_list = parsed.get("outbounds", [])
    if not isinstance(outbound_list, list):
        return None, "unbox-outbounds-not-list"
    candidates = [
        item for item in outbound_list
        if isinstance(item, dict) and item.get("type") in SUPPORTED_OUTBOUNDS
    ]
    if len(candidates) != 1:
        return None, "supported-outbound-count-" + str(len(candidates))

    outbound = candidates[0]
    security_reason = outbound_security_rejection(outbound)
    if security_reason:
        return None, "security-" + security_reason
    if outbound.get("detour"):
        return None, "candidate-has-detour"
    transport = outbound.get("transport") or {}
    if isinstance(transport, dict) and str(transport.get("type", "")).lower() == "xhttp":
        return None, "unsupported-xhttp-transport"
    if not isinstance(outbound.get("server"), str) or not outbound.get("server"):
        return None, "server-address-missing"
    try:
        port = int(outbound.get("server_port", 0))
    except (TypeError, ValueError):
        return None, "server-port-invalid"
    if not 1 <= port <= 65535:
        return None, "server-port-out-of-range"

    outbound["server_port"] = port
    outbound["tag"] = "kalani-candidate"
    return outbound, None


def parse_country(payload: Any) -> tuple[str | None, str | None]:
    if isinstance(payload, str):
        fields: dict[str, str] = {}
        for line in payload.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                fields[key.strip()] = value.strip()

        code = fields.get("loc") or fields.get("country_code") or fields.get("country")
        ip = fields.get("ip")

    elif isinstance(payload, dict):
        code = (
            payload.get("country_code")
            or payload.get("countryCode")
            or payload.get("loc")
            or payload.get("country")
        )
        ip = payload.get("ip") if isinstance(payload.get("ip"), str) else None

    else:
        return None, None

    if isinstance(code, str):
        code = code.strip().upper()
        if len(code) == 2 and code.isalpha():
            return code, ip
        normalized = COUNTRY_NAMES.get(code)
        if normalized:
            return normalized, ip

    return None, ip


def curl_to_file(proxy: str, url: str, destination: Path, timeout: int = 7) -> tuple[int, str] | None:
    provider = urllib.parse.urlsplit(url).netloc
    command = [
        "curl", "--silent", "--show-error", "--location",
        "--noproxy", "", "--proxy", proxy,
        "--connect-timeout", "3", "--max-time", str(timeout),
        "--output", str(destination), "--write-out", "%{http_code}", url,
    ]
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 3, check=False)
        if done.returncode != 0:
            detail = (done.stderr or "").strip().replace("\n", " ")[:180]
            _geo_log(f"GEO_CURL_FAIL provider={provider} exit={done.returncode} detail={detail}", flush=True)
            return None

        raw_status = done.stdout.strip()
        status = int(raw_status[-3:]) if raw_status else 0
        if status != 200:
            _geo_log(f"GEO_HTTP_FAIL provider={provider} status={status}", flush=True)
        return status, done.stdout

    except subprocess.TimeoutExpired:
        _geo_log(f"GEO_TIMEOUT provider={provider}", flush=True)
        return None
    except Exception as exc:
        detail = str(exc).replace("\n", " ")[:160]
        _geo_log(f"GEO_EXCEPTION provider={provider} type={type(exc).__name__} detail={detail}", flush=True)
        return None


def _query_geo_provider(proxy: str, url: str, output: Path) -> tuple[str, str | None, str] | None:
    """Fetch one country observation through the candidate proxy, without secrets in logs."""
    provider = urllib.parse.urlsplit(url).netloc
    result = curl_to_file(proxy, url, output, timeout=7)
    if not result or result[0] != 200:
        return None

    try:
        raw = output.read_text(encoding="utf-8")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            # Cloudflare Trace uses key=value plain text.
            payload = raw
    except Exception as exc:
        print(f"GEO_INVALID_RESPONSE provider={provider} type={type(exc).__name__}", flush=True)
        return None

    code, ip = parse_country(payload)
    if not code:
        print(f"GEO_COUNTRY_MISSING provider={provider}", flush=True)
        return None
    return code, ip, provider


def verify_exit_country(proxy: str, temp_dir: Path) -> tuple[str | None, str | None, str | None]:
    """Require two independent GeoIP providers to agree; use provider three only as fallback."""
    observations: list[tuple[str, str | None, str]] = []

    # Fast path: the original two providers still decide immediately when they agree.
    for index, url in enumerate(GEO_URLS[:2]):
        observation = _query_geo_provider(proxy, url, temp_dir / f"geo-{index}.json")
        if observation:
            observations.append(observation)

    if len(observations) == 2 and observations[0][0] == observations[1][0]:
        country = observations[0][0]
        exit_ip = next((item[1] for item in observations if item[1]), None)
        print(f"GEO_COUNTRY_QUORUM country={country} providers=2/2", flush=True)
        return country, exit_ip, None

    # If either provider failed or the first two disagree, ask an independent third.
    fallback_url = GEO_URLS[2]
    fallback = _query_geo_provider(proxy, fallback_url, temp_dir / "geo-2.json")
    if fallback:
        observations.append(fallback)

    counts: dict[str, int] = defaultdict(int)
    for code, _ip, _provider in observations:
        counts[code] += 1

    agreements = [code for code, count in counts.items() if count >= 2]
    providers = ",".join(item[2] for item in observations)
    codes = ",".join(item[0] for item in observations)

    if len(agreements) != 1:
        print(
            f"GEO_COUNTRY_NO_QUORUM providers={providers or 'none'} codes={codes or 'none'}",
            flush=True,
        )
        exit_ip = next((item[1] for item in observations if item[1]), None)
        return None, exit_ip, "geolocation-no-quorum"

    country = agreements[0]
    exit_ip = next((item[1] for item in observations if item[0] == country and item[1]), None)
    print(f"GEO_COUNTRY_QUORUM country={country} agreeing=2/3 providers={providers}", flush=True)
    return country, exit_ip, None


def curl_metrics(command: list[str], timeout: int) -> list[float] | None:
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout + 3, check=False)
        if done.returncode != 0:
            return None
        values = done.stdout.strip().split("\t")
        if len(values) < 4:
            return None
        return [float(value) for value in values]
    except Exception:
        return None


def test_download(proxy: str) -> dict[str, float] | None:
    format_string = "%{http_code}\t%{time_starttransfer}\t%{time_total}\t%{size_download}\t%{speed_download}"
    url = DOWNLOAD_URL + "&nonce=" + str(time.time_ns())
    command = [
        "curl", "--silent", "--show-error", "--location", "--fail",
        "--noproxy", "", "--proxy", proxy,
        "--connect-timeout", "5", "--max-time", "13",
        "--output", os.devnull, "--write-out", format_string, url,
    ]
    values = curl_metrics(command, 13)
    if not values or len(values) != 5:
        return None
    status, ttfb, total, downloaded, speed = values
    if int(status) not in (200, 206) or downloaded < DOWNLOAD_BYTES * 0.95 or total <= 0:
        return None
    return {"ttfb": ttfb, "total": total, "bytes": downloaded, "bps": speed}


def test_upload(proxy: str, payload: Path) -> dict[str, float] | None:
    format_string = "%{http_code}\t%{time_starttransfer}\t%{time_total}\t%{size_upload}"
    command = [
        "curl", "--silent", "--show-error", "--location", "--fail",
        "--noproxy", "", "--proxy", proxy,
        "--connect-timeout", "5", "--max-time", "13",
        "--data-binary", "@" + str(payload),
        "--output", os.devnull, "--write-out", format_string, UPLOAD_URL,
    ]
    values = curl_metrics(command, 13)
    if not values or len(values) != 4:
        return None
    status, ttfb, total, uploaded = values
    if int(status) not in (200, 201, 204) or uploaded < UPLOAD_BYTES * 0.95 or total <= 0:
        return None
    return {"ttfb": ttfb, "total": total, "bytes": uploaded, "bps": uploaded / total}


def make_test_config(outbound: dict[str, Any], port: int) -> dict[str, Any]:
    return {
        "log": {"level": "error"},
        "inbounds": [{
            "type": "socks",
            "tag": "kalani-test-in",
            "listen": "127.0.0.1",
            "listen_port": port,
        }],
        "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
        "route": {"final": outbound["tag"], "auto_detect_interface": True},
    }


def score_node(download_bps: float, upload_bps: float, ttfb: float) -> float:
    download_component = min(download_bps / 2_000_000.0, 1.0)
    upload_component = min(upload_bps / 1_000_000.0, 1.0)
    latency_component = max(0.0, 1.0 - min(ttfb, 5.0) / 5.0)
    return round(100.0 * (0.55 * download_component + 0.25 * upload_component + 0.20 * latency_component), 2)


def test_candidate(index: int, candidate: dict[str, str], upload_payload: Path) -> dict[str, Any] | None:
    """Require valid config, verified exit country and real HTTPS transfers."""
    protocol_hint = protocol_for_candidate(candidate)
    candidate_label = f"candidate={index+1} protocol={protocol_hint}"
    with tempfile.TemporaryDirectory(prefix="kalani-node-") as work:
        temp_dir = Path(work)
        outbound, conversion_error = convert_one(candidate["uri"], temp_dir)
        if not outbound:
            print(f"REJECT {candidate_label} stage={conversion_error or 'conversion-failed'}", flush=True)
            return None
        protocol = str(outbound.get("type", protocol_hint)).lower()
        candidate_label = f"candidate={index+1} protocol={protocol}"
        port = 20000 + (index % 40000)
        config_path = temp_dir / "sing-box-test.json"
        config_path.write_text(
            json.dumps(make_test_config(outbound, port), ensure_ascii=False), encoding="utf-8"
        )
        process = None
        try:
            checked = subprocess.run(
                [SING_BOX, "check", "-c", str(config_path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=8, check=False,
            )
            if checked.returncode != 0:
                print(f"REJECT {candidate_label} stage=sing-box-config-check", flush=True)
                return None
            process = subprocess.Popen(
                [SING_BOX, "run", "-c", str(config_path)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            ready = False
            for _ in range(30):
                if process.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                        ready = True
                        break
                except OSError:
                    time.sleep(0.2)
            if not ready:
                print(f"REJECT {candidate_label} stage=local-socks-not-ready", flush=True)
                return None

            fingerprint = hashlib.sha256(
                json.dumps(
                    {key: value for key, value in outbound.items() if key != "tag"},
                    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()[:20]
            outbound["tag"] = "kalani-" + fingerprint[:12]
            # GEOIP_COUNTRY_GATE: a quorum-verified proxy exit country is mandatory.
            # Source-feed country hints are sampling hints only, never proof.
            proxy = f"socks5h://127.0.0.1:{port}"
            country = ""
            exit_ip = None
            country_source = "geoip_quorum"
            try:
                measured_country, measured_exit_ip, geo_error = verify_exit_country(proxy, temp_dir)
            except Exception as geo_exc:
                print(
                    f"REJECT {candidate_label} stage=geoip-{type(geo_exc).__name__.lower()}",
                    flush=True,
                )
                return None

            measured_code = (
                measured_country.upper()
                if isinstance(measured_country, str) else ""
            )
            if (
                geo_error
                or measured_code not in TARGET_COUNTRY_CODES
                or not isinstance(measured_exit_ip, str)
                or not measured_exit_ip.strip()
            ):
                geo_reason = re.sub(r"[^a-z0-9_-]+", "-", str(geo_error or "country-or-exit-ip-invalid").lower())[:72]
                print(
                    f"REJECT {candidate_label} stage=geoip-{geo_reason}",
                    flush=True,
                )
                return None

            country = measured_code
            exit_ip = measured_exit_ip.strip()

            # Two independent full HTTPS download rounds through this proxy.
            download_tests = [
                test_download(proxy),
                test_download(proxy),
            ]

            if any(not isinstance(item, dict) for item in download_tests):
                print(
                    f"REJECT {candidate_label} stage=download-transfer",
                    flush=True,
                )
                return None

            download_bps_values = [
                float(item.get("bps", 0.0))
                for item in download_tests
            ]
            download_ttfb_values = [
                float(item.get("ttfb", 0.0))
                for item in download_tests
            ]
            download_byte_values = [
                float(item.get("bytes", 0.0))
                for item in download_tests
            ]

            if not all(
                math.isfinite(value) and value > 0
                for value in (
                    download_bps_values
                    + download_ttfb_values
                    + download_byte_values
                )
            ):
                print(
                    f"REJECT {candidate_label} stage=invalid-download-metrics",
                    flush=True,
                )
                return None

            average_download_bps = statistics.mean(download_bps_values)
            average_ttfb_seconds = statistics.mean(download_ttfb_values)

            if average_download_bps < MIN_DOWNLOAD_BPS:
                print(
                    f"REJECT {candidate_label} stage=download-below-minimum",
                    flush=True,
                )
                return None

            # One complete HTTPS upload through the same proxy.
            upload_test = test_upload(proxy, upload_payload)

            if not isinstance(upload_test, dict):
                print(
                    f"REJECT {candidate_label} stage=upload-transfer",
                    flush=True,
                )
                return None

            upload_bps = float(upload_test.get("bps", 0.0))
            upload_bytes = float(upload_test.get("bytes", 0.0))
            upload_ttfb = float(upload_test.get("ttfb", 0.0))

            if not all(
                math.isfinite(value) and value > 0
                for value in (upload_bps, upload_bytes, upload_ttfb)
            ):
                print(
                    f"REJECT {candidate_label} stage=invalid-upload-metrics",
                    flush=True,
                )
                return None

            if upload_bps < MIN_UPLOAD_BPS:
                print(
                    f"REJECT {candidate_label} stage=upload-below-minimum",
                    flush=True,
                )
                return None

            # Convert measured bytes/second to decimal megabits/second.
            download_mbps = round(
                average_download_bps * 8.0 / 1_000_000.0, 3
            )
            upload_mbps = round(
                upload_bps * 8.0 / 1_000_000.0, 3
            )
            ttfb_ms = round(average_ttfb_seconds * 1000.0, 2)

            measured_score = score_node(
                average_download_bps,
                upload_bps,
                average_ttfb_seconds,
            )

            return {
                "id": fingerprint,
                "country": country,
                "country_source": country_source,
                "protocol": protocol,
                "server": str(outbound.get("server", "")),
                "server_port": int(outbound.get("server_port", 0)),
                "uri": candidate["uri"],
                "outbound": outbound,
                "source": candidate.get("source", "unknown"),
                "exit_ip": exit_ip,

                # Keep the legacy value for Android-client compatibility.
                "status": "verified",
                "validation_status": "transfer_verified",
                "validation": {
                    "config_valid": True,
                    "geoip_verified": True,
                    "transfer_verified": True,
                    "download_rounds_passed": 2,
                    "upload_passed": True,
                },

                "tested_at": utc_now(),
                "metrics": {
                    "download_mbps": download_mbps,
                    "upload_mbps": upload_mbps,
                    "download_bytes_each_round": int(
                        min(download_byte_values)
                    ),
                    "upload_bytes": int(upload_bytes),
                    "ttfb_ms": ttfb_ms,
                    "download_rounds_passed": 2,
                    "upload_passed": True,
                    "score": measured_score,
                },
            }
        except Exception as exc:
            print(f"REJECT {candidate_label} stage=compatibility-{type(exc).__name__.lower()}", flush=True)
            return None
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)

def select_top(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep up to 600 unique endpoints from the five GeoIP-approved countries.

    The phone, not the GitHub runner, ranks nodes by fresh live Ping and adopts
    no more than five Active nodes per country. Do not apply that Active quota
    to the central candidate Pool or the 575-node handset standby reserve.
    """
    def rank_metric(node: dict[str, Any], key: str, default: float = 0.0) -> float:
        metrics = node.get("metrics")
        if not isinstance(metrics, dict):
            return default
        try:
            value = float(metrics.get(key, default))
        except (TypeError, ValueError):
            return default
        return value if math.isfinite(value) else default

    # Sort only after all worker results have completed.
    # Thread completion order must never determine server ranking.
    ranked_results = sorted(
        results,
        key=lambda node: (
            -rank_metric(node, "score"),
            -rank_metric(node, "download_mbps"),
            -rank_metric(node, "upload_mbps"),
            rank_metric(node, "ttfb_ms", float("inf")),
            str(node.get("id", "")),
        ),
    )

    selected: list[dict[str, Any]] = []
    seen: set[str] = set()
    for node in ranked_results:
        if len(selected) >= MAX_CENTRAL_POOL_NODES:
            break
        country = str(node.get("country", "")).strip().upper()
        if country not in TARGET_COUNTRY_CODES:
            continue
        server = str(node.get("server", "")).strip().lower()
        try:
            port = int(node.get("server_port", 0))
        except (TypeError, ValueError):
            continue
        if not server or not 1 <= port <= 65535:
            continue
        endpoint = f"{server}:{port}"
        if endpoint in seen:
            continue
        seen.add(endpoint)
        selected.append(node)
    return selected

def main() -> int:
    require_binaries()
    random.seed(int(time.time() // 1800))
    previous = read_previous()
    deep_scan = os.environ.get("KALANI_DEEP_SCAN", "false").strip().lower() in {"1", "true", "yes"}
    if deep_scan or not previous:
        # Full source discovery is reserved for the four-hour deep scan.
        # If no previous Pool exists, automatically fall back to discovery.
        sources = load_sources()
        deep_scan = True
    else:
        # Fifteen-minute maintenance only re-tests the existing signed Pool.
        sources = []
    print("Discovery mode:", "deep-source-discovery" if deep_scan else "previous-pool-maintenance", flush=True)
    candidates = collect_candidates(sources, previous)
    print(
        f"Sources configured: {len(sources)}; previous pool: {len(previous)}; "
        f"candidates selected for full testing: {len(candidates)}; candidate cap: {MAX_CANDIDATES}"
    )
    if not candidates:
        raise RuntimeError("No eligible candidates were collected; refusing to report a successful Pool refresh")

    candidate_protocol_counts: dict[str, int] = defaultdict(int)
    for candidate in candidates:
        candidate_protocol_counts[protocol_for_candidate(candidate)] += 1
    print("Candidate protocol sample:", json.dumps(dict(sorted(candidate_protocol_counts.items())), sort_keys=True))

    with tempfile.TemporaryDirectory(prefix="kalani-upload-") as upload_dir:
        upload_payload = Path(upload_dir) / "upload.bin"
        upload_payload.write_bytes(os.urandom(UPLOAD_BYTES))
        passed: list[dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            futures = {
                executor.submit(test_candidate, index, candidate, upload_payload): candidate
                for index, candidate in enumerate(candidates)
            }
            for future in concurrent.futures.as_completed(futures):
                try:
                    result = future.result()
                except Exception as exc:
                    print(f"REJECT worker-exception-{type(exc).__name__}", flush=True)
                    result = None
                if result:
                    passed.append(result)
                    metrics = result["metrics"]
                    print(
                        f'PASS {result["country"]} {result["protocol"]} '
                        f'down={metrics["download_mbps"]}Mbps '
                        f'up={metrics["upload_mbps"]}Mbps '
                        f'ttfb={metrics["ttfb_ms"]}ms score={metrics["score"]}'
                    )

    selected = select_top(passed)
    print(f"Candidate run summary: candidates={len(candidates)} compatibility_and_geoip_passed={len(passed)} selected_for_pool={len(selected)} cap={MAX_CENTRAL_POOL_NODES}", flush=True)
    if not selected:
        raise RuntimeError(
            "No candidate passed sing-box and fail-closed GeoIP validation; "
            "the old Pool was left untouched and this Workflow must remain failed"
        )

    country_counts = {
        country: sum(1 for node in selected if node["country"] == country)
        for country in ALLOWED_COUNTRIES
    }
    missing_countries = [country for country, count in country_counts.items() if count < 1]
    if missing_countries:
        raise RuntimeError(
            "Pool refresh rejected: no freshly transfer-verified node for "
            + ", ".join(missing_countries)
            + "; previous Pool and signature remain unchanged"
        )

    payload = {
        "schema_version": 1,
        "generated_at": utc_now(),
        "engine": {"name": "sing-box", "version": "1.15.0-alpha.15"},
        "validation": {
            "probe_runtime": "GitHub-hosted ubuntu-24.04",
            "country_rule": "Only a quorum-verified proxy exit in US, DE, NL, GB, or FR is admitted; source hints are never country proof",
            "transfer_test": "Two complete 1 MiB HTTPS downloads and one complete 256 KiB HTTPS upload through each candidate proxy",
            "download_minimum_mbps": 0.524,
            "upload_minimum_mbps": 0.131,
            "target": "speed.cloudflare.com",
            "candidate_protocol_sample": dict(sorted(candidate_protocol_counts.items())),
            "collection_limits": {"max_candidates_per_run": MAX_CANDIDATES, "max_workers": MAX_WORKERS, "previous_pool_retest_limit": MAX_PREVIOUS_RETEST},
            "scan_mode": "deep-source-discovery" if deep_scan else "previous-pool-maintenance",
            "handset_ping_policy": {"acceptance": "0 < rtt_ms < 3000", "ranking": "ascending_live_rtt", "measurement": "per_device_on_each_manual_refresh"},
            "protocol_sampling_quotas": PROTOCOL_QUOTAS,
            "anytls_support": "experimental-unbox-parser; authenticated TLS required; certificate-verification bypass candidates excluded before sampling",
            "candidate_prefilter": "Explicit insecure/skip-verification URI flags are excluded before protocol quotas; per-candidate rejection logs include protocol and stage but never URI credentials",
        },
        "countries_allowed": ["US", "DE", "NL", "GB", "FR"],
        "max_per_country": 600,
        "refresh_interval_minutes": 15,
        "max_age_minutes": 90,
        "country_counts": country_counts,
        "nodes": selected,
    }

    temporary_output = OUTPUT_FILE.with_suffix(".json.tmp")
    temporary_output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary_output.replace(OUTPUT_FILE)
    print("Pool published locally:", len(selected), "verified nodes")
    for country, count in sorted(payload["country_counts"].items()):
        print(f" {country}: {count}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        # Do not print candidate URIs or outbound JSON: they contain credentials.
        print(f"Collector failed safely: {type(error).__name__}: {error}", file=sys.stderr)
        raise SystemExit(1)
