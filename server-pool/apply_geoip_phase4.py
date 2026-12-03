#!/usr/bin/env python3
"""Safely adapt the KalaniVPN3 server-pool collector to the IPinfo Lite GeoIP module. The patch is deliberately strict and idempotent. It validates the complete collector source with Python's AST before writing, writes atomically, and adds safe diagnostics for NameError during source-feed retrieval. It never logs feed URLs, subscription contents, credentials, or exception messages. """
from __future__ import annotations

import ast
import os
from pathlib import Path
import tempfile

ROOT = Path(__file__).resolve().parent
COLLECTOR = ROOT / "collect.py"

IMPORT_LINE = "from geoip_ipinfo import verify_exit_country as verify_exit_country_ipinfo"
WRAPPER_MARKER = "return verify_exit_country_ipinfo(proxy, temp_dir, curl_to_file)"
SOURCE_DIAGNOSTIC_MARKER = "NameError missing_name="

OLD_GEO_URLS = (
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://get.geojs.io/v1/ip/geo.json",
    "https://ipapi.co/json/",
)
NEW_GEO_URLS = (
    "https://www.cloudflare.com/cdn-cgi/trace",
    "https://get.geojs.io/v1/ip/geo.json",
)
OLD_GEO_COMMENTS = (
    "# The third independent provider is queried only when the first two fail or disagree.",
    "# This preserves the fast path while allowing a 2-of-3 country consensus.",
)

# Keep this as a genuinely multi-line Python string. Do not fold these lines:
# the collector receives this exact block as executable source code.
NEW_GEO_BLOCK = (
    "# Country verification uses two candidate-routed witnesses.\n"
    "# IPinfo Lite is queried directly from the runner only when one witness fails or they disagree.\n"
    "GEO_URLS = (\n"
    ' "https://www.cloudflare.com/cdn-cgi/trace",\n'
    ' "https://get.geojs.io/v1/ip/geo.json",\n'
    ")\n"
)

OLD_COUNTRY_RULE = (
    '"country_rule": "At least two independent GeoIP providers must agree; '
    'a third provider is queried only if the first two fail or disagree",'
)
NEW_COUNTRY_METADATA_LINES = (
    '"country_rule": "Only a quorum-verified proxy exit in US, DE, NL, GB, or FR is admitted; source hints are never country proof",',
    '"geoip_live_providers": ["Cloudflare Trace", "GeoJS"],',
    '"geoip_fallback_provider": {',
    '"name": "IPinfo Lite",',
    '"endpoint": "https://api.ipinfo.io/lite/{ip}",',
    '"authentication": "Authorization: Bearer",',
    '"token_source": "GitHub Actions secret IPINFO_TOKEN",',
    '"connection": "Direct HTTPS from GitHub runner, not through candidate proxy",',
    '"attribution": "IP geolocation by IPinfo — https://ipinfo.io (CC BY-SA 4.0)"',
    '},',
)

OLD_SOURCE_FETCH_LOG = (
    'print(f"Source fetch failed ({urllib.parse.urlsplit(url).netloc}): {type(exc).__name__}")'
)


def replace_exactly_once(source: str, old: str, new: str, label: str) -> str:
    count = source.count(old)
    if count != 1:
        raise RuntimeError(f"Refusing patch: {label} expected exactly once, found {count}")
    return source.replace(old, new, 1)


def _target_names(node: ast.AST) -> set[str]:
    if isinstance(node, ast.Assign):
        names: set[str] = set()
        for target in node.targets:
            if isinstance(target, ast.Name):
                names.add(target.id)
        return names
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        return {node.target.id}
    return set()


def replace_geo_urls_assignment(source: str) -> str:
    """Replace the module-level GEO_URLS literal after validating its old value."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        raise RuntimeError(
            f"Refusing patch: collector does not parse before editing: {exc}"
        ) from exc

    matches = [node for node in tree.body if "GEO_URLS" in _target_names(node)]
    if len(matches) != 1:
        raise RuntimeError(
            "Refusing patch: expected one module-level GEO_URLS assignment, "
            f"found {len(matches)}"
        )

    node = matches[0]
    try:
        current_urls = ast.literal_eval(node.value)  # type: ignore[attr-defined]
    except (ValueError, TypeError) as exc:
        raise RuntimeError("Refusing patch: GEO_URLS is not a literal value") from exc

    if current_urls == NEW_GEO_URLS:
        return source
    if current_urls != OLD_GEO_URLS:
        raise RuntimeError(
            "Refusing patch: GEO_URLS contents differ from the known three-provider collector"
        )

    lines = source.splitlines(keepends=True)
    start = node.lineno - 1
    end = node.end_lineno

    if (
        start >= 2
        and tuple(line.strip() for line in lines[start - 2 : start]) == OLD_GEO_COMMENTS
    ):
        start -= 2

    lines[start:end] = NEW_GEO_BLOCK.splitlines(keepends=True)
    updated = "".join(lines)
    if "https://ipapi.co/json/" in updated:
        raise RuntimeError(
            "Refusing patch: obsolete ipapi.co endpoint remains after GEO_URLS update"
        )
    return updated


def replace_country_rule_metadata(source: str) -> str:
    """Replace the old metadata line and preserve the collector's indentation."""
    lines = source.splitlines(keepends=True)
    HANDSET_HINT_COUNTRY_RULE = (
        '\"country_rule\": \"No country admission filter; source hints are metadata only\",'
    )
    matches = [
        index for index, line in enumerate(lines)
        if line.strip() in {
            OLD_COUNTRY_RULE,
            HANDSET_HINT_COUNTRY_RULE,
            NEW_COUNTRY_METADATA_LINES[0],
        }
    ]
    if len(matches) != 1:
        raise RuntimeError(
            "Refusing patch: Pool GeoIP validation metadata expected exactly once, "
            f"found {len(matches)}"
        )

    index = matches[0]
    old_line = lines[index]
    indent = old_line[: len(old_line) - len(old_line.lstrip())]
    nested_indent = indent + " "
    rendered = [
        indent + NEW_COUNTRY_METADATA_LINES[0],
        indent + NEW_COUNTRY_METADATA_LINES[1],
        indent + NEW_COUNTRY_METADATA_LINES[2],
        nested_indent + NEW_COUNTRY_METADATA_LINES[3],
        nested_indent + NEW_COUNTRY_METADATA_LINES[4],
        nested_indent + NEW_COUNTRY_METADATA_LINES[5],
        nested_indent + NEW_COUNTRY_METADATA_LINES[6],
        nested_indent + NEW_COUNTRY_METADATA_LINES[7],
        nested_indent + NEW_COUNTRY_METADATA_LINES[8],
        indent + NEW_COUNTRY_METADATA_LINES[9],
    ]
    newline = "\n" if old_line.endswith("\n") else ""
    lines[index : index + 1] = ["\n".join(rendered) + newline]
    return "".join(lines)

def replace_source_fetch_diagnostic(source: str) -> str:
    """Replace the one expected fetch-error line with correctly indented code."""
    if SOURCE_DIAGNOSTIC_MARKER in source:
        return source

    lines = source.splitlines(keepends=True)
    matches = [
        index
        for index, line in enumerate(lines)
        if line.strip() == OLD_SOURCE_FETCH_LOG
    ]
    if len(matches) != 1:
        raise RuntimeError(
            "Refusing patch: safe source-fetch NameError diagnostic expected exactly once, "
            f"found {len(matches)}"
        )

    index = matches[0]
    original_line = lines[index]
    indent = original_line[: len(original_line) - len(original_line.lstrip())]
    if not indent:
        raise RuntimeError("Refusing patch: source-fetch log line has no block indentation")

    replacement = (
        f"{indent}host = urllib.parse.urlsplit(url).netloc\n"
        f"{indent}if isinstance(exc, NameError):\n"
        f'{indent} missing_name = getattr(exc, "name", None) or "unknown"\n'
        f"{indent} # Log only the unresolved identifier; never expose the feed URL or body.\n"
        f"{indent} print(f\"Source fetch failed ({{host}}): NameError missing_name={{missing_name}}\", flush=True)\n"
        f"{indent}else:\n"
        f"{indent} print(f\"Source fetch failed ({{host}}): {{type(exc).__name__}}\", flush=True)\n"
    )
    lines[index : index + 1] = [replacement]
    return "".join(lines)


def atomic_write(path: Path, content: str) -> None:
    fd, temporary_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
    except Exception:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise


def main() -> int:
    if not COLLECTOR.is_file():
        raise FileNotFoundError("server-pool/collect.py not found")

    original = COLLECTOR.read_text(encoding="utf-8")
    try:
        ast.parse(original, filename=str(COLLECTOR))
    except SyntaxError as exc:
        raise RuntimeError(f"Refusing patch: original collector has invalid syntax: {exc}") from exc

    # Handset-ping admission mode: GeoIP is metadata only and must never gate a node.
    handset_only_rule = (
        '\"country_rule\": \"No country admission filter; source hints are metadata only\",'
    )
    if handset_only_rule in original and "GEOIP_METADATA_ONLY:" not in original:
        source = replace_source_fetch_diagnostic(original)
        try:
            handset_tree = ast.parse(source, filename=str(COLLECTOR))
        except SyntaxError as exc:
            raise RuntimeError(
                f"Refusing handset-mode adapter: collector syntax invalid: {exc}"
            ) from exc

        assignments = {}
        for node in handset_tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        try:
                            assignments[target.id] = ast.literal_eval(node.value)
                        except Exception:
                            pass

        expected_values = {
            "ALLOWED_COUNTRIES": (),
            "MAX_PER_COUNTRY": 100_000,
            "MIN_DOWNLOAD_BPS": 0,
            "MIN_UPLOAD_BPS": 0,
        }
        for name, expected in expected_values.items():
            if assignments.get(name) != expected:
                raise RuntimeError(
                    f"Refusing handset-mode adapter: {name} does not match {expected!r}"
                )

        candidate_functions = [
            node for node in handset_tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "test_candidate"
        ]
        if len(candidate_functions) != 1:
            raise RuntimeError(
                "Refusing handset-mode adapter: expected exactly one test_candidate function"
            )

        called = set()
        for node in ast.walk(candidate_functions[0]):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called.add(node.func.attr)

        forbidden_gates = {"test_download", "test_upload"}
        active_gates = sorted(called & forbidden_gates)
        if active_gates:
            raise RuntimeError(
                "Refusing handset-mode adapter: performance/GeoIP admission calls remain: "
                + ", ".join(active_gates)
            )

        selectors = [
            node for node in handset_tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "select_top"
        ]
        if len(selectors) != 1:
            raise RuntimeError(
                "Refusing handset-mode adapter: expected exactly one select_top function"
            )
        selector_names = {
            node.id for node in ast.walk(selectors[0]) if isinstance(node, ast.Name)
        }
        if selector_names & {"ALLOWED_COUNTRIES", "MAX_PER_COUNTRY"}:
            raise RuntimeError(
                "Refusing handset-mode adapter: select_top still applies a country quota"
            )

        if source == original:
            print("Handset-ping-only collector verified; GeoIP admission adapter skipped; no change needed.")
        else:
            atomic_write(COLLECTOR, source)
            print("Handset-ping-only collector verified; GeoIP admission adapter skipped; safe source diagnostic applied.")
        return 0

    source = original
    phase4_present = (
        IMPORT_LINE in source
        and WRAPPER_MARKER in source
        and '"name": "IPinfo Lite"' in source
        and "ipapi.co/json" not in source
    )

    if not phase4_present:
        if IMPORT_LINE in source or WRAPPER_MARKER in source:
            raise RuntimeError(
                "Refusing patch: collector appears partially patched; inspect it manually"
            )

        source = replace_exactly_once(
            source,
            "from typing import Any\n",
            "from typing import Any\n" + IMPORT_LINE + "\n",
            "collector import insertion point",
        )
        source = replace_geo_urls_assignment(source)

        function_start = source.find("def _query_geo_provider(")
        if function_start < 0 or source.find("def _query_geo_provider(", function_start + 1) >= 0:
            raise RuntimeError(
                "Refusing patch: expected exactly one old _query_geo_provider function"
            )
        function_end = source.find("\ndef curl_metrics(", function_start)
        if function_end < 0:
            raise RuntimeError("Refusing patch: end of old GeoIP function block was not found")

        old_function_block = source[function_start:function_end]
        if "def verify_exit_country(" not in old_function_block:
            raise RuntimeError(
                "Refusing patch: old verify_exit_country function was not found in expected block"
            )

        replacement_wrapper = (
            "def verify_exit_country(\n"
            " proxy: str, temp_dir: Path\n"
            ") -> tuple[str | None, str | None, str | None]:\n"
            " return verify_exit_country_ipinfo(proxy, temp_dir, curl_to_file)\n"
        )
        source = source[:function_start] + replacement_wrapper + source[function_end:]
        source = replace_country_rule_metadata(source)

    source = replace_source_fetch_diagnostic(source)

    required_markers = (
        IMPORT_LINE,
        WRAPPER_MARKER,
        '"https://www.cloudflare.com/cdn-cgi/trace"',
        '"https://get.geojs.io/v1/ip/geo.json"',
        '"name": "IPinfo Lite"',
        '"token_source": "GitHub Actions secret IPINFO_TOKEN"',
        SOURCE_DIAGNOSTIC_MARKER,
    )
    for marker in required_markers:
        if marker not in source:
            raise RuntimeError(
                f"Refusing patch: post-patch validation failed for {marker!r}"
            )

    if "ipapi.co/json" in source:
        raise RuntimeError("Refusing patch: obsolete ipapi.co endpoint remains")

    try:
        final_tree = ast.parse(source, filename=str(COLLECTOR))
    except SyntaxError as exc:
        raise RuntimeError(f"Refusing patch: generated collector is invalid Python: {exc}") from exc

    # Verify the resulting GEO_URLS value, not merely the presence of text.
    final_geo = [
        node for node in final_tree.body if "GEO_URLS" in _target_names(node)
    ]
    if len(final_geo) != 1 or ast.literal_eval(final_geo[0].value) != NEW_GEO_URLS:  # type: ignore[attr-defined]
        raise RuntimeError("Refusing patch: final GEO_URLS assignment failed semantic validation")

    if source == original:
        print("GeoIP Phase 4 patch and safe source diagnostics already applied; no change needed.")
    else:
        atomic_write(COLLECTOR, source)
        print("GeoIP Phase 4 patch and safe source diagnostics applied to server-pool/collect.py")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"GeoIP patch failed safely: {type(error).__name__}: {error}")
        raise SystemExit(1)
