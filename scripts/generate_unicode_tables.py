#!/usr/bin/env python3
"""Generate compact pure-stdlib Unicode 18.0.0 & UTS #39 lookup tables.

Fetches official Unicode Consortium source files (or reads from --cache-dir) and
emits ``src/layer0_boundary/_unicode_tables.py`` with deterministic sorted output
and upstream SHA-256 provenance.
"""

from __future__ import annotations

import argparse
import hashlib
import urllib.request
from pathlib import Path
from typing import Dict, List, Tuple

DERIVED_URL = "https://www.unicode.org/Public/18.0.0/ucd/DerivedCoreProperties.txt"
CONFUSABLES_URL = "https://www.unicode.org/Public/18.0.0/security/confusables.txt"
CONFUSABLES_FALLBACK_URL = "https://www.unicode.org/Public/security/latest/confusables.txt"

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT_PATH = REPO_ROOT / "src" / "layer0_boundary" / "_unicode_tables.py"


def _fetch(url: str, cache_file: Path) -> bytes:
    if cache_file.exists():
        return cache_file.read_bytes()
    req = urllib.request.Request(url, headers={"User-Agent": "layer0-boundary-ucd-gen/0.2"})
    with urllib.request.urlopen(req, timeout=25) as resp:
        data = resp.read()
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    cache_file.write_bytes(data)
    return data


def _extract_version_header(text: str) -> str:
    for line in text.splitlines()[:10]:
        s = line.strip()
        if s.startswith("#") and ("DerivedCoreProperties" in s or "confusables" in s or "Version:" in s):
            return s.lstrip("#").strip()
    return "unknown"


def _extract_header_field(text: str, prefix: str) -> str:
    for line in text.splitlines()[:12]:
        s = line.strip()
        if s.startswith("#"):
            body = s.lstrip("#").strip()
            if body.startswith(prefix):
                return body
    return "unknown"


def parse_default_ignorable(text: str) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ";" not in line:
            continue
        code_part, prop = [p.strip() for p in line.split(";", 1)]
        if prop != "Default_Ignorable_Code_Point":
            continue
        if ".." in code_part:
            lo_s, hi_s = code_part.split("..", 1)
            lo, hi = int(lo_s, 16), int(hi_s, 16)
        else:
            lo = hi = int(code_part, 16)
        ranges.append((lo, hi))
    ranges.sort()
    merged: List[Tuple[int, int]] = []
    for lo, hi in ranges:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def parse_confusables(text: str) -> Dict[str, str]:
    """Parse UTS #39 confusables.txt single-codepoint MA mappings into str -> str."""
    mapping: Dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = [p.strip() for p in line.split(";")]
        if len(parts) < 3:
            continue
        src_hex, dst_hexes, kind = parts[0], parts[1], parts[2]
        if kind != "MA":
            continue
        src_cp = int(src_hex, 16)
        dst_cps = [int(h, 16) for h in dst_hexes.split() if h]
        if 0xD800 <= src_cp <= 0xDFFF or any(0xD800 <= c <= 0xDFFF for c in dst_cps):
            continue
        src_ch = chr(src_cp)
        dst_str = "".join(chr(c) for c in dst_cps)
        if src_ch != dst_str:
            mapping[src_ch] = dst_str
    return mapping


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache-dir", type=Path, default=Path(r"C:\tmp\unicode_18_cache"))
    args = ap.parse_args()

    derived_bytes = _fetch(DERIVED_URL, args.cache_dir / "DerivedCoreProperties-18.0.0.txt")
    try:
        conf_bytes = _fetch(CONFUSABLES_URL, args.cache_dir / "confusables-18.0.0.txt")
        conf_url_used = CONFUSABLES_URL
    except Exception:
        conf_bytes = _fetch(CONFUSABLES_FALLBACK_URL, args.cache_dir / "confusables-latest.txt")
        conf_url_used = CONFUSABLES_FALLBACK_URL

    derived_text = derived_bytes.decode("utf-8")
    conf_text = conf_bytes.decode("utf-8-sig")

    derived_sha = hashlib.sha256(derived_bytes).hexdigest()
    conf_sha = hashlib.sha256(conf_bytes).hexdigest()
    derived_hdr = _extract_version_header(derived_text)
    derived_date = _extract_header_field(derived_text, "Date:")
    conf_hdr = _extract_version_header(conf_text)
    conf_date = _extract_header_field(conf_text, "Date:")
    conf_version = _extract_header_field(conf_text, "Version:")

    ignorable_ranges = parse_default_ignorable(derived_text)
    confusables = parse_confusables(conf_text)
    entries = sorted(confusables.items(), key=lambda kv: ord(kv[0]))
    packed_rows = [f"{ord(k):X}:{','.join(f'{ord(c):X}' for c in v)}" for k, v in entries]

    lines: List[str] = [
        '"""Vendored Unicode 18.0.0 Default_Ignorable_Code_Point & UTS #39 confusables tables.',
        "",
        "Generated deterministically by scripts/generate_unicode_tables.py.",
        "Zero runtime dependencies; pure Python stdlib data module.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from bisect import bisect_right",
        "from typing import Dict, Tuple",
        "",
        'UNICODE_VERSION = "18.0.0"',
        f"DERIVED_CORE_URL = {DERIVED_URL!r}",
        f"DERIVED_CORE_HEADER = {derived_hdr!r}",
        f"DERIVED_CORE_DATE = {derived_date!r}",
        f"DERIVED_CORE_SHA256 = {derived_sha!r}",
        f"CONFUSABLES_URL = {conf_url_used!r}",
        f"CONFUSABLES_HEADER = {conf_hdr!r}",
        f"CONFUSABLES_DATE = {conf_date!r}",
        f"CONFUSABLES_VERSION = {conf_version!r}",
        f"CONFUSABLES_SHA256 = {conf_sha!r}",
        "",
        "DEFAULT_IGNORABLE_RANGES: Tuple[Tuple[int, int], ...] = (",
    ]
    for lo, hi in ignorable_ranges:
        lines.append(f"    (0x{lo:04X}, 0x{hi:04X}),")
    lines.extend([
        ")",
        "_IGNORABLE_STARTS: Tuple[int, ...] = tuple(lo for lo, _ in DEFAULT_IGNORABLE_RANGES)",
        "",
        "",
        "def is_default_ignorable(cp: int) -> bool:",
        '    """Return True if ``cp`` has Unicode 18.0.0 Default_Ignorable_Code_Point."""',
        "    idx = bisect_right(_IGNORABLE_STARTS, cp) - 1",
        "    return idx >= 0 and DEFAULT_IGNORABLE_RANGES[idx][0] <= cp <= DEFAULT_IGNORABLE_RANGES[idx][1]",
        "",
        "",
        "# Compact UTS #39 MA confusables table (single-codepoint -> prototype string).",
        "_CONFUSABLES_PACKED = (",
    ])
    chunk_size = 16
    for i in range(0, len(packed_rows), chunk_size):
        chunk = ";".join(packed_rows[i : i + chunk_size])
        sep = ";" if i + chunk_size < len(packed_rows) else ""
        lines.append(f'    "{chunk}{sep}"')
    lines.extend([
        ")",
        "",
        "",
        "def _unpack_confusables() -> Dict[str, str]:",
        "    out: Dict[str, str] = {}",
        '    for item in _CONFUSABLES_PACKED.split(";"):',
        "        if not item:",
        "            continue",
        '        src_s, dst_s = item.split(":", 1)',
        '        out[chr(int(src_s, 16))] = "".join(chr(int(x, 16)) for x in dst_s.split(","))',
        "    return out",
        "",
        "",
        "CONFUSABLES_MA: Dict[str, str] = _unpack_confusables()",
        "",
    ])

    OUT_PATH.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(
        f"GENERATED {OUT_PATH} bytes={OUT_PATH.stat().st_size} "
        f"ignorable_ranges={len(ignorable_ranges)} confusables={len(entries)} "
        f"derived_hdr='{derived_hdr}' conf_hdr='{conf_hdr}' url='{conf_url_used}'"
    )


if __name__ == "__main__":
    main()
