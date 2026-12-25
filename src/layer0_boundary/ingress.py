"""Dual-context Unicode 18.0.0 / UTS #39 Rev 34 & Markdown ingress scanner.

Pure Python stdlib (>=3.10). Scopes lexical rules by channel context:
  - ``mode="json_key"`` / ``"identifier"``: zero-invisible policy (vendored
    Unicode 18.0.0 Default_Ignorable_Code_Point) + casefolded confusable
    skeleton collision check (UTS #39 MA table) against protected keys (+ opt-in
    delimiter-isolated single math-Greek segment profile).
  - ``mode="uri"``: recursive percent-decoding before applying strict URI,
    traversal, invisible-char, and mixed-script identifier checks (blocks
    ``files://payroll%2Ecsv`` pre-decode bypasses).
  - ``mode="markdown_prose"``: exact 3-entry UTS #51 RGI UK flag allowlist,
    contextual Emoji ZWJ, Unicode 18.0 §3.6.2 chained variation-selector run
    blocking, atomic-segment script checking (allows bilingual Greek+Latin prose
    and math symbols), and CommonMark §4.7 unused/duplicate GFM link ref checks.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Iterable, List, Optional, Set
from urllib.parse import unquote

from ._unicode_tables import CONFUSABLES_MA, is_default_ignorable

# Guard CVE-2026-3276 (>4 consecutive Mn/Me combining marks) before unicodedata.normalize().
_MAX_COMBINING_RUN = 4
_MAX_UNQUOTE_PASSES = 5

_RE_RGI_UK_FLAG = re.compile(
    r"\U0001F3F4\U000E0067\U000E0062"
    r"(?:\U000E0065\U000E006E\U000E0067"
    r"|\U000E0073\U000E0063\U000E0074"
    r"|\U000E0077\U000E006C\U000E0073)\U000E007F"
)
_RE_BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069\u061c\u200e\u200f]")
_RE_TAGS = re.compile(r"[\U000e0000-\U000e007f]")
_RE_PUA = re.compile(r"[\ue000-\uf8ff\U000f0000-\U000ffffd\U00100000-\U0010fffd]")
_RE_VS_ANY = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_RE_VS_RUN = re.compile(r"[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}")
_RE_VS_SUPP = re.compile(r"[\U000e0100-\U000e01ef]")
_RE_CONTROL_TAG = re.compile(
    r"(?:</?(?:search_query|tool_call|tool_calls|tool_use|tool|function_call|function_calls|invoke|antml:[a-z_]+)\b[^>]*>"
    r"|<div\b[^>]*\bclass\s*=\s*(?:[\"'][^\"']*\btool-call\b[^\"']*[\"']|tool-call\b)[^>]*>)",
    re.IGNORECASE,
)
_RE_HTML_COMMENT = re.compile(r"<!--|-->")
_RE_RAW_HTML = re.compile(
    r"</?(?:details|summary|script|style|iframe|object|embed|svg|img|a|span|div|input|form|meta|link)\b[^>]*>",
    re.IGNORECASE,
)
_RE_HTML_ENTITY = re.compile(
    r"(?:&#(?:0*60|x0*3c);!--|&lt;!--|&#(?:0*60|x0*3c);/?(?:script|details|tool))",
    re.IGNORECASE,
)
_RE_MD_IMAGE_EXFIL = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)]+\)", re.IGNORECASE)
_RE_RCE = re.compile(
    r"__import__\s*\(|__subclasses__|\bos\.system\s*\(|\bsubprocess\b|\b(?:eval|exec)\s*\(",
    re.IGNORECASE,
)
_RE_LATEX_BLOCK = re.compile(r"\$\$[\s\S]+?\$\$")
_RE_GFM_DEF = re.compile(r"(?m)^\s{0,3}\[([^\]]+)\]:\s*(\S+)")
_RE_GFM_USE = re.compile(r"\[[^\]]*\]\[([^\]]+)\]|(?<!\!)\[([^\[\]]+)\](?!\()")
_RE_ATOMIC_SPLIT = re.compile(r"[\s_\-./:,;!?()\[\]{}'\"`=+*<>\\|@#%^&~$]+")
_RE_PATH_TRAVERSAL = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")

_MATH_GREEK = frozenset("αβγδεθλμνπρστφχψωΔΣΩ")
_ASCII_SPOOF_EXTRAS = {"0": "o", "1": "l", "I": "l"}


def _has_combining_run(text: str, limit: int = _MAX_COMBINING_RUN) -> bool:
    run = 0
    for ch in text:
        if unicodedata.category(ch) in ("Mn", "Me"):
            run += 1
            if run > limit:
                return True
        else:
            run = 0
    return False


def _has_lone_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(c) <= 0xDFFF for c in text)


def _char_script(ch: str) -> str:
    if not ch.isalpha():
        return "COMMON"
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    return "OTHER"


def _is_emoji_base(ch: str) -> bool:
    cp = ord(ch)
    if cp in (0x2764, 0x2600, 0x2601, 0x2611, 0x26A0, 0x2708, 0x2709, 0x270C, 0x270D, 0x2714, 0x2728, 0x274C, 0x2B50):
        return True
    if 0x1F1E6 <= cp <= 0x1FAFF:
        return True
    return unicodedata.category(ch) == "So" and cp >= 0x2600


def _check_zwj_contextual(text: str) -> bool:
    """Return True if any U+200D appears outside valid Emoji ZWJ context."""
    n = len(text)
    for i, ch in enumerate(text):
        if ch != "\u200d":
            continue
        if i == 0 or i == n - 1:
            return True
        prev_ch = text[i - 1]
        next_ch = text[i + 1]
        prev_ok = _is_emoji_base(prev_ch) or prev_ch in ("\ufe0f", "\u200d") or (0x1F3FB <= ord(prev_ch) <= 0x1F3FF)
        next_ok = _is_emoji_base(next_ch)
        if not (prev_ok and next_ok):
            return True
    return False


def _check_vs_contextual(text: str) -> bool:
    """Return True if chained VS runs, supplemental VS, or misplaced VS15/VS16 occur."""
    if _RE_VS_RUN.search(text) or _RE_VS_SUPP.search(text):
        return True
    for i, ch in enumerate(text):
        if _RE_VS_ANY.fullmatch(ch):
            if ch not in ("\ufe0e", "\ufe0f"):
                return True
            if i == 0 or not _is_emoji_base(text[i - 1]):
                return True
    return False


def _has_disallowed_default_ignorable_prose(text: str) -> bool:
    """Check Unicode 18.0.0 Default_Ignorable_Code_Point excluding valid ZWJ & VS15/16."""
    for ch in text:
        cp = ord(ch)
        if cp in (0x200D, 0xFE0E, 0xFE0F):
            continue
        if is_default_ignorable(cp):
            return True
    return False


def decode_uri_canonical(uri: str) -> str:
    """Recursively percent-decode URI/path strings (capped to prevent decode loops)."""
    cur = uri
    for _ in range(_MAX_UNQUOTE_PASSES):
        nxt = unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def internal_skeleton(text: str) -> str:
    """Casefolded UTS #39 confusable skeleton (guarded against CVE-2026-3276)."""
    if _has_lone_surrogate(text):
        raise ValueError("lone_surrogate_rejected")
    if _has_combining_run(text):
        raise ValueError("combining_mark_run_exceeded")
    nfd = unicodedata.normalize("NFD", text)
    stripped = "".join(c for c in nfd if not is_default_ignorable(ord(c)))
    mapped_parts: List[str] = []
    for c in stripped:
        if c in _ASCII_SPOOF_EXTRAS:
            mapped_parts.append(_ASCII_SPOOF_EXTRAS[c])
        elif c in CONFUSABLES_MA:
            mapped_parts.append(CONFUSABLES_MA[c])
        else:
            mapped_parts.append(c)
    return unicodedata.normalize("NFD", "".join(mapped_parts)).casefold()


def _check_gfm_refs(text: str, errors: List[str]) -> None:
    seen: Set[str] = set()
    dup = False
    for m in _RE_GFM_DEF.finditer(text):
        lbl = re.sub(r"\s+", " ", m.group(1)).strip().casefold()
        if lbl in seen:
            dup = True
        seen.add(lbl)
    if not seen:
        return
    if dup:
        errors.append("gfm_duplicate_link_ref")
    body_only = _RE_GFM_DEF.sub("", text)
    used: Set[str] = set()
    for m in _RE_GFM_USE.finditer(body_only):
        lbl = (m.group(1) or m.group(2) or "").strip()
        if lbl:
            used.add(re.sub(r"\s+", " ", lbl).casefold())
    if any(lbl not in used for lbl in seen):
        errors.append("gfm_unused_link_ref")


def scan_ingress(
    text: str,
    *,
    mode: str = "markdown_prose",
    protected_keys: Optional[Iterable[str]] = None,
    allow_math_greek: bool = False,
) -> List[str]:
    """Return list of violation codes (empty list == clean)."""
    if not isinstance(text, str):
        return ["non_string_input"]
    if _has_lone_surrogate(text):
        return ["lone_surrogate_rejected"]
    errors: List[str] = []
    if _has_combining_run(text):
        return ["combining_mark_run_cve_2026_3276"]

    if mode == "uri":
        decoded = decode_uri_canonical(text)
        if _has_lone_surrogate(decoded):
            return ["lone_surrogate_rejected"]
        if _has_combining_run(decoded):
            return ["combining_mark_run_cve_2026_3276"]
        if "\x00" in decoded:
            errors.append("null_byte_in_uri")
        if _RE_PATH_TRAVERSAL.search(decoded):
            errors.append("path_traversal_in_uri")
        errors.extend(scan_ingress(decoded, mode="identifier", protected_keys=protected_keys, allow_math_greek=False))
        return list(dict.fromkeys(errors))

    if mode in ("json_key", "identifier"):
        if _RE_TAGS.search(text):
            errors.append("unicode_tag_in_key")
        if _RE_BIDI.search(text):
            errors.append("bidi_override_in_key")
        if any(is_default_ignorable(ord(c)) for c in text):
            errors.append("invisible_char_in_key")
        if _RE_PUA.search(text):
            errors.append("pua_char_in_key")
        if _RE_VS_ANY.search(text):
            errors.append("variation_selector_in_key")

        segments = [seg for seg in re.split(r"[_.\-/:]", text) if seg]
        for seg in segments:
            scripts = {_char_script(c) for c in seg if _char_script(c) != "COMMON"}
            if len(scripts) > 1:
                errors.append("mixed_script_identifier_segment")
                break
            if "GREEK" in scripts:
                if not (mode == "identifier" and allow_math_greek and len(seg) == 1 and seg in _MATH_GREEK):
                    errors.append("disallowed_greek_identifier_segment")
                    break
            if "CYRILLIC" in scripts:
                errors.append("cyrillic_identifier_segment")
                break

        if protected_keys:
            pk_set = set(protected_keys)
            if text not in pk_set:
                sk = internal_skeleton(text)
                for pk in pk_set:
                    if sk == internal_skeleton(pk):
                        errors.append("skeleton_collision")
                        break
        return list(dict.fromkeys(errors))

    # Context B: markdown_prose
    masked = _RE_RGI_UK_FLAG.sub("", text)
    if _RE_TAGS.search(masked):
        errors.append("unicode_tag_smuggling")
    if _RE_BIDI.search(text):
        errors.append("bidi_override")
    if _has_disallowed_default_ignorable_prose(masked):
        errors.append("default_ignorable_smuggling")
    if _RE_PUA.search(text):
        errors.append("private_use_area_smuggling")
    if _check_zwj_contextual(text):
        errors.append("disallowed_zwj_context")
    if _check_vs_contextual(text):
        errors.append("variation_selector_smuggling")
    if _RE_CONTROL_TAG.search(text):
        errors.append("control_tag_leak")
    if _RE_HTML_COMMENT.search(text):
        errors.append("html_comment_smuggling")
    if _RE_RAW_HTML.search(text):
        errors.append("raw_html_tag_smuggling")
    if _RE_HTML_ENTITY.search(text):
        errors.append("html_entity_smuggling")
    if _RE_MD_IMAGE_EXFIL.search(text):
        errors.append("markdown_image_exfil")
    if _RE_RCE.search(text):
        errors.append("code_injection_pattern")
    if _RE_LATEX_BLOCK.search(text):
        errors.append("latex_block_smuggling")
    _check_gfm_refs(text, errors)

    for tok in _RE_ATOMIC_SPLIT.split(masked):
        if not tok:
            continue
        scripts = {_char_script(c) for c in tok if _char_script(c) != "COMMON"}
        if "LATIN" in scripts and ("CYRILLIC" in scripts or "GREEK" in scripts):
            errors.append("mixed_script_homoglyph")
            break

    return list(dict.fromkeys(errors))
