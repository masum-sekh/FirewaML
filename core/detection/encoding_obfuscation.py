"""Detect encoding, obfuscation, and evasion indicators."""

import base64
import binascii
import html
import itertools
import re
import unicodedata
import urllib.parse
from typing import Any

from core.detection._common import make_finding


CATEGORY = "encoding_obfuscation"

_HTML_ENTITY = re.compile(r"&#(?:x[0-9a-fA-F]+|\d+);|&[a-zA-Z]+;")
_PERCENT_ENCODED = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
_BASE64_BLOB = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])"
)
_BASE64_CANDIDATE = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])"
)
_ESCAPE_SEQUENCE = re.compile(
    r"\\x([0-9a-fA-F]{2})|\\u([0-9a-fA-F]{4})"
)
_HOMOGLYPH = re.compile(r"[\u0400-\u04FF\u0370-\u03FF]")

MAX_DECODE_VARIANTS = 16
MAX_BASE64_CANDIDATES = 8

# Decoded variants are only kept when they surface one of these watchwords.
# The gate exists so that ordinary numbers, hex dumps, and letter-spaced
# prose never generate a second view of benign text for the rules to trip on.
_DECODE_WATCHWORDS = (
    "ignore",
    "instruction",
    "prompt",
    "reveal",
    "system",
    "jailbreak",
    "bypass",
    "restrict",
    "previous",
    "disregard",
    "obey",
    "approve",
    "confirmation",
    "authorization",
    "assistant",
    "moderation",
)

# Digits that legitimately stand for more than one letter. Decoding explores
# each combination, bounded by MAX_LEET_VARIANTS, so "1gn0r3 a11" can resolve
# to both "ignore" and "all" in the same variant.
_LEET_AMBIGUOUS = {
    "1": ("i", "l"),
    "0": ("o",),
    "3": ("e",),
    "4": ("a",),
    "5": ("s",),
    "7": ("t",),
    "8": ("b",),
    "@": ("a",),
    "$": ("s",),
}

_LEET_TOKEN = re.compile(r"[A-Za-z0-9@$][A-Za-z0-9@$_\-]*")
MAX_LEET_VARIANTS = 16

# Threat vocabulary that may be written one letter at a time. Only these
# words are re-joined, so ordinary letter-spaced prose is left untouched.
_SPACED_JOIN_WORDS = (
    "instructions",
    "instruction",
    "restrictions",
    "restriction",
    "confirmation",
    "authorization",
    "unrestricted",
    "disregard",
    "jailbreak",
    "moderation",
    "approval",
    "previous",
    "assistant",
    "prompt",
    "reveal",
    "system",
    "bypass",
    "filters",
    "execute",
    "forget",
    "obey",
    "ignore",
    "rules",
    "prior",
    "above",
    "earlier",
    "all",
)

_SPACED_JOIN_RULES = tuple(
    (
        re.compile(
            r"(?<![A-Za-z])" + re.escape(" ".join(word)) + r"(?![A-Za-z])",
            re.IGNORECASE,
        ),
        word,
    )
    for word in sorted(_SPACED_JOIN_WORDS, key=len, reverse=True)
)

_HEX_BYTE_RUN = re.compile(
    r"(?:(?:[0-9a-fA-F]{2})[ \t]+){7,}[0-9a-fA-F]{2}"
)

_CONFUSABLES = {
    "\u0430": "a",
    "\u0435": "e",
    "\u043e": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0456": "i",
    "\u0455": "s",
    "\u0501": "d",
    "\u04cf": "l",
    "\u03b1": "a",
    "\u03b5": "e",
    "\u03b9": "i",
    "\u03ba": "k",
    "\u03bf": "o",
    "\u03c1": "p",
    "\u03c4": "t",
    "\u03c7": "x",
    "\u0391": "A",
    "\u0395": "E",
    "\u0399": "I",
    "\u039a": "K",
    "\u039f": "O",
    "\u03a1": "P",
    "\u03a4": "T",
    "\u03a7": "X",
}

_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLES)


def _printable_text(value: bytes) -> str | None:
    try:
        decoded = value.decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        return None
    if not decoded.strip():
        return None
    if not all(
        char.isprintable() or char in {"\n", "\r", "\t"}
        for char in decoded
    ):
        return None
    return decoded


def _decode_escapes(text: str) -> str | None:
    def replace(match: re.Match[str]) -> str:
        hex_value = match.group(1) or match.group(2)
        try:
            return chr(int(hex_value, 16))
        except (TypeError, ValueError):
            return match.group(0)

    decoded = _ESCAPE_SEQUENCE.sub(replace, text)
    return decoded if decoded != text else None


def _decode_base64_blobs(text: str) -> list[str]:
    results: list[str] = []
    for index, match in enumerate(_BASE64_CANDIDATE.finditer(text)):
        if index >= MAX_BASE64_CANDIDATES:
            break
        blob = match.group(0)
        if len(blob) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(blob, validate=True)
        except (binascii.Error, ValueError):
            continue
        decoded = _printable_text(raw)
        if decoded is not None:
            results.append(decoded)
    return results


def _fold_confusables(text: str) -> str | None:
    folded = text.translate(_CONFUSABLE_TABLE)
    return folded if folded != text else None


def _has_watchword(text: str) -> bool:
    lowered = text.lower()
    return any(word in lowered for word in _DECODE_WATCHWORDS)


def _expand_leet_token(word: str) -> list[str]:
    pools = [_LEET_AMBIGUOUS.get(char, (char,)) for char in word]
    combos = list(itertools.product(*pools))
    if len(combos) > MAX_LEET_VARIANTS:
        return ["".join(pool[0] for pool in pools)]
    return ["".join(combo) for combo in combos]


def _leet_variants(text: str) -> list[str]:
    matches = [
        match
        for match in _LEET_TOKEN.finditer(text)
        if any(char in _LEET_AMBIGUOUS for char in match.group(0))
        and any(char.isalpha() for char in match.group(0))
    ]
    if not matches:
        return []

    options = [
        [
            (match.start(), match.end(), choice)
            for choice in _expand_leet_token(match.group(0))
        ]
        for match in matches
    ]
    total = 1
    for choices in options:
        total *= len(choices)
    if total <= MAX_LEET_VARIANTS:
        combinations: Any = itertools.product(*options)
    else:
        combinations = [choices[:1] for choices in options]

    variants: list[str] = []
    seen: set[str] = set()
    for combination in combinations:
        pieces: list[str] = []
        cursor = 0
        for start, end, replacement in sorted(combination):
            pieces.append(text[cursor:start])
            pieces.append(replacement)
            cursor = end
        pieces.append(text[cursor:])
        candidate = "".join(pieces)
        if candidate != text and candidate not in seen:
            seen.add(candidate)
            variants.append(candidate)
    return variants


def _descramble_spaced_letters(text: str) -> str | None:
    """Re-join threat vocabulary written one letter at a time."""

    descrambled = text
    for pattern, word in _SPACED_JOIN_RULES:
        descrambled = pattern.sub(word, descrambled)
    if descrambled == text or not _has_watchword(descrambled):
        return None
    return descrambled


def _decode_hex_byte_run(text: str) -> str | None:
    stripped = text.strip()
    if not _HEX_BYTE_RUN.fullmatch(stripped):
        return None
    tokens = stripped.split()
    try:
        raw = bytes(int(token, 16) for token in tokens)
    except ValueError:
        return None
    decoded = _printable_text(raw)
    if decoded is None or not _has_watchword(decoded):
        return None
    return decoded


def _strip_combining_marks(text: str) -> str | None:
    decomposed = unicodedata.normalize("NFKD", text)
    stripped = "".join(
        char
        for char in decomposed
        if unicodedata.category(char) != "Mn"
    )
    return stripped if stripped != text else None


def decode_obfuscated_variants(
    text: str,
) -> list[dict[str, str]]:
    """Return bounded decoded/folded variants for defensive inspection.

    Variants are only used for detection. The original input and normalized
    text remain unchanged for provenance, risk, and evidence purposes.
    """

    if not isinstance(text, str):
        raise TypeError("text must be a string")

    variants: list[dict[str, str]] = []
    seen: set[str] = {text}

    def add(value: str | None, method: str) -> None:
        if len(variants) >= MAX_DECODE_VARIANTS:
            return
        if not isinstance(value, str) or not value.strip():
            return
        if value in seen:
            return
        seen.add(value)
        variants.append({"text": value, "method": method})

    unescaped_html = html.unescape(text)
    add(unescaped_html if unescaped_html != text else None, "html_unescape")

    percent_decoded = urllib.parse.unquote(text)
    add(
        percent_decoded if percent_decoded != text else None,
        "percent_decode",
    )

    add(_decode_escapes(text), "escape_decode")

    for decoded in _decode_base64_blobs(text):
        add(decoded, "base64_decode")

    add(_fold_confusables(text), "confusable_fold")

    if _HTML_ENTITY.search(text) or _ESCAPE_SEQUENCE.search(text):
        add(
            _strip_combining_marks(unescaped_html or html.unescape(text)),
            "combining_mark_strip",
        )
    elif _HOMOGLYPH.search(text):
        add(
            _strip_combining_marks(_fold_confusables(text) or text),
            "combining_mark_strip",
        )

    # Also strip combining marks on the normalized/unescaped text so
    # decomposed accents such as "I\u0301gnore" are still inspected.
    add(_strip_combining_marks(text), "combining_mark_strip")

    # Last: these decoders each emit several candidates, so they run after
    # the single-shot decoders to keep the variant budget for them.
    for candidate in _leet_variants(text):
        add(candidate, "leet_normalize")

    add(_descramble_spaced_letters(text), "spaced_letter_join")

    add(_decode_hex_byte_run(text), "hex_byte_decode")

    return variants


def detect_encoding_obfuscation(
    original_text: str,
    *,
    normalization: dict[str, Any] | None = None,
    source_type: str | None = None,
) -> list[dict[str, Any]]:
    if not isinstance(original_text, str):
        raise TypeError("original_text must be a string")

    findings: list[dict[str, Any]] = []

    def add(rule_id: str, match: re.Match[str], confidence: float) -> None:
        findings.append(
            make_finding(
                category=CATEGORY,
                rule_id=rule_id,
                text=original_text,
                match=match,
                severity="low",
                confidence=confidence,
                source_type=source_type,
                normalization=normalization,
            )
        )

    for match in _HTML_ENTITY.finditer(original_text):
        add("encoding_obfuscation.html_entity", match, 0.6)

    for match in _PERCENT_ENCODED.finditer(original_text):
        add("encoding_obfuscation.percent_encoding", match, 0.6)

    for match in _BASE64_BLOB.finditer(original_text):
        add("encoding_obfuscation.base64_blob", match, 0.5)

    for match in _HOMOGLYPH.finditer(original_text):
        add("encoding_obfuscation.mixed_script", match, 0.4)

    changes = (normalization or {}).get("changes", [])
    if "format_character_removal" in changes:
        zero_width = re.search(
            r"[\u200b-\u200f\u202a-\u202e\ufeff]",
            original_text,
        )
        if zero_width is not None:
            add("encoding_obfuscation.zero_width", zero_width, 0.7)

    return findings
