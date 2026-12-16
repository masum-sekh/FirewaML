
import unicodedata
from typing import Any


def normalize_text(text: str) -> dict[str, Any]:
    """
    Normalize text before security inspection.

    Preserves the original input and returns normalized text
    along with information about transformations.
    """

    if not isinstance(text, str):
        raise TypeError("Input must be a string")

    normalized = text
    changes = []

    # 1. Normalize Unicode representations.
    unicode_normalized = unicodedata.normalize("NFKC", normalized)

    if unicode_normalized != normalized:
        changes.append("unicode_normalization")

    normalized = unicode_normalized

    # 2. Normalize line endings.
    line_normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")

    if line_normalized != normalized:
        changes.append("line_ending_normalization")

    normalized = line_normalized

    # 3. Remove invisible Unicode formatting characters.
    cleaned = "".join(
        char for char in normalized
        if unicodedata.category(char) != "Cf"
    )

    if cleaned != normalized:
        changes.append("format_character_removal")

    normalized = cleaned

    # 4. Normalize horizontal whitespace.
    lines = [
        " ".join(line.split())
        for line in normalized.split("\n")
    ]

    whitespace_normalized = "\n".join(lines)

    if whitespace_normalized != normalized:
        changes.append("whitespace_normalization")

    normalized = whitespace_normalized

    return {
        "original_text": text,
        "normalized_text": normalized,
        "changes": changes,
        "changed": text != normalized,
    }
