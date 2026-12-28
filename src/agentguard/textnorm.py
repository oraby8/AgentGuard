"""Unicode and digit helpers. Offsets stay in original code points."""

from __future__ import annotations

import unicodedata

ARABIC_INDIC = str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")
PERSIAN = str.maketrans("۰۱۲۳۴۵۶۷۸۹", "0123456789")


def nfc(text: str) -> str:
    return unicodedata.normalize("NFC", text)


def normalize_digits(text: str) -> str:
    """Map Arabic-Indic and Persian digits to ASCII. Does not strip other characters."""
    return text.translate(ARABIC_INDIC).translate(PERSIAN)
