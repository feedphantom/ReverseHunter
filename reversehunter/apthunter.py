"""Deep links from ReverseHunter capability leads into APTHunter.

APTHunter runs locally (default port 8501) and accepts a ``techniques``
query parameter with comma-separated ATT&CK IDs. The link only carries
technique IDs: no sample data, hashes or IoCs leave ReverseHunter.
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlencode

_TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
DEFAULT_APTHUNTER_URL = "http://127.0.0.1:8501"


def valid_techniques(values) -> list[str]:
    """Return sorted, de-duplicated ATT&CK technique IDs from *values*."""
    found = {str(v).strip().upper() for v in values or []}
    return sorted(v for v in found if _TECHNIQUE.fullmatch(v))


def apthunter_url(techniques, base_url: str | None = None) -> str:
    """URL of APTHunter's reverse technique view for *techniques*.

    ``base_url`` defaults to the ``APTHUNTER_URL`` environment variable or
    the local suite address. Returns "" when no valid technique is given.
    """
    ids = valid_techniques(techniques)
    if not ids:
        return ""
    base = (base_url or os.getenv("APTHUNTER_URL") or DEFAULT_APTHUNTER_URL).rstrip("/")
    return f"{base}/?{urlencode({'view': 'techniques', 'techniques': ','.join(ids)})}"
