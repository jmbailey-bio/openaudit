"""Ed25519 offline entitlement verification. No network or machine fingerprint."""

from __future__ import annotations

import base64
import binascii
import os
import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import _issuer
from .util import canonical, instant, regular, require, strict_json

DOMAIN = b"OpenAudit/license/v1\x00"
OA1_DOMAIN = b"OpenAudit/license/OA1\x00"
MAX_TOKEN = 4096
FIELDS = {"tier", "license_id", "customer_hash", "issued_at", "expires_at"}
NOTE = "OpenAudit Free • AI checks and evidence reports require a Pro build and key. Indie Pro $49 once · Org CI $199/year flat."


@dataclass(frozen=True, slots=True)
class License:
    tier: str = "free"
    license_id: str | None = None
    expires_at: str | None = None

    _verified: bool = field(default=False, repr=False, init=False)

    @property
    def pro(self) -> bool:
        return self._verified and self.tier in {"team", "indie"}


def encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode(value: str) -> bytes:
    require(bool(re.fullmatch("[A-Za-z0-9_-]+", value)), "invalid encoding")
    data = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    require(encode(data) == value, "noncanonical encoding")
    return data


def anniversary(start: date) -> date:
    """End a Feb 29 annual term on Feb 28 in a non-leap year."""
    if start.month == 2 and start.day == 29:
        return date(start.year + 1, 2, 28)
    return start.replace(year=start.year + 1)


def validate_payload(payload: dict, now: datetime) -> License:
    require(type(payload) is dict and set(payload) == FIELDS, "invalid fields")
    require(all(type(payload[k]) is str for k in FIELDS - {"expires_at"}), "invalid types")
    require(bool(re.fullmatch(r"[a-zA-Z0-9_-]{1,96}", payload["license_id"])), "invalid ID")
    require(bool(re.fullmatch(r"[0-9a-f]{64}", payload["customer_hash"])), "invalid digest")
    issued = instant(payload["issued_at"])
    require(now.tzinfo is not None and issued <= now, "future or ambiguous issue date")
    tier, end = payload["tier"], payload["expires_at"]
    require(tier in {"indie", "team"}, "unknown tier")
    if tier == "indie":
        require(end is None, "Indie must be perpetual")
    else:
        require(type(end) is str and len(end) == 10, "Team expiration required")
        expiry = date.fromisoformat(end)
        require(
            end == expiry.isoformat() and issued.date() < expiry <= anniversary(issued.date()),
            "invalid Team term",
        )
        require(now.astimezone(UTC).date() < expiry, "expired")
    return License(tier, payload["license_id"], end)


def verify(token: str, *, now: datetime | None = None) -> License:
    """Untrusted input returns Free on any validation failure."""
    try:
        require(type(token) is str and 0 < len(token) <= MAX_TOKEN, "invalid token length")
        if token.startswith("OA1."):
            version, body, sig = token.split(".")
            require(version == "OA1", "bad envelope")
            root, context = getattr(_issuer, "OA1_PUBLIC_KEY_HEX", ""), OA1_DOMAIN
        else:
            body, sig = token.split(".")
            root, context = _issuer.PUBLIC_KEY_HEX, DOMAIN
        payload, signature = _decode(body), _decode(sig)
        require(len(signature) == 64, "signature length")
        public_key = bytes.fromhex(root)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, context + payload)
        fields = strict_json(payload)
        require(canonical(fields) == payload, "noncanonical payload")
        grant = validate_payload(fields, now or datetime.now(UTC))
        object.__setattr__(grant, "_verified", True)
        return grant
    except (ValueError, InvalidSignature, binascii.Error, TypeError, OverflowError, RecursionError):
        return License()


def current() -> License:
    """Only the built-in public key is trusted. A set env value always wins."""
    try:
        if "OPENAUDIT_LICENSE_KEY" in os.environ:
            token = os.environ["OPENAUDIT_LICENSE_KEY"]
        else:
            token = regular(Path.home() / ".openaudit" / "license.key", MAX_TOKEN + 2).decode(
                "ascii"
            )
        return verify(token.strip())
    except (ValueError, OSError, RuntimeError):
        return License()
