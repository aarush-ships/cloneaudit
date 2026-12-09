"""CloneAudit: look before you open."""

from datetime import datetime, timezone

__version__ = "0.1.0"


def utc_now() -> str:
    """ISO-8601 UTC timestamp, second precision. Used everywhere we stamp a record."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
