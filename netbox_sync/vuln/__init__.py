"""Passive vulnerability fingerprinting, version matching, and advisory feed clients."""
from .fingerprint import DeviceFingerprint, extract_fingerprints
from .matcher import (
    compare_versions,
    correlate_advisory,
    normalize_advisory_ranges,
    parse_version_tuple,
)

__all__ = [
    "DeviceFingerprint",
    "compare_versions",
    "correlate_advisory",
    "extract_fingerprints",
    "normalize_advisory_ranges",
    "parse_version_tuple",
]
