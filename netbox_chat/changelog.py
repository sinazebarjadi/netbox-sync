"""Filtering helpers for the change-log page (Django-dependent)."""
from django.db.models import Q

from .changelog_utils import build_filters


def filter_records(qs, params):
    """Apply date/category/device filters plus the free-text search."""
    filters = build_filters(params)
    if filters:
        qs = qs.filter(**filters)
    q = (params.get("q") or "").strip() if params else ""
    if q:
        qs = qs.filter(
            Q(object_desc__icontains=q) | Q(device__icontains=q) |
            Q(peer_device__icontains=q) | Q(before__icontains=q) |
            Q(after__icontains=q))
    return qs
