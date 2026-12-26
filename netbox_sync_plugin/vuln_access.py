"""Shared visibility rules for findings, counters, panels and triage."""
from django.db.models import Q

from .models import DeviceVulnerability


def can_view_findings(user):
    return bool(user and user.is_authenticated and (
        getattr(user, "is_superuser", False) or user.has_perm("netbox_sync_plugin.view_devicevulnerability")
    ))


def visible_asset_ids(user, kind):
    if kind == "device":
        from dcim.models import Device as model
    else:
        from virtualization.models import VirtualMachine as model
    return model.objects.restrict(user, "view").values_list("pk", flat=True)


def visible_findings(user):
    if not can_view_findings(user):
        return DeviceVulnerability.objects.none()
    if getattr(user, "is_superuser", False):
        return DeviceVulnerability.objects.all()
    return DeviceVulnerability.objects.filter(
        Q(object_kind="device", netbox_object_id__in=visible_asset_ids(user, "device"))
        | Q(object_kind="vm", netbox_object_id__in=visible_asset_ids(user, "vm"))
    )
