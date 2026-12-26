"""Nonsecret operational constants."""
QUEUE_NAME = "netbox_sync_plugin.sync"
STAGE_CHOICES = (
    ("pipeline", "Pipeline"),
    ("discovery", "Discovery"),
    ("assetexplorer", "AssetExplorer"),
    ("vcenter", "vCenter"),
    ("single_device", "Single device"),
)
RUN_STAGES = tuple(key for key, _ in STAGE_CHOICES)
TRIGGER_CHOICES = (("scheduled", "Scheduled"), ("manual", "Manual"), ("cli", "CLI"))
STATUS_CHOICES = tuple((key, key.replace("_", " ").title()) for key in
                       ("queued", "running", "succeeded", "partial", "failed", "cancelled"))
COUNTER_FIELDS = ("discovered", "created", "updated", "adopted", "unchanged", "failed", "offline")
SINGLE_DEVICE_FAMILIES = (
    ("", "Auto-detect"),
    ("server", "Server (Redfish)"),
    ("storage", "Storage (MSA)"),
    ("san", "SAN switch (Brocade)"),
    ("cisco", "Cisco Catalyst"),
    ("fortigate", "FortiGate"),
    ("fortiweb", "FortiWeb"),
    ("ftd", "Cisco FTD (FMC)"),
    ("ruckus", "Ruckus ZD"),
    ("unifi", "UniFi OS"),
    ("hikvision", "Hikvision NVR"),
    ("dahua", "Dahua NVR"),
    ("unv", "Uniview NVR"),
    ("mikrotik", "MikroTik RouterOS"),
)
