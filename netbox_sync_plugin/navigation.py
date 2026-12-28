"""Native NetBox navigation; server-side view authorization remains authoritative."""
try:
    from netbox.plugins import PluginMenuItem
except ImportError:
    class PluginMenuItem:
        """Metadata-only fallback for isolated tests without NetBox."""
        def __init__(self, link, link_text, permissions=(), staff_only=False):
            self.link = link
            self.link_text = link_text
            self.permissions = permissions
            self.staff_only = staff_only


_OPERATIONS = PluginMenuItem(
    link="plugins:netbox_sync_plugin:operations", link_text="Operations",
    permissions=("netbox_sync_plugin.view_syncrun",))


def _configuration_item(name, text):
    return PluginMenuItem(link="plugins:netbox_sync_plugin:" + name,
                          link_text=text, staff_only=True)


_OXIDIZED = PluginMenuItem(
    link="plugins:netbox_sync_plugin:oxidized_redirect", link_text="Config Backups")


menu_items = (
    _OPERATIONS,
    _OXIDIZED,
    _configuration_item("general_settings", "Settings"),
    _configuration_item("collectors", "Sources"),
    _configuration_item("mappings", "Mappings"),
    _configuration_item("credentials", "Credentials"),
    _configuration_item("connection_tests", "Diagnostics"),
    _configuration_item("configuration_history", "History"),
)
