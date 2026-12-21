"""Test-only NetBox plugin URL namespace."""
from django.urls import include, path

urlpatterns = [
    path("plugins/", include(([
        path("netbox-sync/", include("netbox_sync_plugin.urls")),
    ], "plugins"), namespace="plugins")),
]
