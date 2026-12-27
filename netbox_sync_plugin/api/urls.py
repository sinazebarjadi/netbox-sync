"""REST API routes mounted under /api/plugins/netbox-sync/."""
from django.urls import path

from .views import VulnerabilityFindingsApiView

urlpatterns = [
    path("vulnerabilities/", VulnerabilityFindingsApiView.as_view(), name="vulnerability-list"),
]
