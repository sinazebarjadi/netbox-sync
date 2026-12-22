"""Read-only REST API endpoints for vulnerability intelligence (Token-auth compatible)."""
try:
    from rest_framework.permissions import IsAuthenticated
    from rest_framework.response import Response
    from rest_framework.views import APIView
except ImportError:
    from django.http import JsonResponse as Response
    from django.views import View as APIView
    IsAuthenticated = None

from ..vuln_views import serialize_vulnerability_query


class VulnerabilityFindingsApiView(APIView):
    """GET-only vulnerability findings API at /api/plugins/netbox-sync/vulnerabilities/."""

    if IsAuthenticated is not None:
        permission_classes = [IsAuthenticated]
    http_method_names = ["get", "head", "options"]

    def get(self, request):
        user = getattr(request, "user", None)
        allowed = bool(
            user
            and user.is_authenticated
            and (
                user.is_superuser
                or user.has_perm("netbox_sync_plugin.view_devicevulnerability")
                or user.has_perm("netbox_sync_plugin.view_syncrun")
            )
        )
        if not allowed:
            if IsAuthenticated is not None:
                return Response({"detail": "Permission denied."}, status=403)
            return Response({"detail": "Permission denied."}, status=403)
        return Response(serialize_vulnerability_query(request))
