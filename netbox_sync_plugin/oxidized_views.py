"""Lightweight nginx auth_request endpoint mapping NetBox roles to Oxidized access."""
from urllib.parse import unquote, urlsplit

from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpResponse, HttpResponseRedirect
from django.views import View


# oxidized-web exposes state-changing trigger routes as GET endpoints; block them
# for non-superusers so read-only NetBox users can only inspect configs and diffs.
_READONLY_BLOCKED_SEGMENTS = (
    "/node/next",
    "/reload",
    "/node/delete",
    "/migration",
    "/admin",
)


class OxidizedAuthView(View):
    http_method_names = ("get", "head")

    def get(self, request):
        user = getattr(request, "user", None)
        if user is None or not user.is_authenticated:
            return HttpResponse("Unauthorized", status=401)

        if user.is_superuser:
            resp = HttpResponse("OK", status=200)
            resp["X-Oxidized-Role"] = "admin"
            resp["X-Oxidized-User"] = user.get_username()
            return resp

        orig_method = (request.META.get("HTTP_X_ORIGINAL_METHOD") or "GET").upper()
        orig_uri = request.META.get("HTTP_X_ORIGINAL_URI") or ""
        path = unquote(urlsplit(orig_uri).path).lower()

        if orig_method not in ("GET", "HEAD"):
            return HttpResponse("Forbidden", status=403)
        if any(seg in path for seg in _READONLY_BLOCKED_SEGMENTS):
            return HttpResponse("Forbidden", status=403)

        resp = HttpResponse("OK", status=200)
        resp["X-Oxidized-Role"] = "readonly"
        resp["X-Oxidized-User"] = user.get_username()
        return resp


class OxidizedRedirectView(LoginRequiredMixin, View):
    http_method_names = ("get", "head")

    def get(self, request):
        return HttpResponseRedirect("/oxidized/")
