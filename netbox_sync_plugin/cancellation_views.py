"""Independent, confirmed cancellation requests for one private run."""
from django.http import HttpResponseRedirect
from django.views import View

from .models import SyncRun
from .services import SyncService
from .views import ContentTypePermissionRequiredMixin, _notify, operations_url


class CancelSyncView(ContentTypePermissionRequiredMixin, View):
    http_method_names = ("post", "options")

    def get_required_permission(self):
        return "netbox_sync_plugin.cancel_syncrun"

    def post(self, request, run_id):
        from django.contrib import messages
        if request.POST.get("confirm") != "yes":
            _notify(request, messages.WARNING,
                    "Cancellation was not requested. Explicit confirmation is required.")
            return HttpResponseRedirect(operations_url())
        try:
            run = SyncService().cancel(run_id, request.user, True)
        except Exception:
            _notify(request, messages.ERROR,
                    "Cancellation could not be requested. Try again or check worker status.")
            return HttpResponseRedirect(operations_url())
        if run is None:
            _notify(request, messages.WARNING, "Synchronization run was not found.")
        elif run.status == "cancelled":
            _notify(request, messages.SUCCESS,
                    f"Synchronization run {run.pk} is cancelled. Reconciled inventory was not rolled back.")
        elif run.cancellation_requested_at is not None:
            _notify(request, messages.SUCCESS,
                    f"Cancellation was requested for synchronization run {run.pk}; worker cleanup may finish some operations.")
        else:
            _notify(request, messages.WARNING,
                    f"Synchronization run {run.pk} was already {run.status}; no cancellation was requested.")
        return HttpResponseRedirect(operations_url())
