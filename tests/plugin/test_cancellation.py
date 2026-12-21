"""Confirmed, independent, per-run cancellation with bounded worker cleanup."""
from pathlib import Path
from types import SimpleNamespace

import pytest
from django.core.exceptions import ValidationError
from django.test import Client, RequestFactory
from django.urls import reverse
from django.utils import timezone

from netbox_sync.worker import WorkerResult
from netbox_sync_plugin.models import (
    SyncConfigurationEvent, SyncRun, SyncState,
)
from netbox_sync_plugin.services import SyncService
from tests.plugin.configuration_test_support import (
    session_table, settings_fixture as native_urlconf,
)
from tests.plugin.test_configuration import configuration_tables


pytestmark = pytest.mark.usefixtures("configuration_tables")


def cancel_url(run_id):
    return reverse("plugins:netbox_sync_plugin:cancel", args=(run_id,))


def actor(username="cancel-operator"):
    from django.contrib.auth import get_user_model
    return get_user_model().objects.create_user(username=username)


@pytest.fixture
def content_type_table():
    from django.contrib.contenttypes.models import ContentType
    from django.db import connection
    with connection.schema_editor() as editor:
        editor.create_model(ContentType)
    yield
    ContentType.objects.all().delete()
    with connection.schema_editor() as editor:
        editor.delete_model(ContentType)


def test_cancel_permission_and_confirmation(
        content_type_table, native_urlconf, session_table):
    from django.contrib.auth import get_user_model
    from django.contrib.auth.models import Permission
    from django.contrib.contenttypes.models import ContentType
    from netbox_sync_plugin.cancellation_views import CancelSyncView

    run = SyncRun.objects.create(status="running")
    user = get_user_model().objects.create_user(username="operator")
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    assert client.get(cancel_url(run.pk)).status_code == 403
    assert Client().get(cancel_url(run.pk)).status_code == 302
    assert "cancel_syncrun" in dict(SyncRun._meta.permissions)
    ContentType.objects.get_or_create(app_label="netbox_sync_plugin", model="syncrun")
    permission, _ = Permission.objects.get_or_create(
        codename="cancel_syncrun", content_type=ContentType.objects.get_for_model(SyncRun),
        defaults={"name": "Can cancel synchronization"})
    user.user_permissions.add(permission)
    client.force_login(user)
    view = CancelSyncView()
    view.request = RequestFactory().get(cancel_url(run.pk))
    view.request.user = user
    assert view.get_required_permission() == "netbox_sync_plugin.cancel_syncrun"
    assert view.get_required_permission() != "netbox_sync_plugin.run_syncrun"
    assert not hasattr(view, "get")
    assert client.get(cancel_url(run.pk)).status_code == 405
    assert client.post(cancel_url(run.pk), {"confirm": "yes"}).status_code == 403
    run.refresh_from_db()
    assert run.cancellation_requested_at is None
    assert client.post(cancel_url(99999), {"confirm": "yes"}).status_code == 403
    assert client.post("/plugins/netbox-sync/runs/invalid/cancel/", {"confirm": "yes"}).status_code == 404
    with pytest.raises(ValidationError, match="confirmation"):
        SyncService().cancel(run.pk, user, False)

    # View-only Operations access supplies a CSRF cookie, but no run permission.
    view_permission, _ = Permission.objects.get_or_create(
        codename="view_syncrun", content_type=permission.content_type,
        defaults={"name": "Can view synchronization"})
    user.user_permissions.add(view_permission)
    user = get_user_model().objects.get(pk=user.pk)
    client.force_login(user)
    assert not user.has_perm("netbox_sync_plugin.run_syncrun")
    csrf_response = client.get(reverse("plugins:netbox_sync_plugin:operations"))
    assert csrf_response.status_code == 200
    token = csrf_response.cookies["csrftoken"].value
    response = client.post(cancel_url(run.pk), {
        "confirm": "no", "csrfmiddlewaretoken": token})
    assert response.status_code == 302
    run.refresh_from_db()
    assert run.cancellation_requested_at is None
    response = client.post(cancel_url(run.pk), {
        "confirm": "yes", "csrfmiddlewaretoken": token})
    assert response.status_code == 302
    run.refresh_from_db()
    assert run.status == "running"
    assert run.cancellation_requested_at is not None
    assert run.cancellation_requested_by == user


def test_request_cancel_audit_and_idempotency():
    requester = actor()
    run = SyncRun.objects.create(status="running", job=None)
    first = SyncService().cancel(run.pk, requester, True)
    timestamp = first.cancellation_requested_at
    assert timestamp is not None and first.cancellation_requested_by == requester
    event = SyncConfigurationEvent.objects.get(kind="cancellation")
    assert event.actor == requester and "cancel" in event.message.lower()
    second = SyncService().cancel(run.pk, requester, True)
    assert second.pk == run.pk and second.cancellation_requested_at == timestamp
    assert SyncConfigurationEvent.objects.filter(kind="cancellation").count() == 1
    assert SyncService().cancel(999999, requester, True) is None
    assert SyncConfigurationEvent.objects.filter(kind="cancellation").count() == 1


def test_completed_success_not_cancelled():
    run = SyncRun.objects.create(status="succeeded", summary="finished")
    result = SyncService().cancel(run.pk, None, True)
    result.refresh_from_db()
    assert result.status == "succeeded" and result.summary == "finished"
    assert result.cancellation_requested_at is None
    assert not SyncConfigurationEvent.objects.filter(kind="cancellation").exists()


def test_queued_job_cancellation_scoped_and_terminal(monkeypatch):
    run = SyncRun.objects.create(status="queued")
    cancelled = []
    from core.models import Job
    job = Job.objects.create(name="test", status="pending")
    run.job = job
    run.save(update_fields=("job",))

    def delete_queued(instance, *args, **kwargs):
        cancelled.append("queued")
        Job.objects.filter(pk=instance.pk).delete()

    monkeypatch.setattr(Job, "delete", delete_queued)
    result = SyncService().cancel(run.pk, None, True)
    assert cancelled == ["queued"]
    run.refresh_from_db()
    assert result.status == "cancelled" and result.summary == "Synchronization cancelled"
    assert result.finished_at is not None and run.job is None


def test_cancel_does_not_stop_running_rq_or_global_worker(monkeypatch):
    from core.models import Job
    running = SyncRun.objects.create(status="running", job=Job.objects.create(name="sync"))
    terminated = []
    monkeypatch.setattr(Job, "delete", lambda *args, **kwargs: terminated.append("job"))
    untouched = SyncRun.objects.create(status="running")
    result = SyncService().cancel(running.pk, None, True)
    assert result.cancellation_requested_at is not None and result.status == "running"
    untouched.refresh_from_db()
    assert untouched.cancellation_requested_at is None
    assert terminated == []


def test_cancels_owned_run_not_another(monkeypatch):
    first = SyncRun.objects.create(pk=101, status="running")
    other = SyncRun.objects.create(pk=202, status="running")
    captured = {}
    lock = SimpleNamespace(released=False)
    lock.release = lambda: setattr(lock, "released", True)
    service = SyncService()
    monkeypatch.setattr(service, "acquire_lock", lambda: lock)
    monkeypatch.setattr(service, "heartbeat", lambda: None)
    def cancel_from_web(**kwargs):
        captured.update(kwargs)
        # Simulate the independent web request only after this child has begun.
        SyncRun.objects.filter(pk=kwargs["run_id"]).update(
            cancellation_requested_at=timezone.now())
        assert kwargs["cancellation_callback"]() is True
        return WorkerResult("cancelled", False, summary="Synchronization cancelled")

    monkeypatch.setattr(service, "run_subprocess", cancel_from_web)
    result = service.execute(first)
    assert result.status == "cancelled"
    assert captured["run_id"] == first.pk != other.pk
    assert first.cancellation_requested_at is None
    first.refresh_from_db()
    other.refresh_from_db()
    assert first.status == "cancelled" and other.status == "running"
    assert other.cancellation_requested_at is None


def test_running_cancel_terminates_child_and_releases_lock_after_persistence(
        monkeypatch, tmp_path):
    from netbox_sync import worker
    from tests.test_worker import FakeLock, FakeProcess

    process = FakeProcess(returncode=None)
    process.pid = 12345

    def start_child(*args, **kwargs):
        # The web request has landed before the worker's initial cancellation poll.
        SyncRun.objects.filter(pk=run.pk).update(cancellation_requested_at=timezone.now())
        return process

    monkeypatch.setattr(worker.subprocess, "Popen", start_child)
    run = SyncRun.objects.create(status="queued")
    service = SyncService()
    class OrderedLock(FakeLock):
        def release(self):
            # The terminal history must be durable before another run may start.
            assert SyncRun.objects.get(pk=run.pk).status == "cancelled"
            return super().release()

    lock = OrderedLock()
    monkeypatch.setattr(service, "acquire_lock", lambda: lock)
    monkeypatch.setattr(service, "heartbeat", lambda: None)
    monkeypatch.setattr(
        service, "run_subprocess",
        lambda **kwargs: worker.run_subprocess(
            **kwargs, heartbeat_interval=0, result_directory=tmp_path))

    result = service.execute(run)
    run.refresh_from_db()
    assert process.terminated or process.killed
    assert lock.released is True
    assert run.status == "cancelled" and run.summary == "Synchronization cancelled"
    assert result.status == "cancelled"


def test_queued_job_cancel_failure_preserves_worker_safe_request(monkeypatch):
    from core.models import Job
    run = SyncRun.objects.create(status="queued", job=Job.objects.create(name="queued"))
    def delete_then_fail(instance, *args, **kwargs):
        Job.objects.filter(pk=instance.pk).delete()
        raise RuntimeError("backend unavailable")

    monkeypatch.setattr(Job, "delete", delete_then_fail)
    result = SyncService().cancel(run.pk, None, True)
    assert result.status == "cancelled"
    assert result.summary == "Synchronization cancelled"
    assert result.finished_at is not None
    assert result.cancellation_requested_at is not None
    assert result.job is None


def test_queue_error_with_still_linked_job_leaves_cancellable_work(monkeypatch):
    from core.models import Job
    run = SyncRun.objects.create(status="queued", job=Job.objects.create(name="queued"))
    monkeypatch.setattr(Job, "delete", lambda *args, **kwargs: (_ for _ in ()).throw(
        RuntimeError("backend unavailable")))
    result = SyncService().cancel(run.pk, None, True)
    assert result.status == "queued" and result.job is not None
    assert result.summary == "Cancellation requested; waiting for worker cleanup"


def test_queued_predicate_finishes_before_lock_or_subprocess(monkeypatch):
    run = SyncRun.objects.create(status="queued", cancellation_requested_at=timezone.now())
    service = SyncService()
    monkeypatch.setattr(service, "acquire_lock", lambda: pytest.fail("no lock acquisition"))
    monkeypatch.setattr(service, "run_subprocess", lambda **kwargs: pytest.fail("no child"))
    result = service.execute(run)
    run.refresh_from_db()
    assert result.status == "cancelled" and not result.succeeded
    assert run.status == "cancelled" and run.finished_at is not None
    assert run.summary == "Synchronization cancelled"


def test_cancelled_cleanup_blocks_normal_enqueue_until_terminal(stored=None):
    from netbox_sync.locking import RedisLockError

    cancelled = SyncRun.objects.create(
        status="cancelled", cancellation_requested_at=timezone.now())
    assert SyncService().has_active_run() == cancelled
    service = SyncService()
    assert service.enqueue(trigger="manual") == cancelled
    cancelled.finished_at = timezone.now()
    cancelled.save(update_fields=("finished_at",))
    assert SyncService().has_active_run() is None


def test_cancel_view_reports_safe_failure_without_leaking_backend_error(monkeypatch):
    from netbox_sync_plugin import cancellation_views

    notifications = []
    monkeypatch.setattr(cancellation_views, "_notify",
                        lambda request, level, text: notifications.append(text))
    monkeypatch.setattr(cancellation_views.SyncService, "cancel",
                        lambda *args: (_ for _ in ()).throw(
                            RuntimeError("queue token=fake-cancel-backend-secret")))
    view = cancellation_views.CancelSyncView()
    request = RequestFactory().post("/cancel/1/", {"confirm": "yes"})
    request.user = SimpleNamespace()
    response = view.post(request, 1)
    assert response.status_code == 302
    assert notifications == ["Cancellation could not be requested. Try again or check worker status."]
    assert "fake-cancel-backend-secret" not in repr(notifications)


def test_operations_cancel_action_is_permission_gated_and_explicit():
    from netbox_sync_plugin import cancellation_views

    class User:
        is_authenticated = True

        def __init__(self, *permissions):
            self.permissions = set(permissions)

        def has_perm(self, permission):
            return permission in self.permissions

    view = cancellation_views.CancelSyncView()
    view.request = RequestFactory().post("/cancel/1/", {"confirm": "yes"})
    view.request.user = User("netbox_sync_plugin.view_syncrun")
    assert not view.has_permission()
    view.request.user = User("netbox_sync_plugin.cancel_syncrun")
    assert view.has_permission()
    assert not hasattr(view, "get")


def test_operations_explains_pending_terminal_and_no_inventory_rollback(monkeypatch):
    from netbox_sync_plugin import views
    from tests.plugin.test_views import CompletedRuns, User, setup_view

    counters = dict(discovered=0, created=0, updated=0, adopted=0, unchanged=0)
    cancelled = SimpleNamespace(
        pk=9, status="cancelled", assetexplorer_state="skipped", finished_at=timezone.now(),
        summary="Synchronization cancelled", families=SimpleNamespace(all=lambda: []),
        issues=SimpleNamespace(all=lambda: []), **counters)
    active = SimpleNamespace(
        pk=10, status="running", cancellation_requested_at=timezone.now())
    service = SimpleNamespace(has_active_run=lambda: active,
                              next_scheduled_run=lambda state: None)
    monkeypatch.setattr(views, "SyncService", lambda: service)
    monkeypatch.setattr(views.SyncState.objects, "first", lambda: None)
    view, request = setup_view(
        monkeypatch, User("netbox_sync_plugin.view_syncrun", "netbox_sync_plugin.cancel_syncrun"),
        [cancelled])
    context = view.get_context_data(request=request)
    assert context["selected_run"] is cancelled
    assert context["cancel_run"] is active
    assert context["can_cancel"] is True
    assert cancelled.status == "cancelled"
    template = Path("netbox_sync_plugin/templates/netbox_sync_plugin/operations.html").read_text(
        encoding="utf-8")
    assert "Cancellation requested" in template
    assert "Inventory already reconciled is not rolled back" in template
    assert "cancel_action" in template
