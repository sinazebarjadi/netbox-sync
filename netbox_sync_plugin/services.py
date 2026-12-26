"""Queue deduplication and fresh-process execution coordination."""
import os
import time
from contextlib import nullcontext

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import models, transaction
from django.utils import timezone

from netbox_sync.locking import RedisExecutionLock, RedisLockError
from netbox_sync.report import sanitize_text
from netbox_sync.worker import WorkerResult, run_subprocess
from .constants import COUNTER_FIELDS, QUEUE_NAME, RUN_STAGES
from .models import SyncFamilyResult, SyncIssue, SyncRun, SyncState


def _scheduling_lock():
    try:
        from django_pglocks import advisory_lock
        from netbox.constants import ADVISORY_LOCK_KEYS
    except ImportError:
        if getattr(settings, "NETBOX_SYNC_TESTING", False):
            return nullcontext()
        raise
    return advisory_lock(ADVISORY_LOCK_KEYS["job-schedules"])


class SyncService:
    def __init__(self, job_runner=None):
        self.job_runner = job_runner

    @staticmethod
    def CancellationPredicate(run):
        requested = SyncRun.objects.filter(
            pk=run.pk, stage__in=RUN_STAGES
        ).values_list("cancellation_requested_at", flat=True).first()
        return requested is not None

    def _job_runner(self):
        if self.job_runner is None:
            from .jobs import SyncPipelineJob
            self.job_runner = SyncPipelineJob
        return self.job_runner

    def has_active_run(self):
        return SyncRun.objects.filter(stage__in=RUN_STAGES).filter(
            models.Q(status__in=("queued", "running")) |
            models.Q(status="cancelled", finished_at__isnull=True,
                     cancellation_requested_at__isnull=False)).first()

    def cancel(self, run_id, requester, confirmed):
        """Request only this run's graceful worker cleanup, never global RQ stop."""
        from .models import SyncConfigurationEvent
        if confirmed is not True:
            raise ValidationError("Explicit confirmation is required for cancellation.")
        if not isinstance(run_id, int) or isinstance(run_id, bool):
            return None
        with _scheduling_lock(), transaction.atomic():
            selected = SyncRun.objects.select_for_update().filter(
                pk=run_id, stage__in=RUN_STAGES
            ).first()
            if selected is None:
                return None
            if selected.status not in ("queued", "running"):
                return selected
            if selected.cancellation_requested_at is not None:
                return selected
            selected.cancellation_requested_at = timezone.now()
            selected.cancellation_requested_by = requester
            selected.summary = "Cancellation requested; waiting for worker cleanup"
            selected.save(update_fields=(
                "cancellation_requested_at", "cancellation_requested_by", "summary"))
            SyncConfigurationEvent.objects.create(
                revision=selected.configuration_revision, actor=requester,
                kind="cancellation", message="Synchronization cancellation requested")
        if selected.status == "running":
            return selected
        pending_job = selected.job
        if pending_job is None:
            selected.finish("cancelled", "Synchronization cancelled")
            return selected
        # NetBox Job.delete() calls fetch_job(...).cancel() on the selected RQ
        # job and clears this foreign key through on_delete=SET_NULL. Never use
        # it for an already running job: its child owns the cancellation poll.
        if (pending_job.pk is None
                or getattr(pending_job, "status", None) not in ("pending", "scheduled")):
            return selected
        try:
            pending_job.delete()
        except Exception:
            # NetBox deletes its job row before contacting Redis. If that
            # backend call fails, no queued NetBox job remains to start this
            # row; a still-linked running job must use the worker predicate.
            selected.refresh_from_db(fields=("job", "status"))
            if selected.job is None and selected.status == "queued":
                selected.finish("cancelled", "Synchronization cancelled")
            return selected
        selected.refresh_from_db(fields=("job", "status"))
        if selected.job is not None or selected.status != "queued":
            return selected
        selected.finish("cancelled", "Synchronization cancelled")
        return selected

    def enqueue(self, *, trigger="manual", requester=None, include_assetexplorer=True,
                allow_cancelled=False, stage="pipeline", target_ip="", target_family=""):
        from ipaddress import ip_address
        from .constants import SINGLE_DEVICE_FAMILIES, STAGE_CHOICES
        allowed_stages = {key for key, _ in STAGE_CHOICES}
        if stage not in allowed_stages:
            raise ValidationError("Unsupported synchronization mode.")
        if stage == "single_device":
            try:
                parsed = ip_address(str(target_ip).strip())
                if parsed.version != 4:
                    raise ValueError
            except (TypeError, ValueError):
                raise ValidationError("Enter a valid IPv4 address for single-device synchronization.") from None
            target_ip = str(parsed)
            allowed_families = {key for key, _ in SINGLE_DEVICE_FAMILIES}
            if target_family not in allowed_families:
                raise ValidationError("Select a supported device family.")
            include_assetexplorer = False
        elif stage == "discovery":
            include_assetexplorer = False
            target_ip = ""
            target_family = ""
        elif stage == "vcenter":
            include_assetexplorer = False
            target_ip = ""
            target_family = ""
        elif stage == "assetexplorer":
            include_assetexplorer = True
            target_ip = ""
            target_family = ""
        else:
            target_ip = ""
            target_family = ""
        run = None
        try:
            # NetBox uses this advisory lock for recurrence reconciliation. Use
            # the same lock for immediate work so history deduplication and job
            # selection cannot race each other across web/worker processes.
            with _scheduling_lock():
                with transaction.atomic():
                    existing = self.has_active_run()
                    if (allow_cancelled and existing and existing.status == "cancelled"
                            and existing.cancellation_requested_at is not None):
                        existing = None
                    if existing:
                        try:
                            existing.newly_enqueued = False
                        except AttributeError:
                            pass
                        return existing
                    state = self.get_state()
                    from .configuration import ConfigurationService
                    create_kwargs = dict(
                        trigger=trigger, requester=requester,
                        configuration_revision=ConfigurationService().current(),
                        assetexplorer_state="pending" if include_assetexplorer else "skipped",
                    )
                    if stage != "pipeline":
                        create_kwargs["stage"] = stage
                    if target_ip:
                        create_kwargs["target_ip"] = target_ip
                    if target_family:
                        create_kwargs["target_family"] = target_family
                    run = SyncRun.objects.create(**create_kwargs)
                    # enqueue_once() may return a future recurring job. Manual
                    # work always creates its own immediate RQ job/history row.
                    enqueue_kwargs = dict(
                        instance=state, user=requester, queue_name=QUEUE_NAME,
                        job_timeout=self.worker_timeout,
                        include_assetexplorer=include_assetexplorer,
                    )
                    if stage != "pipeline":
                        enqueue_kwargs["mode"] = stage
                    if target_ip:
                        enqueue_kwargs["target_ip"] = target_ip
                    if target_family:
                        enqueue_kwargs["target_family"] = target_family
                    job = self._job_runner().enqueue(**enqueue_kwargs)
                    run.job = job
                    run.save(update_fields=("job",))
        except Exception as exc:
            if run is None:
                raise
            # NetBox's RQ insertion is an on_commit callback. Its exception
            # occurs after the history/job transaction has committed, so make
            # that durable queued row terminally failed instead of abandoning it.
            run.finish("failed", sanitize_text(
                f"Synchronization could not be queued: {type(exc).__name__}: {exc}"))
            run.newly_enqueued = False
            return run
        run.newly_enqueued = True
        return run

    def next_scheduled_run(self, state):
        if state is None:
            return None
        try:
            jobs = [job for job in self._job_runner().get_jobs(state)
                    if getattr(job, "interval", None)
                    and getattr(job, "status", None) in ("pending", "scheduled")
                    and getattr(job, "scheduled", None)]
            return min(jobs, key=lambda job: job.scheduled).scheduled if jobs else None
        except Exception:
            return None

    def reconcile_schedule(self, state):
        runner = self._job_runner()
        if not state.schedule_enabled:
            with _scheduling_lock():
                for job in runner.get_jobs(state):
                    if getattr(job, "interval", None) and job.status in ("pending", "scheduled"):
                        job.delete()
            return None
        try:
            with _scheduling_lock():
                with transaction.atomic():
                    # NetBox 4.5.1 enqueue_once() otherwise picks an immediate
                    # job attached to the same instance and may delete it when
                    # its interval differs. Hide only immediate jobs while the
                    # native method reconciles the recurring schedule.
                    original_get_jobs = runner.get_jobs

                    def recurring_jobs(instance=None):
                        return original_get_jobs(instance).filter(interval__isnull=False)

                    runner.get_jobs = recurring_jobs
                    try:
                        job = runner.enqueue_once(
                            instance=state, interval=state.interval_minutes,
                            queue_name=QUEUE_NAME, job_timeout=self.worker_timeout,
                            include_assetexplorer=True)
                    finally:
                        runner.get_jobs = original_get_jobs
        except Exception as exc:
            state.last_enqueue_error = sanitize_text(f"Scheduling failed: {type(exc).__name__}: {exc}")
            state.save(update_fields=("last_enqueue_error",))
            return None
        state.last_enqueue_error = ""
        state.save(update_fields=("last_enqueue_error",))
        return job

    @staticmethod
    def plugin_setting(name):
        try:
            from netbox.plugins import get_plugin_config
            return get_plugin_config("netbox_sync_plugin", name)
        except (ImportError, ImproperlyConfigured):
            from . import NetBoxSyncConfig
            return settings.PLUGINS_CONFIG.get("netbox_sync_plugin", {}).get(
                name, NetBoxSyncConfig.default_settings[name])

    @classmethod
    def get_state(cls):
        defaults = {name: cls.plugin_setting(name) for name in
                    ("schedule_enabled", "interval_minutes", "retention_runs",
                     "max_issues_per_run", "issue_message_max_length")}
        state, created = SyncState.objects.get_or_create(key="default", defaults=defaults)
        return state

    @property
    def worker_timeout(self):
        configured = self.plugin_setting("worker_timeout")
        return int(getattr(settings, "NETBOX_SYNC_WORKER_TIMEOUT", configured))

    def acquire_lock(self, timeout=0):
        from django_rq import get_connection
        lock = RedisExecutionLock(get_connection(QUEUE_NAME))
        deadline = time.monotonic() + max(0, timeout)
        while True:
            if lock.acquire():
                return lock
            if time.monotonic() >= deadline:
                raise RedisLockError("Another synchronization run owns the execution lock")
            time.sleep(min(1, max(0, deadline - time.monotonic())))

    def run_subprocess(self, **kwargs):
        return run_subprocess(**kwargs)

    def execute(self, run, *, lock_timeout=0):
        from .configuration import ActivationError, ConfigurationService

        if self.CancellationPredicate(run):
            result = WorkerResult("cancelled", False, summary="Synchronization cancelled")
            run.finish(result.status, result.summary)
            return result
        try:
            lock = self.acquire_lock(lock_timeout) if lock_timeout else self.acquire_lock()
        except RedisLockError as exc:
            summary = sanitize_text(str(exc))
            run.finish("failed", summary)
            return WorkerResult("failed", False, summary=summary)
        try:
            run.status = "running"
            run.started_at = timezone.now()
            run.save(update_fields=("status", "started_at"))
            environment, redact = ConfigurationService(worker=True).selected_for_run(run)
            subprocess_kwargs = dict(
                lock=lock, run_id=run.pk,
                log_callback=self._job_logger(run.job, redact=redact),
                heartbeat_callback=self.heartbeat,
                timeout=self.worker_timeout,
                environment_overrides=environment,
                redaction_values=getattr(redact, "redaction_values", ()),
                cancellation_callback=lambda: self.CancellationPredicate(run),
                result_callback=lambda outcome: (
                    self.persist_result(run, outcome)
                    if outcome is not None else None),
                include_assetexplorer=run.assetexplorer_state != "skipped",
            )
            mode = getattr(run, "stage", "pipeline")
            if mode and mode != "pipeline":
                subprocess_kwargs["mode"] = mode
            target_ip = getattr(run, "target_ip", "")
            if target_ip:
                subprocess_kwargs["target_ip"] = target_ip
            target_family = getattr(run, "target_family", "")
            if target_family:
                subprocess_kwargs["target_family"] = target_family
        except ActivationError as exc:
            lock.release()
            run.finish("failed", str(exc))
            return WorkerResult("failed", False, summary=str(exc))
        except BaseException:
            lock.release()
            raise
        # The subprocess runner now owns release, including error paths.
        result = self.run_subprocess(**subprocess_kwargs)
        # Test doubles and legacy integrations may not use the worker callback.
        if run.status not in ("succeeded", "partial", "failed", "cancelled"):
            self.persist_result(run, result)
        return result

    @staticmethod
    def heartbeat():
        SyncState.objects.update(last_heartbeat=timezone.now())

    def _job_logger(self, job, *, redact=sanitize_text):
        def write(message):
            clean = redact(message)
            if job is not None:
                import logging
                job.log(logging.LogRecord("netbox_sync", logging.INFO, "", 0,
                                         clean, (), None))
        return write

    def create_cli_run(self, include_assetexplorer=True, stage="pipeline",
                       target_ip="", target_family=""):
        kwargs = dict(
            trigger="cli",
            assetexplorer_state="pending" if include_assetexplorer else "skipped",
        )
        if stage != "pipeline":
            kwargs["stage"] = stage
        if target_ip:
            kwargs["target_ip"] = target_ip
        if target_family:
            kwargs["target_family"] = target_family
        return SyncRun.objects.create(**kwargs)

    def execute_cli(self, *, include_assetexplorer=True, lock_timeout=0,
                    stage="pipeline", target_ip="", target_family=""):
        if stage == "pipeline" and not target_ip and not target_family:
            run = self.create_cli_run(include_assetexplorer)
        else:
            run = self.create_cli_run(
                include_assetexplorer, stage=stage,
                target_ip=target_ip, target_family=target_family)
        return self.execute(run, lock_timeout=lock_timeout)

    def cleanup(self, limit):
        SyncRun.enforce_retention(limit)
        return limit

    def persist_result(self, run, result):
        from . import NetBoxSyncConfig
        snapshot = result.snapshot
        run.plugin_version = NetBoxSyncConfig.version
        run.source_revision = os.getenv("NETBOX_SYNC_SOURCE_REVISION", "")[:80]
        run.assetexplorer_state = snapshot.get("assetexplorer_state", run.assetexplorer_state)
        for key in COUNTER_FIELDS:
            setattr(run, key, int(snapshot.get("counters", {}).get(key, 0)))
        run.finish(result.status, result.summary)
        for key, family in snapshot.get("families", {}).items():
            values = {counter: family.get("counters", {}).get(counter, 0) for counter in COUNTER_FIELDS}
            SyncFamilyResult.objects.update_or_create(
                run=run, family_key=key,
                defaults={"display_label": family.get("display_label", key),
                          "status": family.get("status", "succeeded"), **values})
        state = SyncState.objects.first()
        for issue in snapshot.get("issues", []):
            family = run.families.filter(family_key=issue.get("family")).first()
            SyncIssue.record(run, family=family, category=issue.get("category", "no data"),
                             severity=issue.get("severity", "error"), source=issue.get("source", ""),
                             message=issue.get("message", "Synchronization issue"),
                             occurrences=issue.get("occurrences", 1))
        if state is not None:
            self.cleanup(state.retention_runs)


class ConnectionTestService:
    """Persist public selection; only a worker resolves credentials or connects."""

    def __init__(self, *, job_runner=None, sync_service=None):
        self.job_runner = job_runner
        self.sync_service = sync_service or SyncService()

    def _job_runner(self):
        if self.job_runner is None:
            from .jobs import SyncTestJob
            self.job_runner = SyncTestJob
        return self.job_runner

    @staticmethod
    def finish(check, status, summary):
        from .models import SyncConfigurationEvent
        check.status = status
        check.summary = sanitize_text(summary)[:500]
        check.finished_at = timezone.now()
        total = max(0, (check.finished_at - (check.started_at or check.created_at)).total_seconds())
        check.durations = {"total_seconds": round(total, 3)}
        check.save(update_fields=("status", "summary", "finished_at", "durations"))
        SyncConfigurationEvent.objects.create(
            revision_id=check.revision_id, actor_id=check.requester_id,
            kind="test", message=f"Connection test {status}")

    def enqueue(self, target, addresses, requester, confirm):
        from .configuration import ConfigurationService
        from .models import SyncConfigurationActivation, SyncConfigurationEvent, SyncConnectionTest
        from .testing import ConnectionProbe, _selected_address

        if confirm is not True:
            raise ValidationError("Explicit confirmation is required for a connection test.")
        if target not in ConnectionProbe.registry:
            raise ValidationError("This connection check is not supported.")
        if not isinstance(addresses, (list, tuple)):
            raise ValidationError("Select exactly one saved endpoint.")
        addresses = [str(value) for value in addresses]
        probe = ConnectionProbe.registry[target]
        if probe.range_name and len(addresses) != 1:
            raise ValidationError("Select exactly one saved endpoint.")

        with _scheduling_lock(), transaction.atomic():
            if self.sync_service.has_active_run():
                raise ValidationError("A synchronization is already active.")
            if SyncConfigurationActivation.objects.filter(
                    status__in=("queued", "running")).exists():
                raise ValidationError("Another worker operation is active.")
            existing = SyncConnectionTest.objects.select_for_update().filter(
                target=target, addresses=list(addresses),
                status__in=("queued", "running")).first()
            if existing:
                existing.newly_enqueued = False
                return existing
            revision = ConfigurationService().current()
            if revision is None:
                raise ValidationError("An active configuration is required.")
            pinned = ConfigurationService.version_references(revision)
            if set(pinned) != set(revision.credential_names):
                raise ValidationError("Selected configuration credentials are unavailable.")
            check = SyncConnectionTest.objects.create(
                target=target, addresses=addresses, requester=requester,
                revision=revision, credential_versions=pinned)
            from .config_schema import to_environment
            environment, _ = to_environment(revision.payload, {})
            if probe.range_name:
                try:
                    selected = _selected_address(
                        probe, addresses, environment, require_credentials=False)
                except (TypeError, ValueError, KeyError):
                    raise ValidationError("The selected endpoint is not available.") from None
                check.addresses = [selected]
                check.save(update_fields=("addresses",))
            SyncConfigurationEvent.objects.create(
                revision=revision, actor=requester, kind="test",
                message="Connection test queued")
            check_id = check.pk
            transaction.on_commit(lambda: self.queue(check_id, requester))
        check.refresh_from_db()
        check.newly_enqueued = check.status == "queued"
        return check

    def queue(self, check_id, requester):
        """RQ insertion occurs after the public selection transaction commits."""
        from .models import SyncConnectionTest
        check = SyncConnectionTest.objects.get(pk=check_id)
        try:
            job = self._job_runner().enqueue(
                instance=self.sync_service.get_state(), user=requester, queue_name=QUEUE_NAME,
                job_timeout=60, connection_test_id=check.pk)
            check.job = job
            check.save(update_fields=("job",))
        except Exception:
            self.finish(check, "failed", "Connection check could not be queued.")

    def execute(self, check):
        from .configuration import ActivationError, ConfigurationService
        from .models import SyncConfigurationEvent
        from .testing import run_connection_check

        try:
            lock = self.sync_service.acquire_lock()
        except RedisLockError:
            self.finish(check, "failed", "Another worker operation is active.")
            return
        lock_error = None
        try:
            check.status = "running"
            check.started_at = timezone.now()
            check.save(update_fields=("status", "started_at"))
            SyncConfigurationEvent.objects.create(
                revision_id=check.revision_id, actor_id=check.requester_id,
                kind="test", message="Connection test running")
            from django.core.exceptions import ImproperlyConfigured
            from .credentials import CredentialError
            try:
                try:
                    environment, redact = ConfigurationService(worker=True).selected_for_run(check)
                    outcome = run_connection_check(
                        check.target, list(check.addresses), environment, timeout=5)
                except (ActivationError, CredentialError, ImproperlyConfigured):
                    self.finish(check, "failed", "Connection check could not be completed.")
                    return
            except Exception:
                self.finish(check, "failed", "Connection check could not be completed.")
                raise
            status = outcome.status if outcome.status in (
                "succeeded", "failed", "unsupported") else "failed"
            self.finish(check, status, sanitize_text(
                outcome.message, secrets=getattr(redact, "redaction_values", ())))
        finally:
            try:
                lock.release()
            except RedisLockError:
                self.finish(check, "failed", "Connection check could not release the worker lock.")
                lock_error = True
        if lock_error:
            raise RedisLockError("Connection test lock release failed")
