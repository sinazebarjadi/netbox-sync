"""NetBox 4.5.1 JobRunner integration on the plugin's dedicated queue."""
import logging
from datetime import timedelta

from django.utils import timezone

from .constants import QUEUE_NAME
from .models import SyncRun
from .services import ConnectionTestService, SyncService

try:
    from core.choices import JobStatusChoices
    from core.exceptions import JobFailed
    from netbox.jobs import JobRunner
    from rq.timeouts import JobTimeoutException
except ImportError:
    class JobFailed(Exception):
        pass
    class JobStatusChoices:
        STATUS_FAILED = "failed"
        STATUS_ERRORED = "errored"
    class JobRunner:
        name = "NetBox synchronization"
        def __init__(self, job):
            self.job = job
            self.logger = None
    class JobTimeoutException(Exception):
        pass


class SyncPipelineJob(JobRunner):
    class Meta:
        name = "NetBox synchronization"

    queue_name = QUEUE_NAME
    job_timeout = 86400

    def __init__(self, job):
        super().__init__(job)
        self.service = SyncService()

    @classmethod
    def handle(cls, job, *args, **kwargs):
        """Mirror NetBox lifecycle handling without losing queue configuration.

        NetBox 4.5.1's base recurrence omits queue_name and derives timeout from
        an attribute SyncState does not have. Both are explicit here on every
        recurrence, along with the original pipeline arguments.
        """
        try:
            job.start()
            cls(job).run(*args, **kwargs)
            job.terminate()
        except JobFailed:
            logging.getLogger("netbox.jobs").warning("Synchronization job failed")
            job.terminate(status=JobStatusChoices.STATUS_FAILED)
        except Exception as exc:
            from netbox_sync.report import sanitize_text
            error = sanitize_text(f"{type(exc).__name__}: {exc}")
            job.terminate(status=JobStatusChoices.STATUS_ERRORED, error=error)
            if isinstance(exc, JobTimeoutException):
                logging.getLogger("netbox.jobs").error(exc)
        finally:
            state = job.object
            enabled = state is None or not hasattr(state, "schedule_enabled") or state.schedule_enabled
            if job.interval and enabled:
                scheduled = max(
                    (job.scheduled or job.started) + timedelta(minutes=job.interval),
                    timezone.now() + timedelta(minutes=1),
                )
                timeout = SyncService().worker_timeout
                cls.enqueue(instance=state, name=job.name, user=job.user,
                            schedule_at=scheduled, interval=job.interval,
                            queue_name=QUEUE_NAME, job_timeout=timeout, **kwargs)

    def execute_run(self, include_assetexplorer=True, mode="pipeline", target_ip="", target_family=""):
        from .configuration import ConfigurationService
        existing = SyncRun.objects.filter(job=self.job).first()
        if existing is not None:
            # Reuse the live Job instance so job.log(...) entries are saved by job.terminate().
            existing.job = self.job
            return existing
        kwargs = dict(
            trigger="scheduled" if self.job.interval else "manual",
            job=self.job,
            configuration_revision=ConfigurationService().current(),
            assetexplorer_state="pending" if include_assetexplorer else "skipped",
        )
        if mode != "pipeline":
            kwargs["stage"] = mode
        if target_ip:
            kwargs["target_ip"] = target_ip
        if target_family:
            kwargs["target_family"] = target_family
        return SyncRun.objects.create(**kwargs)

    def run(self, *args, include_assetexplorer=True, mode="pipeline",
            target_ip="", target_family="", **kwargs):
        run = self.execute_run(
            include_assetexplorer=include_assetexplorer,
            mode=mode, target_ip=target_ip, target_family=target_family)
        try:
            result = self.service.execute(run)
        except KeyboardInterrupt:
            run.finish("cancelled", "Synchronization cancelled")
            raise JobFailed()
        except Exception as exc:
            from netbox_sync.report import sanitize_text
            run.finish("failed", f"Synchronization execution error: {type(exc).__name__}")
            raise JobFailed() from exc
        if not result.succeeded:
            run.finish(result.status, result.summary)
            raise JobFailed()


class SyncTestJob(JobRunner):
    class Meta:
        name = "NetBox synchronization connection test"

    queue_name = QUEUE_NAME
    job_timeout = 60

    def __init__(self, job):
        super().__init__(job)
        self.service = ConnectionTestService()

    def run(self, connection_test_id=None, **kwargs):
        from .models import SyncConnectionTest
        try:
            check = SyncConnectionTest.objects.select_related("revision", "job").get(
                pk=connection_test_id)
        except SyncConnectionTest.DoesNotExist:
            raise JobFailed() from None
        try:
            self.service.execute(check)
        except Exception:
            raise JobFailed() from None
        if check.status != "succeeded":
            raise JobFailed()
        return None


class SyncActivationJob(JobRunner):
    class Meta:
        name = "NetBox synchronization configuration activation"

    queue_name = QUEUE_NAME
    job_timeout = 300

    def __init__(self, job):
        super().__init__(job)
        self.service = None

    def run(self, revision_uuid=None, activation_id=None, **kwargs):
        from .configuration import ActivationError, ConfigurationService
        from .models import SyncConfigurationActivation, SyncConfigurationRevision
        from django.utils import timezone
        try:
            if activation_id is not None:
                activation = SyncConfigurationActivation.objects.get(pk=activation_id)
                revision = activation.revision
            else:
                revision = SyncConfigurationRevision.objects.get(uuid=revision_uuid)
        except (SyncConfigurationActivation.DoesNotExist, SyncConfigurationRevision.DoesNotExist):
            raise JobFailed()
        try:
            service = self.service or ConfigurationService(worker=True)
            service.activate(revision)
        except ActivationError:
            # The activation service has already persisted its fixed failure
            # outcome and retained the previous current revision.
            raise JobFailed() from None
        except Exception:
            activation = revision.activations.order_by("-pk").first()
            message = "Activation failed"
            if activation is not None:
                activation.status = "failed"
                activation.response = message
                activation.finished_at = timezone.now()
                activation.save(update_fields=("status", "response", "finished_at"))
            from .configuration import _set_revision_status
            _set_revision_status(revision, "failed", message)
            raise JobFailed() from None


class SyncVulnerabilityJob(JobRunner):
    """Independent RQ job executing passive feed ingestion and CVE correlation."""

    class Meta:
        name = "NetBox vulnerability scan"

    queue_name = QUEUE_NAME
    job_timeout = 1800

    def __init__(self, job):
        super().__init__(job)
        from .vuln_services import VulnerabilityService
        self.service = VulnerabilityService()

    @classmethod
    def handle(cls, job, *args, **kwargs):
        try:
            job.start()
            cls(job).run(*args, **kwargs)
            job.terminate()
        except JobFailed:
            logging.getLogger("netbox.jobs").warning("Vulnerability scan job failed")
            job.terminate(status=JobStatusChoices.STATUS_FAILED)
        except Exception as exc:
            from netbox_sync.report import sanitize_text
            error = sanitize_text(f"{type(exc).__name__}: {exc}")
            job.terminate(status=JobStatusChoices.STATUS_ERRORED, error=error)
            if isinstance(exc, JobTimeoutException):
                logging.getLogger("netbox.jobs").error(exc)
        finally:
            state = job.object
            enabled = (
                state is not None
                and hasattr(state, "schedule_enabled")
                and state.schedule_enabled
            )
            if job.interval and enabled:
                scheduled = max(
                    (job.scheduled or job.started) + timedelta(minutes=job.interval),
                    timezone.now() + timedelta(minutes=1),
                )
                cls.enqueue(
                    instance=state,
                    name=job.name,
                    user=job.user,
                    schedule_at=scheduled,
                    interval=job.interval,
                    queue_name=QUEUE_NAME,
                    job_timeout=1800,
                    **kwargs,
                )

    def run(self, scan_run_id=None, **kwargs):
        from .models import VulnerabilityScanRun
        if scan_run_id is not None:
            try:
                scan = VulnerabilityScanRun.objects.get(pk=scan_run_id)
            except VulnerabilityScanRun.DoesNotExist:
                raise JobFailed() from None
        else:
            scan = VulnerabilityScanRun.objects.create(
                trigger="scheduled" if getattr(self.job, "interval", None) else "manual",
                job=self.job,
                status="queued",
            )
        scan.job = self.job
        scan.save(update_fields=("job",))
        try:
            self.service.execute(scan)
        except Exception:
            if scan.status not in ("succeeded", "partial", "failed"):
                scan.finish("failed", "Vulnerability scan execution failed")
            raise JobFailed() from None
        if scan.status == "failed":
            raise JobFailed()


class SyncVulnerabilityProbeJob(JobRunner):
    """Worker-only connectivity check for one VulnerabilitySource."""

    class Meta:
        name = "NetBox vulnerability feed probe"

    queue_name = QUEUE_NAME
    job_timeout = 60

    def __init__(self, job):
        super().__init__(job)
        from .vuln_services import VulnerabilityService
        self.service = VulnerabilityService()

    def run(self, source_uuid=None, **kwargs):
        from .models import VulnerabilitySource
        try:
            source = VulnerabilitySource.objects.select_related(
                "credential", "credential__current_version"
            ).get(uuid=source_uuid)
        except VulnerabilitySource.DoesNotExist:
            raise JobFailed() from None
        ok, _ = self.service.probe_source(source)
        if not ok:
            raise JobFailed()
        return None
