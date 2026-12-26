"""Worker-side vulnerability feed ingestion, correlation, scheduling, and triage."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, time as dt_time, timedelta, timezone as dt_timezone
from decimal import Decimal
from email.utils import parsedate_to_datetime
import logging
import os
import re
from urllib.parse import quote, urlsplit, urlunsplit

from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime

from netbox_sync.locking import RedisExecutionLock, RedisLockError
from netbox_sync.report import sanitize_text
from netbox_sync.vuln import (
    correlate_advisory,
    extract_fingerprints,
    normalize_advisory_ranges,
)
from netbox_sync.vuln.matcher import FingerprintIndex
from netbox_sync.vuln.feeds import (
    DEFAULT_FEED_URLS, fetch_broadcom_vmsa, fetch_cisco_psirt, fetch_cisa_kev,
    fetch_debian_tracker, fetch_fortinet_psirt, fetch_hikvision_psirt,
    fetch_hpe_bulletin, fetch_microsoft_msrc, fetch_mikrotik_rss, fetch_nvd_api,
    fetch_osv_api, fetch_paloalto_api, fetch_redhat_sec, fetch_ubuntu_usn,
    fetch_ubiquiti_sec, fetch_vendor_feed, probe_feed,
)
from .constants import QUEUE_NAME
from .services import _scheduling_lock
from .vuln_models import (
    DeviceVulnerability, VulnerabilityAdvisory, VulnerabilityScanRun,
    VulnerabilitySource, VulnerabilityState,
)

logger = logging.getLogger("netbox_sync_plugin.vuln")

_CONFIDENCE_RANK = {"exact_cpe": 4, "version_range": 3, "os_family": 2, "model_only": 1}
_ACTIVE_FINDING_STATUSES = ("open", "acknowledged")
_PROXY_CREDS_RE = re.compile(r"(https?|socks5h?)://[^/\s@]+@", re.IGNORECASE)


def _scrub_proxy_secrets(text):
    return sanitize_text(_PROXY_CREDS_RE.sub(r"\1://[redacted]@", str(text or "")))


def _parse_advisory_timestamp(raw):
    text = str(raw or "").strip()
    if not text:
        return None
    dt = parse_datetime(text)
    if dt is None:
        d = parse_date(text)
        if d is not None:
            dt = datetime.combine(d, dt_time.min, tzinfo=dt_timezone.utc)
    if dt is None:
        try:
            dt = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            dt = None
    if dt is None:
        return None
    if timezone.is_naive(dt):
        dt = timezone.make_aware(dt, dt_timezone.utc)
    return dt


def _role_name(record):
    role = getattr(record, "role", None) or getattr(record, "device_role", None)
    return str(getattr(role, "name", "") or role or "").strip()


def _model_label(record):
    dt = getattr(record, "device_type", None)
    if dt is not None:
        return str(getattr(dt, "model", "") or dt or "").strip()
    plat = getattr(record, "platform", None)
    return str(getattr(plat, "name", "") or plat or "").strip()


def _default_inventory_fetcher():
    """Load NetBox Device and VirtualMachine records inside the Django worker or via REST."""
    try:
        from dcim.models import Device
        from virtualization.models import VirtualMachine

        devices = list(
            Device.objects.select_related(
                "device_type__manufacturer", "role", "site", "platform", "primary_ip4"
            ).all()
        )
        vms = list(
            VirtualMachine.objects.select_related(
                "role", "site", "platform", "primary_ip4"
            ).all()
        )
        return devices, vms
    except ImportError:
        pass

    import pynetbox
    from .configuration import ConfigurationService
    from .credentials import CredentialStore
    from .models import SyncCredential

    rev = ConfigurationService(worker=True).current()
    payload = rev.payload if rev else {}
    url = str(payload.get("NETBOX_URL") or os.environ.get("NETBOX_URL") or "").strip()
    cred = SyncCredential.objects.filter(name="NETBOX_TOKEN").select_related("current_version").first()
    token = ""
    if cred and cred.current_version_id:
        token = CredentialStore().decrypt(cred.current_version)
    else:
        token = str(os.environ.get("NETBOX_TOKEN") or "").strip()
    if not url or not token:
        return [], []
    nb = pynetbox.api(url, token=token)
    verify = payload.get("NETBOX_VERIFY_TLS", True)
    if not verify:
        nb.http_session.verify = False
    return list(nb.dcim.devices.all()), list(nb.virtualization.virtual_machines.all())


class VulnerabilityService:
    """Manage background vulnerability scans, feed sync, correlation, and triage."""

    def __init__(self, job_runner=None, inventory_fetcher=None, credential_store=None):
        self.job_runner = job_runner
        self.inventory_fetcher = inventory_fetcher or _default_inventory_fetcher
        self.credential_store = credential_store

    def _job_runner(self):
        if self.job_runner is None:
            from .jobs import SyncVulnerabilityJob
            self.job_runner = SyncVulnerabilityJob
        return self.job_runner

    @staticmethod
    def get_state():
        state, _ = VulnerabilityState.objects.get_or_create(
            key="default",
            defaults={
                "schedule_enabled": False,
                "interval_minutes": 720,
                "min_confidence": "version_range",
                "retention_runs": 60,
            },
        )
        return state

    @property
    def worker_timeout(self):
        return 1800

    def has_active_scan(self):
        return VulnerabilityScanRun.objects.filter(status__in=("queued", "running")).first()

    def cancel_queued_scan(self, scan_id, requester, confirm):
        """Cancel a queued VulnerabilityScanRun and remove its pending RQ job cleanly."""
        if confirm is not True:
            raise ValidationError("Explicit confirmation is required to cancel a vulnerability scan.")
        with _scheduling_lock(), transaction.atomic():
            scan = VulnerabilityScanRun.objects.select_for_update().filter(pk=scan_id).first()
            if scan is None or scan.status != "queued":
                return scan
            pending_job = scan.job
            scan.finish("cancelled", f"Cancelled by {getattr(requester, 'username', 'operator')}.")
        if pending_job is not None and getattr(pending_job, "status", None) in ("pending", "scheduled"):
            try:
                pending_job.delete()
            except Exception:
                pass
        return scan

    def acquire_lock(self):
        from django_rq import get_connection
        lock = RedisExecutionLock(get_connection(QUEUE_NAME), key="netbox-sync:vuln-scan")
        if not lock.acquire():
            raise RedisLockError("Another vulnerability scan owns the execution lock")
        return lock

    def next_scheduled_scan(self, state):
        if state is None:
            return None
        try:
            jobs = [
                job
                for job in self._job_runner().get_jobs(state)
                if getattr(job, "interval", None)
                and getattr(job, "status", None) in ("pending", "scheduled")
                and getattr(job, "scheduled", None)
            ]
            return min(jobs, key=lambda job: job.scheduled).scheduled if jobs else None
        except Exception:
            return None

    def enqueue_manual(self, requester, confirm, *, trigger="manual"):
        if confirm is not True:
            raise ValidationError("Explicit confirmation is required to run a vulnerability scan.")
        scan = None
        try:
            with _scheduling_lock(), transaction.atomic():
                existing = VulnerabilityScanRun.objects.select_for_update().filter(
                    status__in=("queued", "running")
                ).first()
                if existing:
                    existing.newly_enqueued = False
                    return existing
                state = self.get_state()
                scan = VulnerabilityScanRun.objects.create(
                    trigger=trigger, requester=requester, status="queued"
                )
                job = self._job_runner().enqueue(
                    instance=state,
                    user=requester,
                    queue_name=QUEUE_NAME,
                    job_timeout=self.worker_timeout,
                    scan_run_id=scan.pk,
                )
                scan.job = job
                scan.save(update_fields=("job",))
        except Exception as exc:
            if scan is None:
                raise
            scan.finish(
                "failed",
                sanitize_text(f"Vulnerability scan could not be queued: {type(exc).__name__}: {exc}"),
            )
            scan.newly_enqueued = False
            return scan
        scan.newly_enqueued = True
        return scan

    def reconcile_schedule(self, state):
        runner = self._job_runner()
        if not state.schedule_enabled:
            with _scheduling_lock():
                for job in runner.get_jobs(state):
                    if getattr(job, "interval", None) and job.status in ("pending", "scheduled"):
                        job.delete()
            state.last_enqueue_error = ""
            state.save(update_fields=("last_enqueue_error",))
            return None
        try:
            with _scheduling_lock(), transaction.atomic():
                original_get_jobs = runner.get_jobs

                def recurring_jobs(instance=None):
                    return original_get_jobs(instance).filter(interval__isnull=False)

                runner.get_jobs = recurring_jobs
                try:
                    job = runner.enqueue_once(
                        instance=state,
                        interval=state.interval_minutes,
                        queue_name=QUEUE_NAME,
                        job_timeout=self.worker_timeout,
                    )
                finally:
                    runner.get_jobs = original_get_jobs
        except Exception as exc:
            state.last_enqueue_error = sanitize_text(
                f"Vulnerability scheduling failed: {type(exc).__name__}: {exc}"
            )
            state.save(update_fields=("last_enqueue_error",))
            return None
        state.last_enqueue_error = ""
        state.save(update_fields=("last_enqueue_error",))
        return job

    def _decrypt_source_secret(self, source):
        if not source.credential_id or not source.credential.current_version_id:
            return {}
        from .credentials import CredentialStore
        store = self.credential_store or CredentialStore()
        return store.decrypt_parts(source.credential.current_version)

    def _resolve_proxy(self, source):
        """Return per-source proxy URL or global VulnerabilityState proxy with decrypted auth."""
        if source and source.proxy_url:
            return source.proxy_url
        state = self.get_state()
        raw_proxy = (state.proxy_url or "").strip()
        if not raw_proxy or not state.proxy_credential_id:
            return raw_proxy
        cred = state.proxy_credential
        if not cred or not cred.current_version_id:
            return raw_proxy
        from .credentials import CredentialStore
        store = self.credential_store or CredentialStore()
        parts = store.decrypt_parts(cred.current_version)
        user = parts.get("username") or ""
        pwd = parts.get("password") or ""
        if not (user and pwd):
            return raw_proxy
        parsed = urlsplit(raw_proxy)
        host_port = parsed.netloc.rsplit("@", 1)[-1]
        auth_netloc = f"{quote(user, safe='')}:{quote(pwd, safe='')}@{host_port}"
        return urlunsplit((parsed.scheme, auth_netloc, parsed.path, parsed.query, parsed.fragment))

    def _resolve_nvd_api_key(self, source, secrets):
        key = secrets.get("value", "")
        if key:
            return key
        url = (source.url or DEFAULT_FEED_URLS.get(source.provider, "")).lower()
        if source.provider not in ("fortinet_psirt", "broadcom_vmsa", "hpe_bulletin", "hikvision_psirt", "ubiquiti_sec"):
            return ""
        if "services.nvd.nist.gov" not in url and source.provider != "hpe_bulletin":
            return ""
        nvd_src = VulnerabilitySource.objects.filter(provider="nvd_api", credential__isnull=False).first()
        if nvd_src:
            return self._decrypt_source_secret(nvd_src).get("value", "")
        return ""

    def _fetch_source(self, source, fingerprints):
        secrets = self._decrypt_source_secret(source)
        provider = source.provider
        url = source.url or DEFAULT_FEED_URLS.get(provider, "")
        kwargs = {
            "verify_tls": source.verify_tls,
            "proxy_url": self._resolve_proxy(source),
        }
        if provider == "cisa_kev":
            return fetch_cisa_kev(url, **kwargs)
        if provider == "nvd_api":
            return fetch_nvd_api(
                url,
                api_key=secrets.get("value", ""),
                fingerprints=fingerprints,
                last_cursor=source.last_cursor,
                **kwargs,
            )
        if provider == "cisco_psirt":
            return fetch_cisco_psirt(
                url,
                client_id=secrets.get("username", ""),
                client_secret=secrets.get("password", ""),
                **kwargs,
            )
        if provider == "vendor_feed":
            return fetch_vendor_feed(url, api_token=secrets.get("value", ""), **kwargs)
        if provider == "osv_api":
            return fetch_osv_api(url, fingerprints=fingerprints, **kwargs)
        nvd_cna_fetchers = {
            "fortinet_psirt": fetch_fortinet_psirt,
            "broadcom_vmsa": fetch_broadcom_vmsa,
            "hpe_bulletin": fetch_hpe_bulletin,
            "hikvision_psirt": fetch_hikvision_psirt,
            "ubiquiti_sec": fetch_ubiquiti_sec,
        }
        if provider in nvd_cna_fetchers:
            return nvd_cna_fetchers[provider](
                url,
                api_key=self._resolve_nvd_api_key(source, secrets),
                **kwargs,
            )
        simple_fetchers = {
            "paloalto_api": fetch_paloalto_api,
            "mikrotik_rss": fetch_mikrotik_rss,
            "microsoft_msrc": fetch_microsoft_msrc,
            "redhat_sec": fetch_redhat_sec,
            "ubuntu_usn": fetch_ubuntu_usn,
            "debian_tracker": fetch_debian_tracker,
        }
        fn = simple_fetchers.get(provider)
        if fn is not None:
            return fn(url, **kwargs)
        raise ValueError(f"Unsupported vulnerability feed provider '{provider}'")

    def probe_source(self, source):
        """Perform an explicit read-only connectivity check for one saved feed."""
        secrets = self._decrypt_source_secret(source)
        resolved_proxy = self._resolve_proxy(source)
        api_key = self._resolve_nvd_api_key(source, secrets) if not secrets.get("value") else secrets.get("value", "")
        try:
            status_val, message = probe_feed(
                source.provider,
                source.url,
                api_key=api_key,
                client_id=secrets.get("username", ""),
                client_secret=secrets.get("password", ""),
                verify_tls=source.verify_tls,
                proxy_url=resolved_proxy,
            )
        except Exception as exc:
            status_val = "failed"
            message = _scrub_proxy_secrets(f"{type(exc).__name__}: {exc}")
        clean_msg = _scrub_proxy_secrets(message)[:500]
        source.last_status = "ok" if status_val == "succeeded" else "error"
        source.last_message = clean_msg
        source.last_synced_at = timezone.now()
        source.save(update_fields=("last_status", "last_message", "last_synced_at"))
        return status_val == "succeeded", clean_msg

    @staticmethod
    def _upsert_advisory(record, advisory_by_cve=None):
        score = None
        if record.cvss_score is not None:
            try:
                score = Decimal(str(round(float(record.cvss_score), 1)))
            except Exception:
                score = None
        if advisory_by_cve is not None:
            existing = advisory_by_cve.get(record.cve_id)
        else:
            existing = VulnerabilityAdvisory.objects.filter(cve_id=record.cve_id).first()
        pub_dt = _parse_advisory_timestamp(record.published_at)
        mod_dt = _parse_advisory_timestamp(record.modified_at)
        defaults = {
            "summary": sanitize_text(record.summary or "")[:1000],
            "severity": record.severity or "unknown",
            "cvss_score": score,
            "is_kev": bool(record.is_kev),
            "published_at": pub_dt,
            "modified_at": mod_dt,
            "source_provider": record.provider or "",
            "reference_url": (record.reference_url or "")[:500],
            "remediation": sanitize_text(record.fixed_version or "")[:1000],
            "affected_ranges": normalize_advisory_ranges(record.cve_id, record.affected_ranges),
        }
        if existing is None:
            created = VulnerabilityAdvisory.objects.create(cve_id=record.cve_id, **defaults)
            if advisory_by_cve is not None:
                advisory_by_cve[record.cve_id] = created
            return created
        changed = False
        if defaults["is_kev"] and not existing.is_kev:
            existing.is_kev = True
            existing.severity = "critical"
            changed = True
        if defaults["cvss_score"] is not None and existing.cvss_score is None:
            existing.cvss_score = defaults["cvss_score"]
            existing.severity = defaults["severity"]
            changed = True
        has_new_bounds = any(
            isinstance(r, dict) and any(
                r.get(k) for k in (
                    "version", "version_start_including", "version_start_excluding",
                    "version_end_including", "version_end_excluding",
                )
            )
            for r in (defaults["affected_ranges"] or ())
        )
        has_old_bounds = any(
            isinstance(r, dict) and any(
                r.get(k) for k in (
                    "version", "version_start_including", "version_start_excluding",
                    "version_end_including", "version_end_excluding",
                )
            )
            for r in (existing.affected_ranges or ())
        )
        if defaults["affected_ranges"] and (
            (has_new_bounds and defaults["source_provider"] != "cisa_kev" and defaults["affected_ranges"] != existing.affected_ranges)
            or (not has_old_bounds and len(defaults["affected_ranges"]) >= len(existing.affected_ranges or ()))
        ):
            existing.affected_ranges = defaults["affected_ranges"]
            changed = True
        if defaults["summary"] and len(defaults["summary"]) > len(existing.summary or ""):
            existing.summary = defaults["summary"]
            changed = True
        if defaults["remediation"] and not existing.remediation:
            existing.remediation = defaults["remediation"]
            changed = True
        if defaults["reference_url"] and not existing.reference_url:
            existing.reference_url = defaults["reference_url"]
            changed = True
        if mod_dt and (existing.modified_at is None or mod_dt > existing.modified_at):
            existing.modified_at = mod_dt
            changed = True
        if changed:
            existing.save()
        return existing

    def execute(self, scan, *, use_lock=True):
        """Sync enabled feeds, correlate against NetBox inventory, and persist findings."""
        lock = None
        if use_lock:
            try:
                lock = self.acquire_lock()
            except RedisLockError as exc:
                msg = sanitize_text(str(exc))
                scan.finish("failed", msg)
                return scan

        now = timezone.now()
        scan.status = "running"
        scan.started_at = now
        scan.save(update_fields=("status", "started_at"))

        try:
            state = self.get_state()
            min_confidence = state.min_confidence or "version_range"

            devices, vms = self.inventory_fetcher()
            meta_by_obj = {}
            for d in devices:
                oid = int(getattr(d, "id", 0) or 0)
                if oid:
                    meta_by_obj[("device", oid)] = {
                        "role": _role_name(d),
                        "model": _model_label(d),
                    }
            for vm in vms:
                oid = int(getattr(vm, "id", 0) or 0)
                if oid:
                    meta_by_obj[("vm", oid)] = {
                        "role": _role_name(vm),
                        "model": _model_label(vm),
                    }
            fingerprints = extract_fingerprints(devices=devices, vms=vms)
            scanned_objects = {
                ("device" if fp.object_type == "device" else "vm", fp.object_id)
                for fp in fingerprints
                if fp.object_id
            }

            sources = list(
                VulnerabilitySource.objects.filter(enabled=True)
                .select_related("credential", "credential__current_version")
            )
            feeds_synced = 0
            feeds_failed = 0
            advisories_ingested = 0
            advisory_source_map = {}
            advisory_by_cve = {a.cve_id: a for a in VulnerabilityAdvisory.objects.all()}

            def _fetch_job_spec(src):
                secrets = self._decrypt_source_secret(src)
                provider = src.provider
                url = src.url or DEFAULT_FEED_URLS.get(provider, "")
                verify_tls = src.verify_tls
                proxy_url = self._resolve_proxy(src)
                api_key = (
                    secrets.get("value", "")
                    if provider in ("nvd_api", "vendor_feed")
                    else self._resolve_nvd_api_key(src, secrets)
                )
                return {
                    "src": src,
                    "provider": provider,
                    "url": url,
                    "verify_tls": verify_tls,
                    "proxy_url": proxy_url,
                    "secrets": secrets,
                    "api_key": api_key,
                    "last_cursor": src.last_cursor,
                }

            def _run_fetch_job(spec):
                provider = spec["provider"]
                url = spec["url"]
                kwargs = {"verify_tls": spec["verify_tls"], "proxy_url": spec["proxy_url"]}
                secrets = spec["secrets"]
                if provider == "cisa_kev":
                    return fetch_cisa_kev(url, **kwargs)
                if provider == "nvd_api":
                    return fetch_nvd_api(
                        url, api_key=spec["api_key"], fingerprints=fingerprints,
                        last_cursor=spec["last_cursor"], **kwargs,
                    )
                if provider == "cisco_psirt":
                    return fetch_cisco_psirt(
                        url, client_id=secrets.get("username", ""),
                        client_secret=secrets.get("password", ""), **kwargs,
                    )
                if provider == "vendor_feed":
                    return fetch_vendor_feed(url, api_token=spec["api_key"], **kwargs)
                if provider == "osv_api":
                    return fetch_osv_api(url, fingerprints=fingerprints, **kwargs)
                nvd_cna_fetchers = {
                    "fortinet_psirt": fetch_fortinet_psirt,
                    "broadcom_vmsa": fetch_broadcom_vmsa,
                    "hpe_bulletin": fetch_hpe_bulletin,
                    "hikvision_psirt": fetch_hikvision_psirt,
                    "ubiquiti_sec": fetch_ubiquiti_sec,
                }
                if provider in nvd_cna_fetchers:
                    return nvd_cna_fetchers[provider](url, api_key=spec["api_key"], **kwargs)
                simple_fetchers = {
                    "paloalto_api": fetch_paloalto_api,
                    "mikrotik_rss": fetch_mikrotik_rss,
                    "microsoft_msrc": fetch_microsoft_msrc,
                    "redhat_sec": fetch_redhat_sec,
                    "ubuntu_usn": fetch_ubuntu_usn,
                    "debian_tracker": fetch_debian_tracker,
                }
                fn = simple_fetchers.get(provider)
                if fn is not None:
                    return fn(url, **kwargs)
                raise ValueError(f"Unsupported vulnerability feed provider '{provider}'")

            def _apply_fetch_result(src, records, cursor, exc):
                nonlocal feeds_synced, feeds_failed, advisories_ingested
                if exc is not None:
                    feeds_failed += 1
                    src.last_synced_at = timezone.now()
                    src.last_status = "error"
                    src.last_message = _scrub_proxy_secrets(f"{type(exc).__name__}: {exc}")[:500]
                    src.save(update_fields=("last_synced_at", "last_status", "last_message"))
                    logger.warning("Vulnerability source %s failed: %s", src.name, src.last_message)
                    return
                for rec in records:
                    adv = self._upsert_advisory(rec, advisory_by_cve=advisory_by_cve)
                    advisories_ingested += 1
                    advisory_source_map.setdefault(adv.pk, src)
                src.last_cursor = str(cursor or "")[:120]
                src.last_synced_at = timezone.now()
                src.last_status = "ok"
                src.last_message = f"Synced {len(records)} advisory record(s)."
                src.save(update_fields=("last_cursor", "last_synced_at", "last_status", "last_message"))
                feeds_synced += 1

            custom_fetch = type(self)._fetch_source is not VulnerabilityService._fetch_source
            if custom_fetch or len(sources) <= 1:
                for src in sources:
                    try:
                        records, cursor = self._fetch_source(src, fingerprints)
                        _apply_fetch_result(src, records, cursor, None)
                    except Exception as exc:
                        _apply_fetch_result(src, None, None, exc)
            else:
                specs = [_fetch_job_spec(src) for src in sources]
                nvd_specs = [
                    sp for sp in specs
                    if sp["provider"] == "nvd_api" or "services.nvd.nist.gov" in (sp["url"] or "").lower()
                ]
                parallel_specs = [sp for sp in specs if sp not in nvd_specs]
                parallel_results = {}
                ex = ThreadPoolExecutor(max_workers=min(4, len(parallel_specs))) if parallel_specs else None
                try:
                    fut_map = {ex.submit(_run_fetch_job, sp): sp for sp in parallel_specs} if ex else {}
                    for sp in nvd_specs:
                        try:
                            recs, cur = _run_fetch_job(sp)
                            _apply_fetch_result(sp["src"], recs, cur, None)
                        except Exception as exc:
                            _apply_fetch_result(sp["src"], None, None, exc)
                    for fut in as_completed(fut_map):
                        sp = fut_map[fut]
                        try:
                            recs, cur = fut.result()
                            parallel_results[sp["src"].pk] = (recs, cur, None)
                        except Exception as exc:
                            parallel_results[sp["src"].pk] = (None, None, exc)
                finally:
                    if ex is not None:
                        ex.shutdown(wait=True)
                for sp in parallel_specs:
                    recs, cur, exc = parallel_results[sp["src"].pk]
                    _apply_fetch_result(sp["src"], recs, cur, exc)

            index = FingerprintIndex(fingerprints)
            findings_by_key = {
                (item.advisory_id, item.object_kind, item.netbox_object_id): item
                for item in DeviceVulnerability.objects.all().iterator()
            }
            all_advisories = list(VulnerabilityAdvisory.objects.exclude(affected_ranges=[]))
            matched_keys = set()
            findings_new = 0
            scan_ts = timezone.now()
            adv_to_update = []
            to_create = []
            to_update_map = {}

            for adv in all_advisories:
                raw_ranges = adv.affected_ranges or []
                if not raw_ranges:
                    continue
                ranges = normalize_advisory_ranges(adv.cve_id, raw_ranges)
                if ranges != raw_ranges:
                    adv.affected_ranges = ranges
                    adv_to_update.append(adv)
                for fp in index.candidates(ranges):
                    matched, conf = correlate_advisory(
                        ranges, fp, min_confidence=min_confidence
                    )
                    if not matched:
                        continue
                    kind = "device" if fp.object_type == "device" else "vm"
                    key = (adv.pk, kind, fp.object_id)
                    if key in matched_keys:
                        continue
                    matched_keys.add(key)
                    meta = meta_by_obj.get((kind, fp.object_id), {})
                    existing = findings_by_key.get(key)
                    src = advisory_source_map.get(adv.pk)
                    if existing is None:
                        new_finding = DeviceVulnerability(
                            advisory=adv,
                            source=src,
                            last_scan=scan,
                            object_kind=kind,
                            netbox_object_id=fp.object_id,
                            device_name=fp.device_name[:200],
                            site_name=fp.site_name[:120],
                            role_name=meta.get("role", "")[:120],
                            vendor=fp.vendor[:120],
                            model_name=meta.get("model", fp.product)[:150],
                            detected_version=fp.version[:120],
                            match_confidence=conf,
                            status="open",
                            first_seen_at=scan_ts,
                            last_seen_at=scan_ts,
                        )
                        findings_by_key[key] = new_finding
                        to_create.append(new_finding)
                        findings_new += 1
                    else:
                        existing.last_scan = scan
                        existing.last_seen_at = scan_ts
                        existing.device_name = fp.device_name[:200]
                        existing.site_name = fp.site_name[:120]
                        existing.role_name = meta.get("role", "")[:120]
                        existing.vendor = fp.vendor[:120]
                        existing.model_name = meta.get("model", fp.product)[:150]
                        existing.detected_version = fp.version[:120]
                        existing.match_confidence = conf
                        if src is not None:
                            existing.source = src
                        # Reopen a previously auto-mitigated finding if firmware regressed.
                        if existing.status == "mitigated" and existing.triage_note.startswith("Auto-mitigated"):
                            existing.status = "open"
                            existing.triage_note = ""
                            existing.triaged_at = None
                        if existing.pk is not None:
                            to_update_map[existing.pk] = existing

            # Auto-mitigate findings whose device was scanned cleanly or removed from NetBox.
            existing_asset_refs = {
                ("device", int(getattr(d, "id", 0) or 0)) for d in devices if getattr(d, "id", None)
            } | {
                ("vm", int(getattr(vm, "id", 0) or 0)) for vm in vms if getattr(vm, "id", None)
            }
            findings_mitigated = 0
            to_mitigate = []
            if not feeds_failed and (scanned_objects or existing_asset_refs):
                for finding in findings_by_key.values():
                    if finding.status not in _ACTIVE_FINDING_STATUSES or finding.pk is None:
                        continue
                    obj_ref = (finding.object_kind, finding.netbox_object_id)
                    if existing_asset_refs and obj_ref not in existing_asset_refs:
                        finding.status = "mitigated"
                        finding.triaged_at = scan_ts
                        finding.triage_note = "Auto-mitigated: asset was removed from NetBox."
                        to_mitigate.append(finding)
                        findings_mitigated += 1
                        continue
                    if obj_ref not in scanned_objects:
                        if finding.object_kind == "vm":
                            finding.status = "mitigated"
                            finding.triaged_at = scan_ts
                            finding.triage_note = "Auto-mitigated: unverified VM OS configuration fingerprint retired."
                            to_mitigate.append(finding)
                            findings_mitigated += 1
                        continue
                    key = (finding.advisory_id, finding.object_kind, finding.netbox_object_id)
                    if key not in matched_keys:
                        finding.status = "mitigated"
                        finding.triaged_at = scan_ts
                        finding.triage_note = "Auto-mitigated: detected firmware/OS no longer matches advisory."
                        to_mitigate.append(finding)
                        findings_mitigated += 1

            with transaction.atomic():
                if adv_to_update:
                    VulnerabilityAdvisory.objects.bulk_update(
                        adv_to_update, ["affected_ranges"], batch_size=200
                    )
                if to_create:
                    DeviceVulnerability.objects.bulk_create(to_create, batch_size=500)
                if to_update_map:
                    DeviceVulnerability.objects.bulk_update(
                        list(to_update_map.values()),
                        fields=[
                            "last_scan", "last_seen_at", "device_name", "site_name",
                            "role_name", "vendor", "model_name", "detected_version",
                            "match_confidence", "source", "status", "triage_note",
                            "triaged_at",
                        ],
                        batch_size=500,
                    )
                if to_mitigate:
                    DeviceVulnerability.objects.bulk_update(
                        to_mitigate,
                        fields=["status", "triaged_at", "triage_note"],
                        batch_size=500,
                    )

            open_total = DeviceVulnerability.objects.filter(status="open").count()
            scan.feeds_synced = feeds_synced
            scan.feeds_failed = feeds_failed
            scan.devices_scanned = len(scanned_objects)
            scan.advisories_ingested = advisories_ingested
            scan.findings_open = open_total
            scan.findings_new = findings_new
            scan.findings_mitigated = findings_mitigated

            if sources and feeds_synced == 0 and feeds_failed > 0:
                status = "failed"
                summary = f"All {feeds_failed} enabled vulnerability feed(s) failed."
            elif feeds_failed > 0:
                status = "partial"
                summary = (
                    f"Scanned {len(scanned_objects)} asset(s): {open_total} open CVE(s) "
                    f"({findings_new} new, {findings_mitigated} mitigated); {feeds_failed} feed error(s)."
                )
            else:
                status = "succeeded"
                summary = (
                    f"Scanned {len(scanned_objects)} asset(s) across {feeds_synced} feed(s): "
                    f"{open_total} open CVE(s) ({findings_new} new, {findings_mitigated} mitigated)."
                )

            scan.finish(status, summary)
            state.last_scan_at = scan.finished_at
            state.save(update_fields=("last_scan_at",))
            VulnerabilityScanRun.enforce_retention(state.retention_runs)
            return scan
        except Exception as exc:
            scan.finish("failed", sanitize_text(f"Vulnerability scan error: {type(exc).__name__}: {exc}"))
            raise
        finally:
            if lock is not None:
                try:
                    lock.release()
                except Exception:
                    pass
