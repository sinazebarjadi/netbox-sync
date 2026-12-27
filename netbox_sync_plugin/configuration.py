"""Immutable revision saves, runtime selection and worker-confirmed activation."""
import json

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import transaction
from django.utils import timezone

from .config_schema import (
    PUBLIC_SPECS, SCHEMA_VERSION, SECRET_SPECS, SETTING_SPECS, from_environment,
    normalize, redacted, to_environment, validate,
)
from .constants import QUEUE_NAME
from .credentials import CredentialError, CredentialStore
from .models import (
    SyncCredential, SyncCredentialVersion, SyncConfigurationActivation,
    SyncConfigurationEvent, SyncConfigurationRevision, SyncConfigurationState,
    SyncRun, SyncState,
)
from .services import SyncService, _scheduling_lock


STATE_FIELDS = (
    "schedule_enabled", "interval_minutes", "retention_runs",
    "max_issues_per_run", "issue_message_max_length",
)


class ConfigurationValidationError(ValueError):
    def __init__(self, message, *, errors=None):
        super().__init__(message)
        self.message = message
        self.errors = errors or {}


class ActivationError(Exception):
    """Fixed public lifecycle messages; no driver detail is published."""


def environment_import_guidance():
    return (
        "Run the explicit import in the process whose deployment provides the intended "
        "legacy synchronizer environment. Web and worker environments may differ.")


def _set_revision_status(revision, status, error=""):
    """Lifecycle-only write; canonical payload and references remain immutable."""
    from django.db import connection
    with connection.cursor() as cursor:
        cursor.execute(
            f'UPDATE "{revision._meta.db_table}" SET "status" = %s, '
            '"activation_error" = %s WHERE "id" = %s AND "status" = %s',
            [status, error[:500], revision.pk, revision.status])
    revision.status = status
    revision.activation_error = error[:500]


def queue_activation(activation_id):
    """Post-commit queue boundary, separate from atomic revision creation."""
    activation = SyncConfigurationActivation.objects.get(pk=activation_id)
    revision = activation.revision
    try:
        from .jobs import SyncActivationJob
        job = SyncActivationJob.enqueue(
            instance=SyncService.get_state(), queue_name=QUEUE_NAME, job_timeout=300,
            activation_id=activation.pk)
        activation.job = job
        activation.save(update_fields=("job",))
    except Exception:
        activation.status = "failed"
        activation.response = "Activation could not be queued"
        activation.finished_at = timezone.now()
        activation.save(update_fields=("status", "response", "finished_at"))
        _set_revision_status(revision, "failed", "Activation could not be queued")
        SyncConfigurationEvent.objects.create(
            revision=revision, kind="activation_failed", message="Activation queue insertion failed")


class ConfigurationService:
    def __init__(self, *, sync_service=None, credential_store=None, worker=False):
        self.sync_service = sync_service or (SyncService() if worker else None)
        self.credential_store = credential_store
        self.worker = worker or bool(settings.NETBOX_SYNC_WORKER
                                     if hasattr(settings, "NETBOX_SYNC_WORKER") else False)

    @staticmethod
    def _event(revision, actor, kind, message):
        return SyncConfigurationEvent.objects.create(
            revision=revision, actor=actor, kind=kind, message=message[:500])

    @staticmethod
    def _secret_metadata(values, current=None):
        metadata = {}
        for name in SECRET_SPECS:
            if name in values:
                value = values[name]
                metadata[name] = (bool(value.get("configured", False)) if isinstance(value, dict)
                                  else bool(value))
            elif current is not None:
                previous = current.payload.get(name, {})
                metadata[name] = bool(isinstance(previous, dict) and previous.get("configured"))
            else:
                metadata[name] = False
        return metadata

    @staticmethod
    def version_references(revision):
        """Map an immutable legacy snapshot's logical names to its exact versions."""
        if revision.secret_versions:
            return {name: str(uuid) for name, uuid in revision.secret_versions.items()
                    if name in revision.credential_names}
        versions = {version.credential.name: str(version.uuid)
                    for version in revision.credential_versions.select_related("credential")}
        return {name: versions[name] for name in revision.credential_names if name in versions}

    def current(self):
        configuration, _ = SyncConfigurationState.objects.get_or_create(key="default")
        if configuration.current_revision_id is None:
            return None
        selected = SyncConfigurationRevision.objects.filter(
            pk=configuration.current_revision_id, status="active").first()
        return selected

    def selected_for_run(self, run):
        """Resolve one immutable run selection without mutating worker globals."""
        from netbox_sync.report import sanitize_text

        from .models import SyncConnectionTest
        is_test = isinstance(run, SyncConnectionTest)
        revision_id = (getattr(run, "revision_id", None) if is_test
                       else getattr(run, "configuration_revision_id", None))
        selected_revision = getattr(run, "revision" if is_test else "configuration_revision", None)
        if revision_id is None and selected_revision is None:
            return {}, sanitize_text
        imported_revision = not isinstance(selected_revision, SyncConfigurationRevision)
        try:
            with transaction.atomic():
                relation = "revision" if is_test else "configuration_revision"
                # Lock only the run/check row. PostgreSQL rejects FOR UPDATE on
                # the nullable side of the outer join these relations require.
                selected = ((SyncConnectionTest if is_test else SyncRun).objects
                            .select_for_update().get(pk=run.pk))
                revision = getattr(selected, relation)
                if revision is None or (imported_revision and
                                        revision.uuid != selected_revision.uuid):
                    raise CredentialError
                pinned = dict(selected.credential_versions or {})
                if not pinned:
                    pinned = self.version_references(revision)
                    if set(pinned) != set(revision.credential_names):
                        raise CredentialError
                    selected.credential_versions = pinned
                    selected.save(update_fields=("credential_versions",))
                    run.credential_versions = pinned
                versions = SyncCredentialVersion.objects.filter(
                    uuid__in=pinned.values()).select_related("credential")
                by_uuid = {str(version.uuid): version for version in versions}
                if set(by_uuid) != set(pinned.values()):
                    raise CredentialError
            store = self.credential_store or CredentialStore()
            secrets = {}
            if revision.secret_versions:
                from .catalog import secret_values_for_references
                object_pinned = {name: version_uuid for name, version_uuid in revision.secret_versions.items()
                                 if name in pinned and by_uuid[version_uuid].structured}
                secrets.update(secret_values_for_references(object_pinned))
                legacy_pinned = {name: version_uuid for name, version_uuid in pinned.items()
                                 if not by_uuid[version_uuid].structured}
            else:
                legacy_pinned = pinned
            for name, version_uuid in legacy_pinned.items():
                version = by_uuid[version_uuid]
                if version.credential.name != name:
                    raise CredentialError
                secrets[name] = store.decrypt(version)
        except (CredentialError, ImproperlyConfigured, KeyError):
            raise ActivationError("Selected configuration credentials are unavailable.") from None
        environment, _ = to_environment(revision.payload, secrets)
        environment["_NETBOX_SYNC_MANAGED_KEYS"] = "\0" + "\0".join(SETTING_SPECS)
        secret_values = list(secrets.values())

        from .catalog import CatalogService, family_ports, primary_port_name
        collectors_snap = (revision.catalog_payload or {}).get("collectors") or []
        vcenter_entries, vc_secrets = CatalogService.vcenter_runtime_entries(revision, store)
        if getattr(run, "stage", "") == "vcenter" and getattr(run, "target_ip", ""):
            target_host = str(run.target_ip).strip().lower()
            filtered_vc = [item for item in vcenter_entries if str(item.get("host", "")).lower() == target_host]
            if filtered_vc:
                vcenter_entries = filtered_vc
                environment["VCENTERS"] = ",".join(f"{item['name']}={item['host']}" for item in filtered_vc)
                environment["VCENTER_USER"] = filtered_vc[0]["username"]
                environment["VCENTER_PASS"] = filtered_vc[0]["password"]
        if vcenter_entries:
            environment["NETBOX_SYNC_VCENTERS_JSON"] = json.dumps(vcenter_entries, separators=(",", ":"))
            secret_values.extend(vc_secrets)
        collector_entries, col_secrets = CatalogService.collector_runtime_entries(revision, store)
        if collector_entries:
            environment["NETBOX_SYNC_COLLECTOR_PROFILES_JSON"] = json.dumps(
                collector_entries, separators=(",", ":"))
            secret_values.extend(col_secrets)

        # Support targeted single-source runs in discovery stage and multi-credential CIDR profiles.
        if (getattr(run, "stage", "") == "discovery"
                and getattr(run, "target_family", "") in FAMILY_SPECS
                and getattr(run, "target_ip", "")):
            selected_col = next(
                (item for item in collectors_snap
                 if str(item.get("uuid")) == str(run.target_ip)
                 and item.get("family") == run.target_family),
                None,
            )
            if selected_col is not None:
                for fam, specs in FAMILY_SPECS.items():
                    environment[specs["range"].name] = (
                        ",".join(selected_col.get("addresses") or [])
                        if fam == selected_col["family"] else ""
                    )
                environment["VCENTER_SYNC_ENABLED"] = "false"
                fam = selected_col["family"]
                environment[primary_port_name(fam)] = str(selected_col.get("primary_port") or 443)
                for pname, spec in family_ports(fam).items():
                    if pname != primary_port_name(fam):
                        val = (selected_col.get("additional_ports") or {}).get(pname, spec.default)
                        environment[pname] = str(val)
                ver_uuid = selected_col.get("credential_version_uuid")
                if ver_uuid:
                    ver = SyncCredentialVersion.objects.filter(uuid=ver_uuid).first()
                    if ver is not None and ver.structured:
                        parts = store.decrypt_parts(ver)
                        for spec in FAMILY_SPECS[fam]["credentials"]:
                            key = "password" if spec.name.endswith("_PASS") else "username"
                            if parts.get(key):
                                environment[spec.name] = parts[key]
                                secret_values.append(parts[key])

        def redact(text):
            return sanitize_text(text, secrets=secret_values)

        # The parent-only callback carries values to the generic output boundary;
        # the persisted run retains only their immutable version references.
        redact.redaction_values = tuple(secret_values)
        return environment, redact

    def _request_activation(self, revision, actor):
        return SyncConfigurationActivation.objects.create(
            revision=revision, status="queued", response="Worker activation requested")


    def save(self, values, actor, base_revision, source="form", secret_versions=None,
             catalog_payload=None):
        if base_revision is not None and not isinstance(base_revision, SyncConfigurationRevision):
            base_revision = SyncConfigurationRevision.objects.filter(uuid=base_revision).first()
            if base_revision is None:
                raise ValidationError("Configuration changed since it was opened.")
        normalized = normalize(values)
        with transaction.atomic():
            configuration, _ = SyncConfigurationState.objects.select_for_update().get_or_create(key="default")
            current = SyncConfigurationRevision.objects.filter(pk=configuration.current_revision_id).first()
            expected = base_revision.pk if base_revision is not None else None
            if expected != (current.pk if current is not None else None):
                latest = SyncConfigurationRevision.objects.order_by("-number").first()
                if (latest is None or latest.pk != expected or current is not None
                        or latest.status not in ("pending", "failed")):
                    raise ValidationError("Configuration changed since it was opened.")
                current = latest
            secret_metadata = self._secret_metadata(values, current)
            stored_names = set(SyncCredential.objects.filter(
                current_version__isnull=False).values_list("name", flat=True))
            if source != "catalog":
                for name in SECRET_SPECS:
                    if name not in values and not secret_metadata.get(name) and name in stored_names:
                        secret_metadata[name] = True
            supplied = {name for name, configured in secret_metadata.items() if configured}
            errors = validate(normalized, supplied)
            if errors:
                raise ConfigurationValidationError("Configuration validation failed", errors=errors)
            public = {name: value for name, value in normalized.items() if name in PUBLIC_SPECS}
            payload = {name: public[name] for name in PUBLIC_SPECS}
            payload.update({name: {"configured": configured}
                            for name, configured in secret_metadata.items()})
            credential_names = sorted(supplied)
            if (source not in ("clone", "catalog") and current is not None
                    and current.payload == payload and current.credential_names == credential_names):
                # A credential-only replacement changes write-only storage, not the public
                # configuration. Its next changed save selects the new raw legacy version.
                return current
            number = (SyncConfigurationRevision.objects.order_by("-number").values_list(
                "number", flat=True).first() or 0) + 1
            revision = SyncConfigurationRevision.objects.create(
                number=number, schema_version=SCHEMA_VERSION, payload=payload,
                credential_names=credential_names, created_by=actor, source=source,
                secret_versions=secret_versions or {}, catalog_payload=catalog_payload or {})
            references = list(SyncCredential.objects.select_for_update().filter(
                name__in=credential_names, current_version__isnull=False))
            if secret_versions:
                expected_versions = {str(uuid): name for name, uuid in secret_versions.items()
                                     if name in supplied}
                versions = list(SyncCredentialVersion.objects.select_for_update().filter(
                    uuid__in=expected_versions).select_related("credential"))
                if ({str(version.uuid) for version in versions} != set(expected_versions)
                        or len(expected_versions) != len(set(secret_versions[name] for name in credential_names))):
                    raise ValidationError("Referenced credentials are unavailable.")
                revision.credential_versions.set(versions)
            elif len(references) != len(credential_names):
                raise ValidationError("Referenced credentials are unavailable.")
            else:
                revision.credential_versions.set([credential.current_version for credential in references])
            self._event(revision, actor, "import" if source == "import" else "save",
                        "Configuration revision created")
            scheduling = current is None or any(
                current.payload[name] != payload[name] for name in STATE_FIELDS[:2])
            if scheduling:
                self._request_activation(revision, actor)
                return revision
            operational = SyncService.get_state()
            for name in STATE_FIELDS:
                setattr(operational, name, payload[name])
            operational.save(update_fields=STATE_FIELDS)
            _set_revision_status(current, "superseded")
            _set_revision_status(revision, "active")
            configuration.current_revision = revision
            configuration.save(update_fields=("current_revision",))
            self._event(revision, actor, "activate", "Configuration applied; scheduling unchanged")
        return revision

    def retry_activation(self, revision, actor):
        if self.current() == revision or revision.status not in ("pending", "failed"):
            raise ValidationError("This revision does not require activation.")
        with transaction.atomic():
            references = self.version_references(revision)
            pinned = set(references.values())
            expected = {str(uuid) for uuid in revision.credential_versions.values_list("uuid", flat=True)}
            available = set(SyncCredentialVersion.objects.select_for_update().filter(
                uuid__in=pinned).values_list("uuid", flat=True))
            available = {str(uuid) for uuid in available}
            if (set(references) != set(revision.credential_names) or expected != pinned
                    or available != pinned):
                raise ValidationError("Referenced credentials are unavailable.")
            activation = self._request_activation(revision, actor)
        return activation

    def activate(self, revision):
        if not self.worker:
            raise ActivationError("Activation is available only on the worker.")
        activation = revision.activations.order_by("-pk").first()
        if activation is None:
            activation = self._request_activation(revision, None)
        if revision.status == "active":
            return revision
        if revision.status not in ("pending", "failed"):
            raise ActivationError("Revision cannot be activated.")
        activation.status = "running"
        activation.response = ""
        activation.save(update_fields=("status", "response"))
        state = SyncService.get_state()
        original = {name: getattr(state, name) for name in STATE_FIELDS}
        original_error = state.last_enqueue_error
        configuration = SyncConfigurationState.objects.get(key="default")
        original_revision = configuration.current_revision
        try:
            with _scheduling_lock(), transaction.atomic():
                state = SyncState.objects.select_for_update().get(pk=state.pk)
                configuration = SyncConfigurationState.objects.select_for_update().get(pk=configuration.pk)
                for name in STATE_FIELDS:
                    setattr(state, name, revision.payload[name])
                state.save(update_fields=STATE_FIELDS)
                changed_schedule = original_revision is None or any(
                    original[name] != revision.payload[name] for name in STATE_FIELDS[:2])
            with _scheduling_lock():
                if changed_schedule:
                    self.sync_service.reconcile_schedule(state)
                    if state.last_enqueue_error:
                        raise ActivationError("Schedule reconciliation failed")
            with transaction.atomic():
                _set_revision_status(revision, "active")
                if original_revision is not None:
                    _set_revision_status(original_revision, "superseded")
                configuration.current_revision = revision
                configuration.save(update_fields=("current_revision",))
                activation.status = "succeeded"
                activation.response = "Configuration activated and scheduling reconciled"
                activation.finished_at = timezone.now()
                activation.save(update_fields=("status", "response", "finished_at"))
                self._event(revision, None, "activate", "Worker-confirmed configuration activation")
        except Exception as exc:
            for name, value in original.items():
                setattr(state, name, value)
            state.last_enqueue_error = original_error
            state.save(update_fields=(*STATE_FIELDS, "last_enqueue_error"))
            message = "Schedule reconciliation failed" if isinstance(exc, ActivationError) else "Activation failed"
            _set_revision_status(revision, "failed", message)
            activation.status = "failed"
            activation.response = message
            activation.finished_at = timezone.now()
            activation.save(update_fields=("status", "response", "finished_at"))
            self._event(revision, None, "schedule_failed", message)
            raise ActivationError(message + ".") from None
        return revision

    @staticmethod
    def diff(left, right):
        """Return only recognized public settings and presence-only secrets."""
        left = left.payload if isinstance(left, SyncConfigurationRevision) else left
        left = normalize(left) if isinstance(left, dict) else {}
        result = {}
        for name in sorted(SETTING_SPECS):
            spec = SETTING_SPECS[name]
            if spec.kind == "secret":
                previous = left.get(name, {}) if isinstance(left, dict) else {}
                old = bool(isinstance(previous, dict) and previous.get("configured"))
                submitted = right.get(name)
                new = (submitted if isinstance(submitted, bool) else
                       bool(submitted.get("configured"))
                       if isinstance(submitted, dict) else old) if name in right else old
                old, new = {"configured": old}, {"configured": new}
            else:
                old = left.get(name, spec.default)
                new = normalize(right).get(name, spec.default)
            if old != new:
                result[name] = {"left": old, "right": new}
        return result

    @staticmethod
    def _import_environ(environ):
        normalized = dict(environ)
        for name, spec in PUBLIC_SPECS.items():
            if spec.kind == "cidr-list" and name not in normalized:
                normalized[name] = ""
        return normalized

    @staticmethod
    def import_preview(environ):
        values = from_environment(ConfigurationService._import_environ(environ))
        return [{"name": name, "category": spec.category,
                 "configured": (bool(environ.get(name)) if name in SECRET_SPECS else
                                values.get(name, spec.default) != spec.default)}
                for name, spec in sorted(SETTING_SPECS.items())]

    def environment_import(self, actor, environ):
        if SyncConfigurationRevision.objects.exists():
            raise ConfigurationValidationError(
                "Environment import is available only before the first managed revision.")
        values = from_environment(self._import_environ(environ))
        errors = validate(values, set(values) & SECRET_SPECS.keys())
        if errors:
            message = "Import validation failed: " + ", ".join(sorted(errors))
            self._event(None, actor, "import_failed", message)
            raise ConfigurationValidationError(message, errors=errors)
        try:
            with transaction.atomic():
                if SyncConfigurationRevision.objects.exists():
                    raise ConfigurationValidationError(
                        "Environment import is available only before the first managed revision.")
                for name in sorted(set(values) & SECRET_SPECS.keys()):
                    if self.credential_store is None:
                        self.credential_store = CredentialStore()
                    self.credential_store.replace(name, values[name], actor)
                return self.save(values, actor, base_revision=None, source="import")
        except ConfigurationValidationError as exc:
            if exc.message != "Configuration validation failed":
                raise
        except Exception:
            pass
        self._event(None, actor, "import_failed", "Import credential storage failed")
        raise ConfigurationValidationError("Environment import could not store credentials.") from None
