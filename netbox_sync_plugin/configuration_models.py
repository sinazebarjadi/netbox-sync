"""Migration-backed configuration and write-only credential history."""
import uuid

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.db.models import QuerySet
from django.utils import timezone

from .models import PluginActionUrlMixin


class ImmutableQuerySet(QuerySet):
    def update(self, **kwargs):
        raise ValidationError("Immutable history cannot be updated.")

    def delete(self):
        raise ValidationError("Immutable history cannot be deleted.")

    def bulk_update(self, objs, fields, batch_size=None):
        raise ValidationError("Immutable history cannot be updated.")

    def bulk_create(self, objs, *args, **kwargs):
        if kwargs.get("update_conflicts"):
            raise ValidationError("Immutable history cannot be updated.")
        return super().bulk_create(objs, *args, **kwargs)


class ImmutableModel(models.Model):
    objects = ImmutableQuerySet.as_manager()

    class Meta:
        abstract = True

    def save(self, *args, **kwargs):
        if self.pk and type(self).objects.filter(pk=self.pk).exists():
            raise ValidationError("Immutable history cannot be updated.")
        return super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValidationError("Immutable history cannot be deleted.")


class SyncConfigurationRevision(ImmutableModel, PluginActionUrlMixin):
    _plugin_action_name = "configuration_history"
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    number = models.PositiveBigIntegerField(unique=True)
    schema_version = models.PositiveSmallIntegerField(default=1)
    payload = models.JSONField(default=dict)
    credential_versions = models.ManyToManyField(
        "SyncCredentialVersion", blank=True, related_name="configuration_revisions")
    secret_versions = models.JSONField(default=dict)
    catalog_payload = models.JSONField(default=dict, blank=True)
    credential_names = models.JSONField(default=list)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    created_at = models.DateTimeField(default=timezone.now)
    source = models.CharField(max_length=20, choices=(
        ("form", "Form"), ("import", "Environment import"), ("clone", "Revision clone"),
        ("catalog", "Object catalog")), default="form")
    status = models.CharField(max_length=20, choices=(
        ("pending", "Pending"), ("active", "Active"), ("failed", "Failed"),
        ("superseded", "Superseded")), default="pending")
    activation_error = models.CharField(max_length=500, blank=True)

    class Meta:
        ordering = ("-number",)

    @property
    def pending(self):
        return self.status == "pending"

    def __str__(self):
        return f"Configuration revision {self.number}"


class SyncCredential(models.Model):
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField(max_length=150, unique=True)
    kind = models.CharField(max_length=30, choices=(
        ("username_password", "Username and password"),
        ("api_token", "API token"), ("api_key", "API key")), default="username_password")
    current_version = models.ForeignKey("SyncCredentialVersion", null=True, blank=True,
                                       on_delete=models.PROTECT, related_name="+")
    created_at = models.DateTimeField(default=timezone.now)
    replaced_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return self.name


class SyncCredentialVersion(ImmutableModel):
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    credential = models.ForeignKey(SyncCredential, on_delete=models.PROTECT,
                                   related_name="versions")
    key_id = models.CharField(max_length=100)
    ciphertext = models.TextField()
    structured = models.BooleanField(default=False)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")

    class Meta:
        ordering = ("-created_at", "-pk")

    def __str__(self):
        return f"{self.credential.name} credential version"

    def __repr__(self):
        return f"<SyncCredentialVersion: {self.credential.name}, key_id={self.key_id}>"

    def reencrypt(self, key_id, ciphertext):
        """Rotation-only envelope update, used inside the audited key service."""
        from django.db import connection
        with connection.cursor() as cursor:
            cursor.execute(
                f'UPDATE "{self._meta.db_table}" '
                'SET "key_id" = %s, "ciphertext" = %s WHERE "id" = %s',
                [key_id, ciphertext, self.pk])


class SyncConfigurationState(models.Model):
    netbox_credential = models.ForeignKey(SyncCredential, null=True, blank=True,
                                         on_delete=models.PROTECT, related_name="netbox_states")
    assetexplorer_credential = models.ForeignKey(SyncCredential, null=True, blank=True,
                                                on_delete=models.PROTECT,
                                                related_name="assetexplorer_states")
    vcenter_credential = models.ForeignKey(SyncCredential, null=True, blank=True,
                                          on_delete=models.PROTECT,
                                          related_name="vcenter_states")
    key = models.CharField(max_length=32, unique=True, default="default")
    current_revision = models.ForeignKey(SyncConfigurationRevision, null=True, blank=True,
                                        on_delete=models.PROTECT, related_name="+")

    class Meta:
        constraints = [models.CheckConstraint(condition=models.Q(key="default"),
                                              name="sync_configuration_singleton")]


class SyncConfigurationActivation(models.Model):
    job = models.ForeignKey("core.Job", null=True, blank=True,
                            on_delete=models.SET_NULL, related_name="+")
    revision = models.ForeignKey(SyncConfigurationRevision, on_delete=models.PROTECT,
                                 related_name="activations")
    status = models.CharField(max_length=20, choices=(
        ("queued", "Queued"), ("running", "Running"), ("succeeded", "Succeeded"),
        ("failed", "Failed")), default="queued")
    response = models.CharField(max_length=500, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True, blank=True)


class SyncConfigurationEvent(models.Model):
    revision = models.ForeignKey(SyncConfigurationRevision, null=True, blank=True,
                                 on_delete=models.PROTECT, related_name="events")
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                              on_delete=models.SET_NULL, related_name="+")
    kind = models.CharField(max_length=40)
    message = models.CharField(max_length=500)
    created_at = models.DateTimeField(default=timezone.now)


class SyncConnectionTest(PluginActionUrlMixin, models.Model):
    _plugin_action_name = "connection_tests"
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    job = models.ForeignKey("core.Job", null=True, blank=True,
                            on_delete=models.SET_NULL, related_name="+")
    requester = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                  on_delete=models.SET_NULL, related_name="+")
    revision = models.ForeignKey(SyncConfigurationRevision, null=True, blank=True,
                                 on_delete=models.PROTECT, related_name="connection_tests")
    credential_versions = models.JSONField(default=dict)
    target = models.CharField(max_length=40)
    addresses = models.JSONField(default=list)
    status = models.CharField(max_length=20, choices=(
        ("queued", "Queued"), ("running", "Running"), ("succeeded", "Succeeded"),
        ("failed", "Failed"), ("unsupported", "Unsupported")), default="queued")
    summary = models.CharField(max_length=500, blank=True)
    durations = models.JSONField(default=dict)
    created_at = models.DateTimeField(default=timezone.now)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"Connection test {self.target}"
