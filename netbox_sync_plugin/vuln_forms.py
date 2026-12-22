"""Forms for vulnerability scan scheduling and passive advisory feeds."""
from django import forms
from django.core.exceptions import ValidationError

from netbox_sync.vuln.feeds import DEFAULT_FEED_URLS
from .catalog_forms import UUIDModelChoiceField
from .models import SyncCredential, VulnerabilitySource
from .vuln_models import VULN_CONFIDENCE_CHOICES, VULN_PROVIDER_CREDENTIAL_KINDS


class VulnerabilityScheduleForm(forms.Form):
    """Independent recurring vulnerability scan schedule and matching policy."""

    schedule_enabled = forms.BooleanField(
        required=False,
        label="Enable automatic background CVE scans",
    )
    interval_minutes = forms.IntegerField(
        min_value=15,
        max_value=10080,
        initial=720,
        label="Scan interval (minutes)",
        widget=forms.NumberInput(attrs={"class": "form-control", "min": "15", "max": "10080"}),
    )
    min_confidence = forms.ChoiceField(
        choices=VULN_CONFIDENCE_CHOICES,
        initial="version_range",
        label="Minimum correlation confidence",
        widget=forms.Select(attrs={"class": "form-select"}),
    )
    retention_runs = forms.IntegerField(
        min_value=5,
        max_value=365,
        initial=60,
        label="Scan run history retention",
        widget=forms.NumberInput(attrs={"class": "form-control", "min": "5", "max": "365"}),
    )


class VulnerabilitySourceForm(forms.ModelForm):
    """Passive advisory feed source with optional UUID-linked write-only credential."""

    credential = UUIDModelChoiceField(
        queryset=SyncCredential.objects.none(),
        required=False,
        empty_label="None (Public / No authentication)",
        label="Authentication credential",
        widget=forms.Select(attrs={"class": "form-select"}),
    )

    class Meta:
        model = VulnerabilitySource
        fields = (
            "name",
            "provider",
            "url",
            "credential",
            "enabled",
            "verify_tls",
            "proxy_url",
        )
        widgets = {
            "name": forms.TextInput(attrs={"class": "form-control"}),
            "provider": forms.Select(attrs={"class": "form-select"}),
            "url": forms.URLInput(attrs={"class": "form-control"}),
            "proxy_url": forms.TextInput(
                attrs={"class": "form-control", "placeholder": "http://proxy.internal:3128"}
            ),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["credential"].queryset = SyncCredential.objects.order_by("name")
        self.fields["url"].required = False

    def clean(self):
        cleaned = super().clean()
        provider = cleaned.get("provider") or (
            self.instance.provider if self.instance and self.instance.pk else ""
        )
        url = str(cleaned.get("url") or "").strip()
        if not url and provider in DEFAULT_FEED_URLS and DEFAULT_FEED_URLS[provider]:
            url = DEFAULT_FEED_URLS[provider]
            cleaned["url"] = url
        if not url:
            self.add_error("url", "Feed URL is required for this provider.")

        cred = cleaned.get("credential")
        allowed = VULN_PROVIDER_CREDENTIAL_KINDS.get(provider, ())
        if cred is not None and allowed and cred.kind not in allowed:
            self.add_error(
                "credential",
                f"Provider requires credential type {', '.join(allowed)}, got '{cred.kind}'.",
            )
        proxy_url = str(cleaned.get("proxy_url") or "").strip()
        if proxy_url and not (proxy_url.startswith("http://") or proxy_url.startswith("https://")):
            raise ValidationError({"proxy_url": "Proxy URL must start with http:// or https://."})
        return cleaned
