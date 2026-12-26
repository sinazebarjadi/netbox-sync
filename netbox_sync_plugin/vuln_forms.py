"""Forms for vulnerability scan scheduling and passive advisory feeds."""
from django import forms
from django.core.exceptions import ValidationError

from netbox_sync.vuln.feeds import DEFAULT_FEED_URLS
from .catalog_forms import UUIDModelChoiceField
from .configuration_forms import WriteOnlyPasswordInput
from .models import SyncCredential, VulnerabilitySource
from .vuln_models import (
    VULN_CONFIDENCE_CHOICES, VULN_PROVIDER_CREDENTIAL_KINDS, _validate_http_url,
)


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

    url = forms.URLField(max_length=500, assume_scheme="https",
                         widget=forms.URLInput(attrs={"class": "form-control"}))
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
        if proxy_url:
            _validate_http_url(
                proxy_url,
                label="Proxy URL",
                allow_blank=True,
                allowed_schemes=("http", "https", "socks5", "socks5h"),
            )
        return cleaned


class VulnerabilityProxyForm(forms.Form):
    """Global HTTP/HTTPS/SOCKS5 proxy + write-only username/password for vendor CVE checks."""

    proxy_url = forms.CharField(
        required=False,
        max_length=300,
        label="Vendor Check Proxy URL",
        help_text="Proxy server used by the worker when fetching vendor advisories (e.g. http://proxy.corp:3128).",
        widget=forms.TextInput(attrs={"class": "form-control", "placeholder": "http://proxy.corp:3128"}),
    )
    proxy_username = forms.CharField(
        required=False,
        max_length=200,
        label="Proxy Username",
        help_text="Stored encrypted in Credentials Vault; leave blank to retain saved proxy username/password.",
        widget=WriteOnlyPasswordInput(attrs={"class": "form-control", "autocomplete": "off"}),
    )
    proxy_password = forms.CharField(
        required=False,
        strip=False,
        max_length=500,
        label="Proxy Password",
        help_text="Write-only proxy password.",
        widget=WriteOnlyPasswordInput(attrs={"class": "form-control", "autocomplete": "new-password"}),
    )
    proxy_credential = UUIDModelChoiceField(
        queryset=SyncCredential.objects.none(),
        required=False,
        empty_label="Use entered username/password above (or no auth)",
        label="Or select existing credential",
        widget=forms.Select(attrs={"class": "form-select"}),
    )
    clear_proxy = forms.BooleanField(
        required=False,
        label="Clear saved proxy URL and unlink proxy authentication",
    )

    def __init__(self, *args, state=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["proxy_credential"].queryset = SyncCredential.objects.filter(
            kind="username_password"
        ).order_by("name")
        if state is not None and not self.is_bound:
            self.fields["proxy_url"].initial = state.proxy_url or ""
            if state.proxy_credential_id:
                self.fields["proxy_credential"].initial = state.proxy_credential

    def clean(self):
        cleaned = super().clean()
        if cleaned.get("clear_proxy"):
            return cleaned
        raw_url = str(cleaned.get("proxy_url") or "").strip()
        if raw_url:
            cleaned["proxy_url"] = _validate_http_url(
                raw_url,
                label="Proxy URL",
                allow_blank=True,
                allowed_schemes=("http", "https", "socks5", "socks5h"),
            )
        user = str(cleaned.get("proxy_username") or "").strip()
        pwd = str(cleaned.get("proxy_password") or "")
        if bool(user) != bool(pwd):
            raise ValidationError("Provide both Proxy Username and Proxy Password, or leave both blank.")
        if (user and pwd) and not raw_url:
            raise ValidationError("Enter a Proxy URL when setting a proxy username and password.")
        return cleaned
