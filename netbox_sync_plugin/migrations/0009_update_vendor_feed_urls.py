"""Migrate legacy unreachable/HTML vendor feed URLs to working RSS/NVD CNA defaults."""
from django.db import migrations


OLD_TO_NEW_URLS = {
    "fortinet_psirt": (
        "https://filestore.fortinet.com/product-downloads/psirt/fortinet-psirt.rss",
        "https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier=psirt@fortinet.com",
    ),
    "broadcom_vmsa": (
        "https://support.broadcom.com/web/ecx/security-advisory?segment=VC",
        "https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier=security@vmware.com",
    ),
    "hpe_bulletin": (
        "https://support.hpe.com/hpesc/public/api/document/rss?category=security-bulletins",
        "https://support.hpe.com/hpesc/public/api/document/sec_bull_rss_feed",
    ),
    "hikvision_psirt": (
        "https://www.hikvision.com/en/support/cybersecurity/security-advisory/",
        "https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier=hsrc@hikvision.com",
    ),
    "ubiquiti_sec": (
        "https://community.ui.com/rss/security-advisories",
        "https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208",
    ),
}


def update_vendor_feed_urls(apps, schema_editor):
    VulnerabilitySource = apps.get_model("netbox_sync_plugin", "VulnerabilitySource")
    db_alias = schema_editor.connection.alias
    for provider, (old_url, new_url) in OLD_TO_NEW_URLS.items():
        VulnerabilitySource.objects.using(db_alias).filter(
            provider=provider,
            url=old_url,
        ).update(url=new_url)


def revert_vendor_feed_urls(apps, schema_editor):
    VulnerabilitySource = apps.get_model("netbox_sync_plugin", "VulnerabilitySource")
    db_alias = schema_editor.connection.alias
    for provider, (old_url, new_url) in OLD_TO_NEW_URLS.items():
        VulnerabilitySource.objects.using(db_alias).filter(
            provider=provider,
            url=new_url,
        ).update(url=old_url)


class Migration(migrations.Migration):
    dependencies = [
        ("netbox_sync_plugin", "0008_vuln_proxy_and_vendors"),
    ]

    operations = [
        migrations.RunPython(update_vendor_feed_urls, revert_vendor_feed_urls),
    ]
