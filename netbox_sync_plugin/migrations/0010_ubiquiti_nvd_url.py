"""Move Ubiquiti default feed URL from WAF-blocked community RSS to NVD query."""
from django.db import migrations


OLD_URLS = (
    "https://community.ui.com/rss/security-advisories",
    "https://community.ui.com/rss/releases/Security/f3f45fa2-1784-4594-b48d-28baf317b208",
)
NEW_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Ubiquiti"


def forwards(apps, schema_editor):
    VulnerabilitySource = apps.get_model("netbox_sync_plugin", "VulnerabilitySource")
    VulnerabilitySource.objects.using(schema_editor.connection.alias).filter(
        provider="ubiquiti_sec",
        url__in=OLD_URLS,
    ).update(url=NEW_URL)


def backwards(apps, schema_editor):
    VulnerabilitySource = apps.get_model("netbox_sync_plugin", "VulnerabilitySource")
    VulnerabilitySource.objects.using(schema_editor.connection.alias).filter(
        provider="ubiquiti_sec",
        url=NEW_URL,
    ).update(url=OLD_URLS[1])


class Migration(migrations.Migration):
    dependencies = [
        ("netbox_sync_plugin", "0009_update_vendor_feed_urls"),
    ]

    operations = [
        migrations.RunPython(forwards, backwards),
    ]
