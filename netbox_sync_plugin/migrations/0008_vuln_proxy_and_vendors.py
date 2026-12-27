"""Add global authenticated vulnerability check proxy, MikroTik family, and extended vendor/OS feeds."""
from django.db import migrations, models
import django.db.models.deletion


def seed_extended_vulnerability_feeds(apps, schema_editor):
    VulnerabilitySource = apps.get_model("netbox_sync_plugin", "VulnerabilitySource")
    db_alias = schema_editor.connection.alias

    feeds = [
        {
            "name": "Fortinet PSIRT Advisories",
            "provider": "fortinet_psirt",
            "url": "https://filestore.fortinet.com/product-downloads/psirt/fortinet-psirt.rss",
            "enabled": True,
        },
        {
            "name": "Broadcom / VMware VMSA & Brocade",
            "provider": "broadcom_vmsa",
            "url": "https://support.broadcom.com/web/ecx/security-advisory?segment=VC",
            "enabled": True,
        },
        {
            "name": "HPE Security Bulletins",
            "provider": "hpe_bulletin",
            "url": "https://support.hpe.com/hpesc/public/api/document/rss?category=security-bulletins",
            "enabled": True,
        },
        {
            "name": "Hikvision Security Advisories",
            "provider": "hikvision_psirt",
            "url": "https://www.hikvision.com/en/support/cybersecurity/security-advisory/",
            "enabled": True,
        },
        {
            "name": "MikroTik RouterOS Releases",
            "provider": "mikrotik_rss",
            "url": "https://mikrotik.com/download.rss",
            "enabled": True,
        },
        {
            "name": "Ubiquiti Security Advisories",
            "provider": "ubiquiti_sec",
            "url": "https://community.ui.com/rss/security-advisories",
            "enabled": True,
        },
        {
            "name": "Palo Alto Networks Advisories",
            "provider": "paloalto_api",
            "url": "https://security.paloaltonetworks.com/json",
            "enabled": False,
        },
        {
            "name": "Microsoft MSRC CVRF (VMs)",
            "provider": "microsoft_msrc",
            "url": "https://api.msrc.microsoft.com/cvrf/v3.0/updates",
            "enabled": False,
        },
        {
            "name": "Red Hat / CentOS / Rocky Security API (VMs)",
            "provider": "redhat_sec",
            "url": "https://access.redhat.com/hydra/rest/securitydata/cve.json",
            "enabled": False,
        },
        {
            "name": "Ubuntu Security Notices (VMs)",
            "provider": "ubuntu_usn",
            "url": "https://ubuntu.com/security/notices.json",
            "enabled": False,
        },
        {
            "name": "Debian Security Tracker (VMs)",
            "provider": "debian_tracker",
            "url": "https://security-tracker.debian.org/tracker/data/json",
            "enabled": False,
        },
        {
            "name": "OSV.dev Advisory API (VMs)",
            "provider": "osv_api",
            "url": "https://api.osv.dev/v1/query",
            "enabled": False,
        },
    ]
    for item in feeds:
        if not VulnerabilitySource.objects.using(db_alias).filter(
            provider=item["provider"]
        ).exists():
            VulnerabilitySource.objects.using(db_alias).create(
                name=item["name"],
                provider=item["provider"],
                url=item["url"],
                enabled=item["enabled"],
                verify_tls=True,
            )


class Migration(migrations.Migration):
    dependencies = [
        ("netbox_sync_plugin", "0007_vulnerabilities"),
    ]

    operations = [
        migrations.AddField(
            model_name="vulnerabilitystate",
            name="proxy_url",
            field=models.CharField(blank=True, max_length=300),
        ),
        migrations.AddField(
            model_name="vulnerabilitystate",
            name="proxy_credential",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.PROTECT,
                related_name="vulnerability_proxy_states",
                to="netbox_sync_plugin.synccredential",
            ),
        ),
        migrations.AlterField(
            model_name="vulnerabilitystate",
            name="min_confidence",
            field=models.CharField(
                choices=[
                    ("exact_cpe", "Exact CPE"),
                    ("version_range", "Version range"),
                    ("os_family", "OS / Platform match"),
                    ("model_only", "Model / OS match"),
                ],
                default="version_range",
                max_length=20,
            ),
        ),
        migrations.AlterField(
            model_name="devicevulnerability",
            name="match_confidence",
            field=models.CharField(
                choices=[
                    ("exact_cpe", "Exact CPE"),
                    ("version_range", "Version range"),
                    ("os_family", "OS / Platform match"),
                    ("model_only", "Model / OS match"),
                ],
                default="version_range",
                max_length=20,
            ),
        ),
        migrations.AlterField(
            model_name="vulnerabilitysource",
            name="provider",
            field=models.CharField(
                choices=[
                    ("cisa_kev", "CISA KEV Catalog"),
                    ("nvd_api", "NIST NVD API v2.0"),
                    ("cisco_psirt", "Cisco PSIRT OpenVuln"),
                    ("fortinet_psirt", "Fortinet PSIRT"),
                    ("paloalto_api", "Palo Alto Networks Advisories"),
                    ("broadcom_vmsa", "Broadcom / VMware VMSA & Brocade"),
                    ("hpe_bulletin", "HPE Security Bulletins"),
                    ("hikvision_psirt", "Hikvision Security Advisories"),
                    ("mikrotik_rss", "MikroTik Security RSS"),
                    ("ubiquiti_sec", "Ubiquiti Security Advisories"),
                    ("microsoft_msrc", "Microsoft MSRC CVRF"),
                    ("redhat_sec", "Red Hat / CentOS / Rocky API"),
                    ("ubuntu_usn", "Ubuntu Security Notices"),
                    ("debian_tracker", "Debian Security Tracker"),
                    ("osv_api", "OSV Advisory API"),
                    ("vendor_feed", "Vendor / Local JSON Feed"),
                ],
                max_length=30,
            ),
        ),
        migrations.AlterField(
            model_name="synccollectorprofile",
            name="family",
            field=models.CharField(
                choices=[
                    ("redfish", "Redfish"),
                    ("storage", "Storage"),
                    ("san_switch", "SAN switch"),
                    ("cisco", "Cisco"),
                    ("fortigate", "FortiGate"),
                    ("ruckus", "Ruckus"),
                    ("hikvision", "Hikvision"),
                    ("dahua", "Dahua"),
                    ("unv", "Uniview"),
                    ("fortiweb", "FortiWeb"),
                    ("fmc", "FMC"),
                    ("unifi", "UniFi"),
                    ("mikrotik", "MikroTik"),
                    ("vcenter", "vCenter"),
                ],
                max_length=40,
            ),
        ),
        migrations.RunPython(seed_extended_vulnerability_feeds, migrations.RunPython.noop),
    ]
