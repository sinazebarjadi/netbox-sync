"""Add vcenter stage choice to SyncRun."""
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("netbox_sync_plugin", "0004_vcenter_and_sync_modes"),
    ]

    operations = [
        migrations.AlterField(
            model_name="syncrun",
            name="stage",
            field=models.CharField(
                choices=[
                    ("pipeline", "Pipeline"),
                    ("discovery", "Discovery"),
                    ("assetexplorer", "AssetExplorer"),
                    ("vcenter", "vCenter"),
                    ("single_device", "Single device"),
                ],
                default="pipeline",
                max_length=20,
            ),
        ),
    ]
