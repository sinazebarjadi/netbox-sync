"""Add vCenter general credential linkage and plugin sync mode fields."""
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("netbox_sync_plugin", "0003_object_catalogs"),
    ]

    operations = [
        migrations.AddField(
            model_name="syncconfigurationstate",
            name="vcenter_credential",
            field=models.ForeignKey(
                blank=True, null=True,
                on_delete=django.db.models.deletion.PROTECT,
                related_name="vcenter_states",
                to="netbox_sync_plugin.synccredential",
            ),
        ),
        migrations.AddField(
            model_name="syncrun",
            name="target_ip",
            field=models.CharField(blank=True, max_length=64),
        ),
        migrations.AddField(
            model_name="syncrun",
            name="target_family",
            field=models.CharField(blank=True, max_length=32),
        ),
        migrations.AlterField(
            model_name="syncrun",
            name="stage",
            field=models.CharField(
                choices=[
                    ("pipeline", "Pipeline"),
                    ("discovery", "Discovery"),
                    ("assetexplorer", "AssetExplorer"),
                    ("single_device", "Single device"),
                ],
                default="pipeline",
                max_length=20,
            ),
        ),
    ]
