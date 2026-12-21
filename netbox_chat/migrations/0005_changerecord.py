from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_chat', '0004_faster_default_model'),
    ]

    operations = [
        migrations.CreateModel(
            name='ChangeRecord',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('created_at', models.DateTimeField(auto_now_add=True, db_index=True)),
                ('category', models.CharField(db_index=True, max_length=32)),
                ('action', models.CharField(max_length=32)),
                ('device', models.CharField(db_index=True, max_length=128)),
                ('device_id', models.IntegerField(blank=True, db_index=True, null=True)),
                ('peer_device', models.CharField(blank=True, max_length=128, null=True)),
                ('object_desc', models.CharField(blank=True, max_length=255)),
                ('before', models.CharField(blank=True, max_length=255)),
                ('after', models.CharField(blank=True, max_length=255)),
                ('details', models.JSONField(blank=True, null=True)),
                ('run_id', models.CharField(blank=True, db_index=True, max_length=40)),
                ('source', models.CharField(default='netbox-sync', max_length=32)),
            ],
            options={
                'verbose_name': 'Change Record',
                'verbose_name_plural': 'Change Log',
                'ordering': ['-created_at', '-id'],
            },
        ),
    ]
