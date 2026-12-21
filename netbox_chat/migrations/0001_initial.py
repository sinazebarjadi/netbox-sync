# Generated manually for netbox_chat plugin
from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion
import netbox_chat.fields


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='UserAIConfig',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('api_key', netbox_chat.fields.EncryptedCharField(blank=True, default='', max_length=255)),
                ('model', models.CharField(choices=[('kimi/kimi-k3', 'Kimi K3 (Recommended)'), ('kimi/kimi-k3.1-pro', 'Kimi K3.1 Pro'), ('zai/glm-5.3', 'GLM 5.3'), ('deepseek/DeepSeek-V4-Pro', 'DeepSeek V4 Pro'), ('qwen/Qwen3.8-Max', 'Qwen 3.8 Max')], default='kimi/kimi-k3', max_length=100)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('user', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name='ai_config', to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'verbose_name': 'AI Configuration',
                'verbose_name_plural': 'AI Configurations',
            },
        ),
    ]
