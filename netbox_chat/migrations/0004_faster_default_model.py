from django.db import migrations, models


def _switch_default_model(apps, schema_editor):
    """Move configs still on the old slow default to the faster model.

    Only rows explicitly left on the old default ('aion/auto') are changed;
    any other user choice is preserved.
    """
    UserAIConfig = apps.get_model('netbox_chat', 'UserAIConfig')
    UserAIConfig.objects.filter(model='aion/auto').update(
        model='deepseek/DeepSeek-V4.1-Flash-1017')


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_chat', '0003_chatsession'),
    ]

    operations = [
        migrations.AlterField(
            model_name='useraiconfig',
            name='model',
            field=models.CharField(
                default='deepseek/DeepSeek-V4.1-Flash-1017',
                max_length=100,
                choices=[
                    ('deepseek/DeepSeek-V4.1-Flash-1017', 'DeepSeek V4.1 Flash (Fast, Recommended)'),
                    ('zai/glm-5.3-flash', 'GLM 5.3 Flash (Fast)'),
                    ('minimax/MiniMax-M2.7-highspeed', 'MiniMax M2.7 Highspeed (Fast)'),
                    ('kimi/kimi-k3', 'Kimi K3'),
                    ('aion/auto', 'Aion Auto'),
                    ('zai/glm-5.3', 'GLM 5.3'),
                    ('deepseek/DeepSeek-V4-Pro', 'DeepSeek V4 Pro'),
                    ('qwen/Qwen3.8-Max', 'Qwen 3.8 Max'),
                    ('kimi/kimi-k3.1-pro', 'Kimi K3.1 Pro'),
                ]),
        ),
        migrations.RunPython(_switch_default_model, migrations.RunPython.noop),
    ]
