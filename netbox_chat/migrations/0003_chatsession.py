# Generated manually for netbox_chat plugin — add ChatSession
from django.conf import settings
from django.db import migrations, models
import django.db.models.deletion


def migrate_orphan_messages(apps, schema_editor):
    """Attach pre-session messages to a legacy session per user."""
    ChatSession = apps.get_model('netbox_chat', 'ChatSession')
    ChatMessage = apps.get_model('netbox_chat', 'ChatMessage')
    User = apps.get_model(*settings.AUTH_USER_MODEL.split('.'))

    for user in User.objects.all():
        orphan_qs = ChatMessage.objects.filter(user=user, session__isnull=True)
        if orphan_qs.exists():
            session = ChatSession.objects.create(user=user, title='Previous chats')
            orphan_qs.update(session=session)


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_chat', '0002_chatmessage'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='ChatSession',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('title', models.CharField(default='New chat', max_length=200)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('user', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='chat_sessions', to=settings.AUTH_USER_MODEL)),
            ],
            options={
                'verbose_name': 'Chat Session',
                'verbose_name_plural': 'Chat Sessions',
                'ordering': ['-updated_at'],
            },
        ),
        migrations.AddField(
            model_name='chatmessage',
            name='session',
            field=models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.CASCADE, related_name='messages', to='netbox_chat.chatsession'),
        ),
        migrations.RunPython(migrate_orphan_messages, migrations.RunPython.noop),
    ]
