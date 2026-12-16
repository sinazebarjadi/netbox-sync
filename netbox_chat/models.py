from django.conf import settings
from django.db import models
from .fields import EncryptedCharField


class ChatSession(models.Model):
    """A named chat conversation per user (like a ChatGPT chat)."""

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='chat_sessions'
    )
    title = models.CharField(max_length=200, default='New chat')
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'Chat Session'
        verbose_name_plural = 'Chat Sessions'
        ordering = ['-updated_at']

    def __str__(self):
        return f"{self.user.username}: {self.title}"


class ChatMessage(models.Model):
    """Store chat history per user, grouped by session."""
    ROLE_CHOICES = [
        ('user', 'User'),
        ('assistant', 'Assistant'),
        ('system', 'System'),
    ]

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='chat_messages'
    )
    session = models.ForeignKey(
        ChatSession,
        on_delete=models.CASCADE,
        related_name='messages',
        null=True,
        blank=True,
    )
    role = models.CharField(max_length=20, choices=ROLE_CHOICES)
    content = models.TextField()
    tool_calls = models.JSONField(blank=True, null=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = 'Chat Message'
        verbose_name_plural = 'Chat Messages'
        ordering = ['created_at']

    def __str__(self):
        return f"{self.user.username}: {self.role} - {self.content[:50]}"


class ChangeRecord(models.Model):
    """One detected change from an automation run (change-log page source).

    Deliberately not a NetBoxModel: it must stay readable even if the object
    it mentions was deleted, so device is stored by name/id without an FK.
    """

    CATEGORIES = ("inventory", "cable", "ip", "status")
    ACTIONS = ("moved", "added", "removed", "created", "changed", "online",
               "offline", "synced")

    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    category = models.CharField(max_length=32, db_index=True)
    action = models.CharField(max_length=32)
    device = models.CharField(max_length=128, db_index=True)
    device_id = models.IntegerField(null=True, blank=True, db_index=True)
    peer_device = models.CharField(max_length=128, blank=True, null=True)
    object_desc = models.CharField(max_length=255, blank=True)
    before = models.CharField(max_length=255, blank=True)
    after = models.CharField(max_length=255, blank=True)
    details = models.JSONField(null=True, blank=True)
    run_id = models.CharField(max_length=40, blank=True, db_index=True)
    source = models.CharField(max_length=32, default="netbox-sync")

    class Meta:
        verbose_name = "Change Record"
        verbose_name_plural = "Change Log"
        ordering = ["-created_at", "-id"]

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M} {self.category}/{self.action} {self.device}"


class UserAIConfig(models.Model):
    """Per-user AI configuration storing encrypted API key."""
    
    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='ai_config'
    )
    api_key = EncryptedCharField(
        max_length=255,
        blank=True,
        default='',
        help_text='Snapp AI API Key'
    )
    model = models.CharField(
        max_length=100,
        default='deepseek/DeepSeek-V4.1-Flash-1017',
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
        ]
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        verbose_name = 'AI Configuration'
        verbose_name_plural = 'AI Configurations'

    def __str__(self):
        return f"AI Config for {self.user.username}"

    @property
    def has_api_key(self):
        return bool(self.api_key)
