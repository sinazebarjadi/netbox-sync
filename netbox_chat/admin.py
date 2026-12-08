from django.contrib import admin
from .models import UserAIConfig


@admin.register(UserAIConfig)
class UserAIConfigAdmin(admin.ModelAdmin):
    list_display = ['user', 'model', 'has_api_key', 'updated_at']
    list_filter = ['model']
    search_fields = ['user__username']
    readonly_fields = ['created_at', 'updated_at']
    
    def has_api_key(self, obj):
        return obj.has_api_key
    has_api_key.boolean = True
    has_api_key.short_description = 'API Key Set'
