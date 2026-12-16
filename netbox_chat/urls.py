from django.urls import path
from . import views
from . import api

app_name = 'netbox_chat'

urlpatterns = [
    path('settings/', views.ai_settings, name='ai_settings'),
    path('chat/', views.chat, name='chat'),
    path('changelog/', views.changelog, name='changelog'),
    path('changelog/export/', views.changelog_export, name='changelog_export'),
    path('api/chat/', api.chat_api, name='chat_api'),
    path('api/test-connection/', api.test_connection_api, name='test_connection'),
    path('api/history/', api.history_api, name='history_api'),
    path('api/clear-history/', api.clear_history_api, name='clear_history_api'),
    path('api/sessions/', api.sessions_api, name='sessions_api'),
    path('api/sessions/<int:session_id>/messages/', api.session_messages_api, name='session_messages_api'),
    path('api/sessions/<int:session_id>/rename/', api.session_rename_api, name='session_rename_api'),
    path('api/sessions/<int:session_id>/delete/', api.session_delete_api, name='session_delete_api'),
]
