from django.urls import path
from . import views
from . import api

app_name = 'netbox_chat'

urlpatterns = [
    path('settings/', views.ai_settings, name='ai_settings'),
    path('chat/', views.chat, name='chat'),
    path('api/chat/', api.chat_api, name='chat_api'),
    path('api/test-connection/', api.test_connection_api, name='test_connection'),
    path('api/history/', api.history_api, name='history_api'),
    path('api/clear-history/', api.clear_history_api, name='clear_history_api'),
]
