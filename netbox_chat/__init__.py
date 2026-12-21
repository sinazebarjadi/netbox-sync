from netbox.plugins import PluginConfig


class NetBoxChatConfig(PluginConfig):
    name = 'netbox_chat'
    verbose_name = 'AI Chat'
    description = 'AI-powered chat interface using Snapp AI'
    version = '0.1.0'
    author = 'Sina'
    author_email = ''
    base_url = 'ai-chat'
    required_settings = []
    default_settings = {}
    
    def ready(self):
        super().ready()
        # Import and register navigation
        from . import navigation

        # Configure logging (file logging only on Linux/prod)
        import logging
        import os
        logger = logging.getLogger('netbox_chat')
        logger.setLevel(logging.DEBUG)
        if os.name == 'posix':
            try:
                os.makedirs('/var/log/netbox-chat', exist_ok=True)
                handler = logging.FileHandler('/var/log/netbox-chat/chat.log')
                handler.setLevel(logging.DEBUG)
                formatter = logging.Formatter('{levelname} {asctime} {module} {message}', style='{')
                handler.setFormatter(formatter)
                logger.addHandler(handler)
            except (OSError, PermissionError):
                pass
        logger.info('NetBox Chat plugin loaded')


config = NetBoxChatConfig
