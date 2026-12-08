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

        # Configure logging
        import logging
        logger = logging.getLogger('netbox_chat')
        handler = logging.FileHandler('/var/log/netbox-chat/chat.log')
        handler.setLevel(logging.DEBUG)
        formatter = logging.Formatter('{levelname} {asctime} {module} {message}', style='{')
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        logger.setLevel(logging.DEBUG)
        logger.info('NetBox Chat plugin loaded')


config = NetBoxChatConfig
