from netbox.plugins.navigation import PluginMenu, PluginMenuItem

menu = PluginMenu(
    label='AI Chat',
    icon_class='mdi mdi-chat',
    groups=(
        ('AI Tools', (
            PluginMenuItem(
                link='plugins:netbox_chat:chat',
                link_text='Chat',
            ),
            PluginMenuItem(
                link='plugins:netbox_chat:ai_settings',
                link_text='AI Settings',
            ),
            PluginMenuItem(
                link='plugins:netbox_chat:changelog',
                link_text='Change Log',
            ),
        )),
    ),
)
