from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect
from django.views.decorators.http import require_http_methods

from .models import UserAIConfig


@login_required
@require_http_methods(["GET", "POST"])
def ai_settings(request):
    """User AI settings page."""
    config, created = UserAIConfig.objects.get_or_create(user=request.user)
    
    if request.method == 'POST':
        api_key = request.POST.get('api_key', '').strip()
        model = request.POST.get('model', 'aion/auto')
        
        if api_key:
            config.api_key = api_key
        config.model = model
        config.save()
        
        messages.success(request, 'AI settings saved successfully.')
        return redirect('plugins:netbox_chat:ai_settings')
    
    context = {
        'config': config,
        'models': UserAIConfig._meta.get_field('model').choices,
    }
    return render(request, 'netbox_chat/ai_settings.html', context)


@login_required
def chat(request):
    """Main chat interface."""
    config, created = UserAIConfig.objects.get_or_create(user=request.user)
    
    context = {
        'has_api_key': config.has_api_key,
        'model': config.model,
    }
    return render(request, 'netbox_chat/chat.html', context)
