from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect
from django.views.decorators.http import require_http_methods

from .models import UserAIConfig
from .changelog import filter_records
from .changelog_utils import CATEGORIES, CATEGORY_LABELS, csv_text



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


def _change_context(request):
    """Shared context for the changelog page and its CSV export."""
    from django.utils import timezone
    from .models import ChangeRecord
    from django.urls import reverse

    qs = filter_records(ChangeRecord.objects.all(), request.GET)
    records = list(qs)
    for r in records:
        r.local_time = timezone.localtime(r.created_at)
        r.category_label = CATEGORY_LABELS.get(r.category, r.category)
        r.device_url = (reverse("dcim:device", args=[r.device_id])
                        if r.device_id else None)
        if r.details:
            import json
            r.details_json = json.dumps(r.details, ensure_ascii=False,
                                        sort_keys=True)
        else:
            r.details_json = ""
    params = request.GET.copy()
    params.pop("page", None)
    return records, params.urlencode()


@login_required
def changelog(request):
    """Change-log page: filterable, paginated history of sync changes."""
    from django.core.paginator import Paginator
    records, query_without_page = _change_context(request)
    paginator = Paginator(records, 50)
    page_obj = paginator.get_page(request.GET.get("page"))
    context = {
        "records": page_obj.object_list,
        "page_obj": page_obj,
        "total": paginator.count,
        "query_without_page": query_without_page,
        "category_choices": [(c, CATEGORY_LABELS.get(c, c)) for c in CATEGORIES],
    }
    return render(request, "netbox_chat/changelog.html", context)


@login_required
def changelog_export(request):
    """CSV export of the filtered change log (UTF-8 BOM, Excel-friendly)."""
    from django.http import HttpResponse
    from django.utils import timezone

    records, _ = _change_context(request)
    text = csv_text(records, to_local=timezone.localtime)
    resp = HttpResponse(text, content_type="text/csv; charset=utf-8")
    stamp = timezone.localtime().strftime("%Y%m%d-%H%M")
    resp["Content-Disposition"] = f'attachment; filename="changelog-{stamp}.csv"'
    return resp
