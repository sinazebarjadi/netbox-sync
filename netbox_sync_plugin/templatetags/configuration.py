"""Bounded form-field lookup; never accesses credential values."""
from django import template

register = template.Library()


@register.filter
def configuration_field(mapping, name):
    try:
        return mapping[name]
    except (KeyError, TypeError, IndexError):
        return None
