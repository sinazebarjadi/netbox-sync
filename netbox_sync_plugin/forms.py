"""Public native form facade used by plugin views."""
from .configuration_forms import (
    CollectorsForm, ConfigurationForm, CredentialsForm, GeneralSettingsForm, MappingsForm,
)

__all__ = (
    "CollectorsForm", "ConfigurationForm", "CredentialsForm",
    "GeneralSettingsForm", "MappingsForm",
)
