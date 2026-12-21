"""Small test-only fixtures; production uses NetBox's normal test installation."""
import pytest
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.db import connection
from django.test import override_settings



@pytest.fixture
def session_table():
    with connection.schema_editor() as editor:
        editor.create_model(Session)
    yield
    with connection.schema_editor() as editor:
        editor.delete_model(Session)


@pytest.fixture
def settings_fixture():
    with override_settings(ROOT_URLCONF="tests.plugin.native_urls") as configured:
        yield configured


@pytest.fixture
def django_user_model_fixture():
    return get_user_model()


@pytest.fixture
def db_fixture(configuration_tables):
    """Configuration tables own the isolated in-memory database lifecycle."""
    return None
