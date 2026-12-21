"""Repository test package (prevents third-party ``tests`` shadowing).

Several test modules share fakes via cross-module imports
(e.g. ``from tests.test_netbox_sync import FakeEndpoint``). Without this
file ``tests`` is only a namespace package, which resolves on Python 3.12
but raises ModuleNotFoundError on Python 3.10.
"""
