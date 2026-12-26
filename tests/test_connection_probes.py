"""Existing-client connection probes use one saved endpoint and bounded reads."""
import base64
import hashlib
import json
from types import SimpleNamespace

import pytest

from netbox_sync_plugin.testing import run_connection_check


SESSION_CASES = (
    ("redfish", "redfish", "RedfishSession", "REDFISH", 443, "/redfish/v1/"),
    ("storage", "msa", "StorageSession", "STORAGE", 443, "system"),
    ("san_switch", "brocade", "BrocadeSwitchSession", "SWITCH", 22, "switchshow"),
    ("cisco", "cisco", "CiscoSwitchSession", "CISCO", 22, "show version"),
    ("fortigate", "fortigate", "FortiGateSession", "FORTIGATE", 443, "/api/v2/monitor/system/status"),
    ("ruckus", "ruckus", "RuckusSession", "RUCKUS", 22, "get version"),
    ("hikvision", "hikvision", "HikvisionSession", "HIKVISION", 80, "/ISAPI/System/deviceInfo"),
    ("dahua", "dahua", "DahuaSession", "DAHUA", 80, "/cgi-bin/magicBox.cgi?action=getSystemInfo"),
    ("unv", "unv", "UnvSession", "UNV", 80, "/LAPI/V1.0/System/DeviceInfo"),
    ("fortiweb", "fortiweb", "FortiWebSession", "FORTIWEB", 58291, "/api/v2.0/system/status.systemstatus"),
    ("fmc", "ftd", "FMCSession", "FMC", 443, "/api/fmc_config/v1/domain/selected-domain/info/health"),
    ("unifi", "unifi", "UniFiSession", "UNIFI", 8443, "/api/self/sites"),
)


class RecordingSession:
    instances = []

    def __init__(self, *args, **kwargs):
        self.args = args
        self.kwargs = kwargs
        self.calls = []
        self.domain_uuid = "selected-domain"
        type(self).instances.append(self)

    def login(self):
        self.calls.append(("login",))

    def get(self, path):
        self.calls.append(("get", path))
        return {}

    def run(self, command):
        self.calls.append(("run", command))
        return "read-only result"

    def show(self, command):
        self.calls.append(("show", command))
        return {}

    def logout(self):
        self.calls.append(("logout",))


@pytest.mark.parametrize("target,module_name,class_name,prefix,port,read", SESSION_CASES)
def test_existing_client_probe_uses_selected_configuration_and_cleanup(
        monkeypatch, target, module_name, class_name, prefix, port, read):
    import importlib
    from netbox_sync_plugin import testing

    module = importlib.import_module(f"netbox_sync.collectors.{module_name}")
    original = getattr(module, class_name)
    RecordingSession.instances = []
    monkeypatch.setattr(module, class_name, RecordingSession)
    environment = {
        f"{prefix}_USER": f"selected-{target}-user",
        f"{prefix}_PASS": f"selected-{target}-pass",
        f"{prefix}_PORT": str(port),
        testing.ConnectionProbe.registry[target].range_name: "192.0.2.33/32",
    }
    before = dict(environment)
    outcome = run_connection_check(target, ["192.0.2.33"], environment, timeout=2.5)
    try:
        assert outcome.status == "succeeded"
        assert outcome.address == "192.0.2.33"
        session = RecordingSession.instances[0]
        assert session.kwargs["credentials"] == (
            f"selected-{target}-user", f"selected-{target}-pass")
        assert session.kwargs["timeout"] == 2.5
        assert read in session.calls[0] or any(read in call for call in session.calls)
        assert session.calls[-1] == ("logout",)
        assert environment == before
        assert all("user" not in repr(outcome) and "pass" not in repr(outcome)
                   for _ in [0])
    finally:
        monkeypatch.setattr(module, class_name, original)


def test_probe_failure_sanitizes_credentials_and_still_closes(monkeypatch):
    from netbox_sync_plugin import testing

    class Rejected(RecordingSession):
        def run(self, path):
            raise RuntimeError("Authorization: Token selected-san_switch-pass in raw response")

    monkeypatch.setattr(testing, "get_session_class", lambda module, name: Rejected)
    environment = {
        "SWITCH_USER": "selected-san_switch-user", "SWITCH_PASS": "selected-san_switch-pass",
        "SWITCH_PORT": "22", "SAN_RANGES": "192.0.2.33/32",
    }
    from netbox_sync.report import sanitize_text
    outcome = run_connection_check("san_switch", ["192.0.2.33"], environment)
    clean = sanitize_text(repr(outcome), secrets=environment.values())
    assert "selected-san_switch" not in clean
    assert outcome.status == "failed"
    assert outcome.message == "Connection check failed."
    assert Rejected.instances[-1].calls[-1] == ("logout",)


def test_selected_credentials_replace_legacy_client_auth_without_global_mutation(monkeypatch):
    from netbox_sync.collectors import cisco, redfish

    monkeypatch.setattr(cisco, "CISCO_USER", "legacy-user")
    monkeypatch.setattr(cisco, "CISCO_PASS", "legacy-pass")
    captured = {}
    connection = SimpleNamespace(disconnect=lambda: None,
                                 send_command=lambda command, read_timeout: "read-only result")
    monkeypatch.setattr(cisco, "ConnectHandler", lambda **kwargs: captured.update(kwargs) or connection)
    session = cisco.CiscoSwitchSession("192.0.2.33", timeout=3,
                                       credentials=("selected-user", "selected-pass"))
    session.login()
    session.run("show version")
    session.logout()
    assert captured["username"] == "selected-user"
    assert captured["password"] == "selected-pass"
    assert (cisco.CISCO_USER, cisco.CISCO_PASS) == ("legacy-user", "legacy-pass")

    posted = {}
    response = SimpleNamespace(headers={"X-Auth-Token": "opaque-session-token",
                                        "Location": "/session/1"},
                               raise_for_status=lambda: None)
    http = SimpleNamespace(headers={}, post=lambda url, **kwargs: posted.update(kwargs) or response,
                           get=lambda *args, **kwargs: None, delete=lambda *args, **kwargs: None)
    monkeypatch.setattr(redfish.requests, "Session", lambda: http)
    session = redfish.RedfishSession("192.0.2.33:443", credentials=("ilo-user", "ilo-pass"),
                                     timeout=3)
    session.login()
    assert posted["json"] == {"UserName": "ilo-user", "Password": "ilo-pass"}
    assert posted["timeout"] == 3


@pytest.mark.parametrize("module_name,class_name", (
    ("fortigate", "FortiGateSession"), ("ftd", "FMCSession"),
))
def test_constructor_authentication_failure_closes_http_transport(
        monkeypatch, module_name, class_name):
    import importlib
    module = importlib.import_module(f"netbox_sync.collectors.{module_name}")
    http = SimpleNamespace(verify=True, headers={}, closed=False,
                           post=lambda *args, **kwargs: (_ for _ in ()).throw(
                               RuntimeError("login failed")),
                           close=lambda: None)
    http.close = lambda: setattr(http, "closed", True)
    monkeypatch.setattr(module.requests, "Session", lambda: http)
    with pytest.raises(RuntimeError):
        getattr(module, class_name)("192.0.2.9", 443, credentials=("u", "p"))
    assert http.closed is True


def test_legacy_client_login_failure_closes_created_transports(monkeypatch):
    from netbox_sync.collectors import msa, redfish

    http = SimpleNamespace(headers={}, closed=False)
    http.post = lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("login failed"))
    http.close = lambda: setattr(http, "closed", True)
    with monkeypatch.context() as redfish_patch:
        redfish_patch.setattr(redfish.requests, "Session", lambda: http)
        session = redfish.RedfishSession("192.0.2.1:443", credentials=("u", "p"))
        with pytest.raises(RuntimeError):
            session.login()
        session.logout()
    assert http.closed is True

    session = msa.StorageSession("192.0.2.2", credentials=("u", "p"))
    closed = []
    monkeypatch.setattr(session.session, "close", lambda: closed.append(True))
    monkeypatch.setattr(session, "_request",
                        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("login failed")))
    with pytest.raises(RuntimeError):
        session.login()
    session.logout()
    assert closed == [True]


def test_assetexplorer_existing_client_accepts_one_bounded_read(monkeypatch):
    from netbox_sync.collectors import assetexplorer
    from netbox_sync_plugin import testing

    captured = {}
    response = SimpleNamespace(raise_for_status=lambda: None)
    monkeypatch.setattr(assetexplorer.requests, "get",
                        lambda url, **kwargs: captured.update(url=url, **kwargs) or response)
    environment = {"AE_URL": "https://assets.test", "AE_API_KEY": "selected-key"}
    testing._api_check("assetexplorer", environment, (2, 2))
    assert captured["url"] == "https://assets.test/api/v3/assets"
    assert captured["headers"]["technician_key"] == "selected-key"
    assert captured["params"] == {"input_data": '{"list_info": {"row_count": 1, "start_index": 1}}'}
    assert captured["timeout"] == (2, 2)


def test_storage_and_fortiweb_selected_authentication_material(monkeypatch):
    from netbox_sync.collectors import fortiweb, msa

    session = msa.StorageSession("192.0.2.17", credentials=("storage-user", "storage-pass"))
    assert session._credential_hash("sha256") == hashlib.sha256(
        b"storage-user_storage-pass").hexdigest()
    session = fortiweb.FortiWebSession("192.0.2.40", credentials=("waf-user", "waf-pass"))
    decoded = json.loads(base64.b64decode(session.s.headers["Authorization"]))
    assert decoded == {"username": "waf-user", "password": "waf-pass", "vdom": "root"}
    session.close()


@pytest.mark.parametrize("module_name,attribute", (
    ("hikvision", "session"), ("dahua", "s"), ("unv", "s"),
))
def test_digest_clients_receive_selected_auth(module_name, attribute):
    import importlib
    module = importlib.import_module(f"netbox_sync.collectors.{module_name}")
    class_name = {"hikvision": "HikvisionSession", "dahua": "DahuaSession",
                  "unv": "UnvSession"}[module_name]
    target = class_name.split("Session")[0]
    constructor = getattr(module, class_name)
    session = constructor("192.0.2.50", timeout=3, credentials=("nvr-user", "nvr-pass"))
    auth = getattr(session, attribute).auth
    assert (auth.username, auth.password) == ("nvr-user", "nvr-pass")
    session.logout()


def test_ruckus_and_unifi_selected_login_credentials(monkeypatch):
    from netbox_sync.collectors import ruckus, unifi

    assert ruckus.RuckusSession("192.0.2.60", 3).timeout == 3
    assert ruckus.RuckusSession("192.0.2.60").port == 22

    captured = {}
    client = SimpleNamespace(connect=lambda **kwargs: captured.update(kwargs),
                             set_missing_host_key_policy=lambda *args: None,
                             invoke_shell=lambda: (_ for _ in ()).throw(
                                 RuntimeError("stop after connect")))
    monkeypatch.setattr(ruckus, "RUCKUS_PORT", 22)
    session = ruckus.RuckusSession("192.0.2.60", port=2233,
                                   credentials=("ruckus-user", "ruckus-pass"))
    monkeypatch.setattr(ruckus.paramiko, "SSHClient", lambda: client)
    with pytest.raises(RuntimeError):
        session.login()
    assert captured["port"] == 2233

    session = ruckus.RuckusSession("192.0.2.60", credentials=("ruckus-user", "ruckus-pass"))
    assert (session.username, session.password) == ("ruckus-user", "ruckus-pass")

    class Response:
        status_code = 200
        headers = {}
        def json(self):
            return {"meta": {"rc": "ok"}}

    posted = {}
    session = unifi.UniFiSession("192.0.2.70", credentials=("unifi-user", "unifi-pass"),
                                 timeout=3)
    monkeypatch.setattr(session.session, "post", lambda url, **kwargs: posted.update(kwargs) or Response())
    session.login()
    assert posted["json"]["username"] == "unifi-user"
    assert posted["json"]["password"] == "unifi-pass"
    assert posted["timeout"] == 3


def test_fortigate_and_fmc_login_use_selected_credentials(monkeypatch):
    from netbox_sync.collectors import fortigate, ftd

    for module, constructor, post_attribute in (
            (fortigate, fortigate.FortiGateSession, "data"),
            (ftd, ftd.FMCSession, "auth")):
        posted = {}
        response = SimpleNamespace(
            status_code=200, text="", headers={"X-auth-access-token": "opaque-session-token"},
            raise_for_status=lambda: None, json=lambda: {})
        class HTTP:
            verify = True
            headers = {}
            def post(self, url, **kwargs):
                posted.update(kwargs)
                return response
            def close(self):
                pass
        monkeypatch.setattr(module.requests, "Session", HTTP)
        session = constructor("192.0.2.80", 443, timeout=3,
                              credentials=("api-user", "api-pass"))
        if post_attribute == "data":
            assert posted["data"] == {"username": "api-user", "secretkey": "api-pass"}
        else:
            assert posted["auth"] == ("api-user", "api-pass")
        assert posted["timeout"] == 3
        session.close()
