"""Tests for vCenter host adapter collection (vmnic + vmhba).

Contract: extract_host_adapters reads a vim.HostSystem and returns plain
dicts with physical NICs (MAC) and FC HBAs (port/node WWN), normalized.
"""
import pytest
from pyVmomi import vim

from netbox_sync.collectors import vcenter as vc


def _fake_pnic(device, mac, driver="ntg3", speed_mb=None):
    pnic = vim.host.PhysicalNic()
    pnic.device = device
    pnic.mac = mac
    pnic.driver = driver
    if speed_mb:
        link = vim.host.PhysicalNic.LinkSpeedDuplex()
        link.speedMb = speed_mb
        pnic.linkSpeed = link
    else:
        pnic.linkSpeed = None
    return pnic


def _fake_fc_hba(device, port_wwn, node_wwn, speed=16):
    hba = vim.host.FibreChannelHba()
    hba.device = device
    hba.portWorldWideName = port_wwn
    hba.nodeWorldWideName = node_wwn
    hba.speed = speed
    return hba


def _fake_host(name, pnics, hbas):
    host = type("Host", (), {})()
    host.name = name
    # networkSystem.networkInfo.pnic
    net_info = type("NI", (), {"pnic": pnics})()
    net_sys = type("NS", (), {"networkInfo": net_info})()
    # storageSystem.storageDeviceInfo.hostBusAdapter
    stor_info = type("SDI", (), {"hostBusAdapter": hbas})()
    stor_sys = type("SS", (), {"storageDeviceInfo": stor_info})()
    cm = type("CM", (), {"networkSystem": net_sys, "storageSystem": stor_sys})()
    host.configManager = cm
    return host


def test_extract_host_adapters_nics_and_fc():
    pnics = [_fake_pnic("vmnic0", "1C:98:EC:30:9E:98"),
             _fake_pnic("vmnic4", "14:02:EC:8F:59:40", "ixgben", 10000)]
    hbas = [_fake_fc_hba("vmhba1", 0x50014380231e127c, 0x50014380231e127d, 16),
            _fake_fc_hba("vmhba3", 0x50014380231e2f00, 0x50014380231e2f01, 16)]
    host = _fake_host("esxi-01.example.com", pnics, hbas)

    out = vc.extract_host_adapters(host, "hq")

    assert out["host_name"] == "esxi-01.example.com"
    assert out["vcenter"] == "hq"
    # NICs
    assert len(out["nics"]) == 2
    n0 = out["nics"][0]
    assert n0["name"] == "vmnic0"
    assert n0["mac"] == "1c:98:ec:30:9e:98"      # normalized lowercase
    assert n0["driver"] == "ntg3"
    n1 = out["nics"][1]
    assert n1["speed_mb"] == 10000
    # FC HBAs
    assert len(out["fc_hbas"]) == 2
    f0 = out["fc_hbas"][0]
    assert f0["name"] == "vmhba1"
    assert f0["port_wwn"] == "50:01:43:80:23:1e:12:7c"  # colon-lowercase
    assert f0["node_wwn"] == "50:01:43:80:23:1e:12:7d"
    assert f0["speed"] == 16


def test_extract_host_adapters_no_fc():
    pnics = [_fake_pnic("vmnic0", "a4:bf:01:00:00:01")]
    host = _fake_host("esxi-02.example.com", pnics, [])
    out = vc.extract_host_adapters(host, "hq")
    assert out["nics"][0]["mac"] == "a4:bf:01:00:00:01"
    assert out["fc_hbas"] == []


def test_extract_host_adapters_ignores_non_fc_hbas():
    # iSCSI/block HBAs must not appear in fc_hbas
    pnics = [_fake_pnic("vmnic0", "a4:bf:01:00:00:02")]
    block = vim.host.BlockHba(); block.device = "vmhba0"
    fc = _fake_fc_hba("vmhba1", 0x50014380231e127c, 0x50014380231e127d, 16)
    host = _fake_host("esxi-03.example.com", pnics, [block, fc])
    out = vc.extract_host_adapters(host, "hq")
    assert [h["name"] for h in out["fc_hbas"]] == ["vmhba1"]


def test_extract_ethernet_evidence_builds_mac_map():
    """Task 1: builds {mac: [host_adapter_record]} from online vmnics."""
    host_adapters = [
        {
            "host_name": "afra-host-04.snapp.net", "host_serial": "CZ1",
            "vcenter": "afra",
            "nics": [
                {"name": "vmnic0", "mac": "48:df:37:70:f2:e0", "driver": "ntg3", "speed_mb": 10000},
                {"name": "vmnic1", "mac": "48:df:37:70:f2:e1", "driver": "ntg3", "speed_mb": 10000},
                {"name": "vmnic6", "mac": "aa:bb:cc:dd:ee:ff", "driver": "ntg3", "speed_mb": None},  # offline, no mac evidence
            ],
            "fc_hbas": [],
        },
        {
            "host_name": "aza-host-01.snapp.net", "host_serial": "S1",
            "vcenter": "azadegan",
            "nics": [
                {"name": "vmnic1", "mac": "e0:07:1b:f8:b3:4d", "driver": "ntg3", "speed_mb": 1000},
            ],
            "fc_hbas": [],
        },
    ]
    evidence = vc.extract_ethernet_evidence(host_adapters)
    assert evidence["48:df:37:70:f2:e0"][0]["host_name"] == "afra-host-04.snapp.net"
    assert evidence["e0:07:1b:f8:b3:4d"][0]["host_name"] == "aza-host-01.snapp.net"
    # offline nics must not be included
    assert "aa:bb:cc:dd:ee:ff" not in evidence
