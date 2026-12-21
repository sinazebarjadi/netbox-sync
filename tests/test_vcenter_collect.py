"""extract_vm: normalize a vim.VirtualMachine into a plain dict.

Uses duck-typed fakes (no live vCenter). Placeholder names/IPs only.
"""
from netbox_sync.collectors import vcenter


class _Obj:
    def __init__(self, **kw):
        self.__dict__.update(kw)


# real vim device classes so isinstance() checks in the collector pass
from pyVmomi import vim


class _Nic(vim.vm.device.VirtualEthernetCard):
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _Disk(vim.vm.device.VirtualDisk):
    def __init__(self, **kw):
        self.__dict__.update(kw)


def _fake_vm():
    nic = _Nic(deviceInfo=_Obj(label="Network adapter 1"),
               macAddress="00:50:56:aa:bb:cc",
               backing=_Obj(network=_Obj(name="VM Network"), port=None),
               connectable=_Obj(connected=True))
    disk = _Disk(deviceInfo=_Obj(label="Hard disk 1"),
                 capacityInKB=20 * 1024 * 1024,
                 backing=_Obj(thinProvisioned=True,
                              datastore=_Obj(name="ds1"),
                              fileName="[ds1] vm/vm.vmdk"))
    cfg = _Obj(uuid="uuid-1", instanceUuid="iuuid-1", annotation="note",
               guestFullName="Other Linux (64-bit)", guestId="otherLinux64Guest",
               version="vmx-11",
               hardware=_Obj(numCPU=2, numCoresPerSocket=1, memoryMB=4096,
                             device=[nic, disk]))
    guest = _Obj(hostName="vm1.example.com", ipAddress="192.0.2.10",
                 toolsVersion="123", toolsRunningStatus="guestToolsRunning",
                 guestFullName="Other Linux (64-bit)",
                 net=[_Obj(network="VM Network", macAddress="00:50:56:aa:bb:cc",
                           ipAddress=["192.0.2.10"], connected=True)])
    runtime = _Obj(powerState="poweredOn",
                   host=_Obj(name="esxi1.example.com",
                             parent=_Obj(name="HQ-Cluster")))
    return _Obj(name="vm1", config=cfg, guest=guest, runtime=runtime,
                parent=_Obj(name="Folder1"),
                datastore=[_Obj(name="ds1")],
                snapshot=None, customValue=[], availableField=[])


def test_extract_vm_full():
    d = vcenter.extract_vm(_fake_vm(), datacenter="HQ-DC", vcenter="hq")
    assert d["name"] == "vm1"
    assert d["uuid"] == "uuid-1"
    assert d["vcpus"] == 2
    assert d["memory_mb"] == 4096
    assert d["power"] == "poweredOn"
    assert d["guest_os"] == "Other Linux (64-bit)"
    assert d["hostname"] == "vm1.example.com"
    assert d["primary_ip"] == "192.0.2.10"
    assert d["host"] == "esxi1.example.com"
    assert d["cluster"] == "HQ-Cluster"
    assert d["datacenter"] == "HQ-DC"
    assert d["vcenter"] == "hq"
    assert d["folder"] == "Folder1"
    # nics
    assert len(d["nics"]) == 1
    nic = d["nics"][0]
    assert nic["mac"] == "00:50:56:aa:bb:cc"
    assert nic["network"] == "VM Network"
    assert nic["connected"] is True
    assert "192.0.2.10" in nic["ips"]
    # disks
    assert len(d["disks"]) == 1
    assert d["disks"][0]["size_gb"] == 20
    assert d["disks"][0]["thin"] is True
    assert d["disks"][0]["datastore"] == "ds1"


def test_extract_vm_no_tools_no_guest():
    vm = _fake_vm()
    vm.guest = None
    d = vcenter.extract_vm(vm, datacenter="HQ-DC", vcenter="hq")
    assert d["hostname"] is None
    assert d["primary_ip"] is None
    # config-hardware NIC is still listed, but with no guest IPs
    assert len(d["nics"]) == 1
    assert d["nics"][0]["ips"] == []
    assert d["nics"][0]["network"] == "VM Network"  # falls back to config backing


def test_extract_vm_powered_off():
    vm = _fake_vm()
    vm.runtime.powerState = "poweredOff"
    d = vcenter.extract_vm(vm, datacenter="HQ-DC", vcenter="hq")
    assert d["power"] == "poweredOff"
