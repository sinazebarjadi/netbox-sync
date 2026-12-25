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


def test_collect_portgroups_resolves_dvs_and_std_vlans():
    dvpg = _Obj(
        key="dvportgroup-54",
        name="DV-ERP-54",
        config=_Obj(defaultPortConfig=_Obj(vlan=_Obj(vlanId=54))),
    )
    dvpg_trunk = _Obj(
        key="dvportgroup-trunk",
        name="DV-Trunk",
        config=_Obj(defaultPortConfig=_Obj(vlan=_Obj(vlanId=[_Obj(start=60, end=61)]))),
    )
    dvpg_all = _Obj(
        key="dvportgroup-all",
        name="DV-TrunkAll",
        config=_Obj(defaultPortConfig=_Obj(vlan=_Obj(vlanId=[_Obj(start=0, end=4094)]))),
    )
    host = _Obj(
        name="esxi1.example.com",
        config=_Obj(network=_Obj(portgroup=[
            _Obj(spec=_Obj(name="Std-PG-107", vlanId=107)),
            _Obj(spec=_Obj(name="VM Network", vlanId=0)),
        ])),
    )

    class _View:
        def __init__(self, objs):
            self.view = objs
            self.destroyed = False

        def Destroy(self):
            self.destroyed = True

    class _VMgr:
        def CreateContainerView(self, root, obj_types, recursive):
            if obj_types == [vim.dvs.DistributedVirtualPortgroup]:
                return _View([dvpg, dvpg_trunk, dvpg_all])
            if obj_types == [vim.HostSystem]:
                return _View([host])
            return _View([])

    si = _Obj(content=_Obj(rootFolder=_Obj(), viewManager=_VMgr()))
    pgs = vcenter._collect_portgroups(si)
    assert pgs["dvpg_by_key"]["dvportgroup-54"]["vlan_id"] == 54
    assert pgs["dvpg_by_key"]["dvportgroup-trunk"]["trunk_vids"] == [60, 61]
    assert pgs["dvpg_by_key"]["dvportgroup-all"]["trunk_all"] is True
    assert pgs["std_by_host"][("esxi1.example.com", "Std-PG-107")] == 107

    vm = _fake_vm()
    vm.guest = None
    nic_dvs = _Nic(
        deviceInfo=_Obj(label="Network adapter 1"),
        macAddress="00:50:56:aa:bb:01",
        backing=_Obj(port=_Obj(portgroupKey="dvportgroup-54"), network=None),
        connectable=_Obj(connected=True),
    )
    nic_trunk = _Nic(
        deviceInfo=_Obj(label="Network adapter 2"),
        macAddress="00:50:56:aa:bb:02",
        backing=_Obj(port=_Obj(portgroupKey="dvportgroup-trunk"), network=None),
        connectable=_Obj(connected=True),
    )
    nic_std = _Nic(
        deviceInfo=_Obj(label="Network adapter 3"),
        macAddress="00:50:56:aa:bb:03",
        backing=_Obj(network=_Obj(name="Std-PG-107"), port=None),
        connectable=_Obj(connected=True),
    )
    vm.config.hardware.device = [nic_dvs, nic_trunk, nic_std]
    d = vcenter.extract_vm(vm, datacenter="HQ-DC", vcenter="hq", portgroups=pgs)
    assert d["nics"][0]["network"] == "DV-ERP-54"
    assert d["nics"][0]["vlan_id"] == 54
    assert d["nics"][1]["trunk_vids"] == [60, 61]
    assert d["nics"][2]["vlan_id"] == 107
