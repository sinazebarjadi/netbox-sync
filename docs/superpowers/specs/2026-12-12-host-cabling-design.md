# Host Cabling (Ethernet + FC) from vCenter Ã¢â‚¬â€ Design

> Sanitized: real hostnames/IPs/WWN prefixes live only in `.env` / prod. Examples use placeholders.

## Intent
Physical ESXi servers are synced to NetBox (role `Server`) but have **no NIC interfaces and no cables** today. vCenter knows each host's physical NICs (`vmnic`, MAC) and FC HBAs (`vmhba`, port-WWN). We already read every Cisco switch's MAC table (camera cabling) and every Brocade SAN switch's nameserver (connected-device WWN in the FC interface description). Match host MACs/WWNs against those to cable each host to its ToR switch port and its SAN switch FC port.

## Verified live (afra vCenter + prod NetBox)
- `vmnic0/1/Ã¢â‚¬Â¦` per host with MAC (e.g. `02:00:00:Ã¢â‚¬Â¦`), driver, link speed.
- `vmhba1/2/Ã¢â‚¬Â¦` per host with `portWorldWideName` / `nodeWorldWideName` (16G FC).
- SAN switch FC interface descriptions already contain `F-Port <wwn>` Ã¢â‚¬â€ a real host WWN matched an existing FC interface (`<san-sw-02> FC 10`). **FC matching confirmed end-to-end.**
- 42/42 servers currently have only a `mgmt` interface (no NICs, no cables).

## Goals
- One interface per `vmnic` (Ethernet, MAC) and per `vmhba` (FC, WWN) on each host device.
- Cable hostÃ¢â€ â€ToR-switch (Ethernet, via switch MAC table) and hostÃ¢â€ â€SAN-switch (FC, via WWN match) automatically each run.
- Never touch manually-created cables (marker-scoped, keep-on-absence like cameras).

## Non-goals / anti-goals
- No iSCSI (software/initiator) cabling Ã¢â‚¬â€ Ethernet MAC matching already covers the physical port.
- No storage-array (MSA) target-side cabling here.
- Do not delete or move unmarked (manual) cables; do not remove a cable just because a MAC/WWN aged out this run.

## Approach (chosen)
**Match from vCenter identity Ã¢â€ â€™ existing switch/SAN evidence.**

1. **Collect host adapters from vCenter** (`collectors/vcenter.py`): per host Ã¢â€ â€™
   `{host_name, host_serial?, nics:[{name,mac,driver,speed_mb}], fc_hbas:[{name,port_wwn,node_wwn,speed}]}`.
   Host identity Ã¢â€ â€ NetBox `dcim.Device`: match by normalized short hostname (strip domain), fallback serial.

2. **Ethernet cables** (needs Cisco MAC-table pass, same run):
   - Reuse `build_mac_map(collected)` Ã¢â€ â€™ `{mac: (switch_ip, port, vid)}`.
   - For each host NIC, look up its MAC Ã¢â€ â€™ ensure a host interface (`vmnicX`) + cable to the switch access port.
   - Reuse the camera-style cable reconciler generalized to "device interface Ã¢â€ â€ switch interface" (marker `netbox-sync: mac-table`).

3. **FC cables** (needs SAN nameserver, same run):
   - SAN switch interfaces already carry `F-Port <wwn>` in description (written by `sync_san_interfaces`).
   - For each host HBA port-WWN, find the SAN interface whose description contains that WWN Ã¢â€ â€™ ensure host `vmhbaX` interface + FC cable.
   - Marker `netbox-sync: fc host`.

## Constraints
- vCenter read-only; host match is best-effort (skip host if no device match, log WARN).
- Cable reconciliation is **keep-on-absence**: only create/move on positive evidence; never delete on absence.
- All cable ops scoped to our marker; manual cables untouched.
- Ethernet cabling runs inside the nightly Cisco pass (MAC map is in memory); FC cabling runs inside the SAN pass (nameserver interfaces fresh). vCenter adapter collection runs once, before both.

## Left to the builder
- Exact interface type codes for 1G/10G/25G NICs and 8/16/32G FC.
- Whether to gate behind `VCENTER_SYNC_ENABLED` (recommended: yes) plus a new `HOST_CABLING_ENABLED` flag.
