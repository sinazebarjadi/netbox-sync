# SDD ledger — plan: docs/superpowers/plans/2026-12-12-host-cabling.md
Task 1: complete (tests: pytest tests/test_vcenter_host_adapters.py -> 3 passed)
Task 2: complete (tests: pytest tests/test_host_cabling.py -> 12 passed; suite 422/422)
Task 3: complete (tests: pytest tests/test_host_cabling_orchestration.py -> 5 passed; suite 427/427)
Ruling: perf — cache device/WWN indexes per run (full scans per host were too slow on prod). Cost if wrong: stale index mid-run if a device/interface is created concurrently (acceptable, next run reconciles).
Live test: 27 hosts / 45 FC cables / 0 skipped / no errors. Fixed 3 FC bugs (slug fallback, peer-cable detection, alias-HBA dedup). Ethernet needs real mac_map (nightly-only); FC verified end-to-end. 427/427.
Task 4: complete (tests: pytest tests/test_host_cabling_orchestration.py -> 7 passed; suite 440/440). Ethernet cabling wired into nightly run. All 4 tasks committed and pushed. Live test running on prod to verify with real mac_map.
Fix round (2026-12-15): nightly "added iLO" bug — data vmnic MACs were learned on OOB port-channels, misclassified as mgmt, renamed to iLO and cabled wrongly. Fixed: vmnics are never renamed; CDP is authoritative for the access port; Po/OOB-hit fallback noise ignored; iLO comes only from real BMC MACs (Redfish manager EthernetInterfaces, dedicated port preferred) with shared-NIC guard and Po refusal. Exact-only host name resolution + serial fallback for vCenter hosts registered by IP; non-server devices never get host NICs (camera collision cleaned).
Live verification: 27 hosts, 92/92 online vmnics cabled and CDP-verified; 33 iLO/BMC interfaces cabled (28 OOB switches + 5 site mgmt-VLAN access ports); 0 skipped, 0 shared-NIC; 45 FC cables unchanged; camera device clean. Suite 454/454.
