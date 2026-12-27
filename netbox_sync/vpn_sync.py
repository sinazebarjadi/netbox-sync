"""Site-to-site VPN writer for NetBox `vpn` models.

Normalizes IPsec/GRE tunnel metadata collected from FortiGate, Cisco FTD (via
FMC), and MikroTik RouterOS and idempotently reconciles:
  - vpn.TunnelGroup
  - vpn.IKEProposal / vpn.IKEPolicy
  - vpn.IPSecProposal / vpn.IPSecPolicy / vpn.IPSecProfile
  - vpn.Tunnel / vpn.TunnelTermination (linking local/peer devices, interfaces, and IPs)

Preshared keys and secrets are intentionally never stored in NetBox.
"""
import ipaddress
import re

from netbox_sync.config import log
from netbox_sync.netbox import _safe_slug, get_netbox

_ENC_MAP = {
    "aes128": "aes-128-cbc",
    "aes-128": "aes-128-cbc",
    "aes-128-cbc": "aes-128-cbc",
    "aes128-cbc": "aes-128-cbc",
    "aes128gcm": "aes-128-gcm",
    "aes-128-gcm": "aes-128-gcm",
    "aes192": "aes-192-cbc",
    "aes-192": "aes-192-cbc",
    "aes-192-cbc": "aes-192-cbc",
    "aes192-cbc": "aes-192-cbc",
    "aes192gcm": "aes-192-gcm",
    "aes-192-gcm": "aes-192-gcm",
    "aes256": "aes-256-cbc",
    "aes-256": "aes-256-cbc",
    "aes-256-cbc": "aes-256-cbc",
    "aes256-cbc": "aes-256-cbc",
    "aes256gcm": "aes-256-gcm",
    "aes-256-gcm": "aes-256-gcm",
    "3des": "3des-cbc",
    "3des-cbc": "3des-cbc",
    "des": "des-cbc",
    "des-cbc": "des-cbc",
}

_AUTH_MAP = {
    "sha1": "hmac-sha1",
    "sha-1": "hmac-sha1",
    "hmac-sha1": "hmac-sha1",
    "sha256": "hmac-sha256",
    "sha-256": "hmac-sha256",
    "hmac-sha256": "hmac-sha256",
    "sha384": "hmac-sha384",
    "sha-384": "hmac-sha384",
    "hmac-sha384": "hmac-sha384",
    "sha512": "hmac-sha512",
    "sha-512": "hmac-sha512",
    "hmac-sha512": "hmac-sha512",
    "md5": "hmac-md5",
    "hmac-md5": "hmac-md5",
}

_VALID_DH_GROUPS = {1, 2, 5} | set(range(14, 35))
_DH_NAMED_MAP = {
    "modp768": 1, "group1": 1, "dh1": 1, "group-1": 1,
    "modp1024": 2, "group2": 2, "dh2": 2, "group-2": 2,
    "modp1536": 5, "group5": 5, "dh5": 5, "group-5": 5,
    "modp2048": 14, "group14": 14, "dh14": 14, "group-14": 14,
    "modp3072": 15, "group15": 15, "dh15": 15, "group-15": 15,
    "modp4096": 16, "group16": 16, "dh16": 16, "group-16": 16,
    "modp6144": 17, "group17": 17, "dh17": 17, "group-17": 17,
    "modp8192": 18, "group18": 18, "dh18": 18, "group-18": 18,
    "ecp256": 19, "group19": 19, "dh19": 19, "group-19": 19, "nistp256": 19,
    "ecp384": 20, "group20": 20, "dh20": 20, "group-20": 20, "nistp384": 20,
    "ecp521": 21, "group21": 21, "dh21": 21, "group-21": 21, "nistp521": 21,
}

_VALID_ENCAP = {
    "ipsec-transport", "ipsec-tunnel", "ip-ip", "gre", "wireguard", "openvpn", "l2tp", "pptp",
}
_VALID_STATUS = {"planned", "active", "disabled"}
_VALID_TERM_ROLE = {"peer", "hub", "spoke"}

_VPN_CACHE = {}


def reset_vpn_caches():
    """Clear per-run VPN lookup caches."""
    _VPN_CACHE.clear()


def _obj_id(val):
    if val is None or isinstance(val, int):
        return val
    return getattr(val, "id", None)


def _choice_val(val, default=None):
    if val is None:
        return default
    if isinstance(val, str):
        return val
    return getattr(val, "value", None) or str(val)


def norm_enc(val):
    s = str(val or "").strip().lower().replace("_", "-")
    return _ENC_MAP.get(s)


def norm_auth(val):
    s = str(val or "").strip().lower().replace("_", "-")
    return _AUTH_MAP.get(s)


def norm_dh(val):
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if val in _VALID_DH_GROUPS else None
    s = str(val).strip().lower().replace("_", "-")
    if not s or s in ("none", "off", "disable", "disabled"):
        return None
    for part in re.split(r"[\s,;]+", s):
        if part in _DH_NAMED_MAP:
            return _DH_NAMED_MAP[part]
        m = re.search(r"(\d+)$", part)
        if m:
            n = int(m.group(1))
            if n in _VALID_DH_GROUPS:
                return n
    return None


def norm_duration_seconds(val):
    """Parse seconds int or RouterOS-style duration like '1d', '12h', '30m', '3600s'."""
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val if val > 0 else None
    s = str(val).strip().lower()
    if s.isdigit():
        n = int(s)
        return n if n > 0 else None
    total = 0
    matched = False
    for num, unit in re.findall(r"(\d+)\s*([dhms])", s):
        matched = True
        total += int(num) * {"d": 86400, "h": 3600, "m": 60, "s": 1}[unit]
    return total if (matched and total > 0) else None


def parse_proposal_token(token):
    """Split a FortiGate/composite proposal string like 'aes256-sha256' or 'aes256gcm-prfsha256'."""
    raw = str(token or "").strip().lower()
    if not raw:
        return None, None
    if raw in _ENC_MAP:
        return _ENC_MAP[raw], None
    # e.g. "aes-256-cbc/hmac-sha256" or "aes256-sha256" or "aes256gcm-prfsha384"
    parts = [p for p in re.split(r"[-_/]+", raw) if p]
    enc = None
    auth = None
    for i in range(len(parts)):
        # Try longest encryption prefix first (up to 3 parts like aes-256-gcm)
        for j in range(min(len(parts), i + 3), i, -1):
            cand = "-".join(parts[i:j])
            if cand in _ENC_MAP and enc is None:
                enc = _ENC_MAP[cand]
                break
        if enc and i > 0:
            pass
    # Fallback split by last dash for auth
    if "-" in raw:
        left, right = raw.rsplit("-", 1)
        if not enc:
            enc = _ENC_MAP.get(left)
        right_clean = right[3:] if right.startswith("prf") else right
        auth = _AUTH_MAP.get(right_clean) or _AUTH_MAP.get(right)
    if not enc:
        for k, v in _ENC_MAP.items():
            if raw.startswith(k):
                enc = v
                break
    if not auth:
        for p in reversed(parts):
            p_clean = p[3:] if p.startswith("prf") else p
            if p_clean in _AUTH_MAP:
                auth = _AUTH_MAP[p_clean]
                break
    return enc, auth


def _cache_bucket(api, bucket_name):
    return _VPN_CACHE.setdefault((id(api), bucket_name), {})


def _get_or_create_named(ep, name, payload, cache=None):
    clean_name = str(name)[:100]
    if cache is not None and clean_name in cache:
        return cache[clean_name]
    existing = ep.get(name=clean_name)
    if existing:
        if cache is not None:
            cache[clean_name] = existing.id
        return existing.id
    body = dict(payload)
    body["name"] = clean_name
    rec = ep.create(body)
    if cache is not None:
        cache[clean_name] = rec.id
    return rec.id


def _ensure_tunnel_group(api, group_name):
    ep = getattr(api.vpn, "tunnel_groups", None)
    if ep is None:
        return None
    clean_name = (group_name or "Site-to-Site IPsec").strip()[:100]
    cache = _cache_bucket(api, "tunnel_groups")
    if clean_name in cache:
        return cache[clean_name]
    slug = _safe_slug(clean_name)[:100]
    existing = ep.get(name=clean_name) or ep.get(slug=slug)
    if existing:
        cache[clean_name] = existing.id
        return existing.id
    rec = ep.create({
        "name": clean_name,
        "slug": slug,
        "description": "netbox-sync: automated VPN tunnel group",
    })
    cache[clean_name] = rec.id
    return rec.id


def _ensure_ike_policy(api, ike):
    if not ike:
        return None
    prop_ep = getattr(api.vpn, "ike_proposals", None)
    pol_ep = getattr(api.vpn, "ike_policies", None)
    if prop_ep is None or pol_ep is None:
        return None
    enc = norm_enc(ike.get("encryption"))
    auth = norm_auth(ike.get("authentication"))
    dh = norm_dh(ike.get("dh_group"))
    if not enc or not dh:
        return None
    if not auth and not enc.endswith("-gcm"):
        return None
    auth_method = str(ike.get("auth_method") or "preshared-keys").strip().lower()
    if auth_method not in ("preshared-keys", "certificates", "rsa-signatures", "dsa-signatures"):
        auth_method = "preshared-keys"
    lifetime = norm_duration_seconds(ike.get("lifetime"))

    prop_parts = [enc]
    if auth:
        prop_parts.append(auth)
    prop_parts.append(f"dh{dh}")
    if lifetime:
        prop_parts.append(f"{lifetime}s")
    if auth_method != "preshared-keys":
        prop_parts.append(auth_method[:8])
    prop_name = "-".join(prop_parts)[:100]

    prop_payload = {
        "authentication_method": auth_method,
        "encryption_algorithm": enc,
        "group": dh,
        "description": "netbox-sync: IKE proposal",
    }
    if auth:
        prop_payload["authentication_algorithm"] = auth
    if lifetime:
        prop_payload["sa_lifetime"] = lifetime
    prop_id = _get_or_create_named(
        prop_ep, prop_name, prop_payload, cache=_cache_bucket(api, "ike_proposals"))

    version = 2 if str(ike.get("version", "2")).strip() == "2" else 1
    mode = str(ike.get("mode") or "main").strip().lower()
    if mode not in ("main", "aggressive"):
        mode = "main"
    pol_name = f"ikev{version}" + (f"-{mode}" if version == 1 else "") + f"-{prop_name}"
    pol_name = pol_name[:100]
    pol_payload = {
        "version": version,
        "proposals": [prop_id],
        "description": "netbox-sync: IKE policy",
    }
    if version == 1:
        pol_payload["mode"] = mode
    return _get_or_create_named(
        pol_ep, pol_name, pol_payload, cache=_cache_bucket(api, "ike_policies"))


def _ensure_ipsec_policy(api, ipsec):
    if not ipsec:
        return None
    prop_ep = getattr(api.vpn, "ipsec_proposals", None)
    pol_ep = getattr(api.vpn, "ipsec_policies", None)
    if prop_ep is None or pol_ep is None:
        return None
    enc = norm_enc(ipsec.get("encryption"))
    auth = norm_auth(ipsec.get("authentication"))
    if not enc:
        return None
    if not auth and not enc.endswith("-gcm"):
        return None
    lifetime = norm_duration_seconds(ipsec.get("lifetime_seconds"))
    pfs = norm_dh(ipsec.get("pfs_group"))

    prop_parts = [enc]
    if auth:
        prop_parts.append(auth)
    if lifetime:
        prop_parts.append(f"{lifetime}s")
    prop_name = "-".join(prop_parts)[:100]

    prop_payload = {
        "encryption_algorithm": enc,
        "description": "netbox-sync: IPsec proposal",
    }
    if auth:
        prop_payload["authentication_algorithm"] = auth
    if lifetime:
        prop_payload["sa_lifetime_seconds"] = lifetime
    prop_id = _get_or_create_named(
        prop_ep, prop_name, prop_payload, cache=_cache_bucket(api, "ipsec_proposals"))

    pol_name = ("ipsec-" + prop_name + (f"-pfs{pfs}" if pfs else ""))[:100]
    pol_payload = {
        "proposals": [prop_id],
        "description": "netbox-sync: IPsec policy",
    }
    if pfs:
        pol_payload["pfs_group"] = pfs
    return _get_or_create_named(
        pol_ep, pol_name, pol_payload, cache=_cache_bucket(api, "ipsec_policies"))


def _ensure_ipsec_profile(api, ike, ipsec):
    prof_ep = getattr(api.vpn, "ipsec_profiles", None)
    if prof_ep is None:
        return None
    ike_pol_id = _ensure_ike_policy(api, ike)
    ipsec_pol_id = _ensure_ipsec_policy(api, ipsec)
    if not ike_pol_id and not ipsec_pol_id:
        return None
    mode = str((ipsec or {}).get("mode") or "esp").strip().lower()
    if mode not in ("esp", "ah"):
        mode = "esp"
    ike_tag = ""
    if ike:
        ike_tag = f"v{ike.get('version', 2)}-{norm_enc(ike.get('encryption')) or 'any'}-dh{norm_dh(ike.get('dh_group')) or '0'}"
    ipsec_tag = ""
    if ipsec:
        ipsec_tag = f"{norm_enc(ipsec.get('encryption')) or 'any'}-pfs{norm_dh(ipsec.get('pfs_group')) or '0'}"
    prof_name = f"{mode}:{ike_tag}/{ipsec_tag}".strip(":/")[:100]
    payload = {"mode": mode, "description": "netbox-sync: IPsec profile"}
    if ike_pol_id:
        payload["ike_policy"] = ike_pol_id
    if ipsec_pol_id:
        payload["ipsec_policy"] = ipsec_pol_id
    return _get_or_create_named(
        prof_ep, prof_name, payload, cache=_cache_bucket(api, "ipsec_profiles"))


def _ip_index(api):
    """Build cached {ipv4_host_str: (ip_id, assigned_type, assigned_id)} from IPAM."""
    key = (id(api), "ip_index")
    if key in _VPN_CACHE:
        return _VPN_CACHE[key]
    idx = {}
    ip_ep = getattr(getattr(api, "ipam", None), "ip_addresses", None)
    if ip_ep is None:
        return idx
    try:
        for rec in list(ip_ep.filter()):
            addr = str(getattr(rec, "address", "") or "").split("/", 1)[0].strip()
            if not addr:
                continue
            atype = getattr(rec, "assigned_object_type", None)
            aid = getattr(rec, "assigned_object_id", None)
            if not atype and getattr(rec, "assigned_object", None) is not None:
                ao = rec.assigned_object
                aid = getattr(ao, "id", None)
                atype = "dcim.interface" if hasattr(ao, "device") else None
            # Prefer interface-assigned IPs over unassigned records
            cur = idx.get(addr)
            if cur is None or (aid and not cur[2]):
                idx[addr] = (rec.id, atype, aid)
    except Exception as exc:
        log("DEBUG", f"  VPN IP index build skipped: {exc}")
    _VPN_CACHE[key] = idx
    return idx


def _resolve_device_id(api, dev_name):
    if not dev_name:
        return None
    cache = _cache_bucket(api, "device_ids")
    key = dev_name.strip().lower()
    if key in cache:
        return cache[key]
    dev = api.dcim.devices.get(name=dev_name.strip())
    did = dev.id if dev else None
    cache[key] = did
    return did


def _resolve_interface_id(api, device_id, iface_name):
    if not device_id or not iface_name:
        return None
    cache = _cache_bucket(api, "iface_ids")
    key = (int(device_id), iface_name.strip().lower())
    if key in cache:
        return cache[key]
    iface = api.dcim.interfaces.get(device_id=device_id, name=iface_name.strip())
    iid = iface.id if iface else None
    cache[key] = iid
    return iid


def _ensure_virtual_tunnel_interface(api, dev_id, vti_name, underlay_iface_id=None, enabled=True):
    """Get or create a dedicated virtual tunnel interface on `dev_id` so multiple
    tunnels over one WAN underlay never hit NetBox's 1-tunnel-per-interface limit."""
    ifaces_ep = getattr(getattr(api, "dcim", None), "interfaces", None)
    if ifaces_ep is None or not dev_id or not vti_name:
        return None
    cache = _cache_bucket(api, "vti_ifaces")
    raw = str(vti_name).strip()[:64]
    ckey = (int(dev_id), raw.lower())
    if ckey in cache:
        return cache[ckey]
    for cand in (raw, f"vpn-{raw}"[:64]):
        existing = ifaces_ep.get(device_id=dev_id, name=cand)
        if existing:
            desc = str(getattr(existing, "description", "") or "")
            if desc.startswith("netbox-sync: vpn") or str(getattr(existing, "type", "") or "").lower() == "virtual":
                cache[ckey] = existing.id
                return existing.id
            continue
        payload = {
            "device": dev_id,
            "name": cand,
            "type": "virtual",
            "enabled": bool(enabled),
            "mgmt_only": False,
            "description": "netbox-sync: vpn tunnel interface",
        }
        if underlay_iface_id:
            payload["parent"] = underlay_iface_id
        try:
            rec = ifaces_ep.create(payload)
            cache[ckey] = rec.id
            return rec.id
        except Exception as exc:
            log("DEBUG", f"  VTI interface create failed on device {dev_id} ({cand}): {exc}")
            return None
    return None


def _resolve_termination(api, term):
    """Turn one normalized termination dict into NetBox TunnelTermination fields or None."""
    role = str(term.get("role") or "peer").strip().lower()
    if role not in _VALID_TERM_ROLE:
        role = "peer"

    outside_ip = str(term.get("outside_ip") or "").split("/", 1)[0].strip()
    if outside_ip in ("0.0.0.0", "::", ""):
        outside_ip = ""

    ip_entry = _ip_index(api).get(outside_ip) if outside_ip else None
    outside_ip_id = ip_entry[0] if ip_entry else None

    dev_id = term.get("device_id") or _resolve_device_id(api, term.get("device_name"))
    underlay_iface_id = _resolve_interface_id(api, dev_id, term.get("interface"))
    iface_id = underlay_iface_id
    if term.get("virtual_interface") and dev_id:
        vti_id = _ensure_virtual_tunnel_interface(
            api, dev_id, term["virtual_interface"],
            underlay_iface_id=underlay_iface_id,
            enabled=term.get("enabled", True),
        )
        if vti_id:
            iface_id = vti_id

    # If no local device/interface given (e.g. remote peer IP), check if the IP belongs to a NetBox device
    ttype = None
    tid = None
    if iface_id:
        ttype, tid = "dcim.interface", iface_id
    elif dev_id:
        ttype, tid = "dcim.device", dev_id
    elif ip_entry and ip_entry[1] and ip_entry[2]:
        ttype, tid = ip_entry[1], ip_entry[2]

    if not tid and not outside_ip_id:
        return None
    out = {"role": role}
    if ttype and tid:
        out["termination_type"] = ttype
        out["termination_id"] = tid
    if outside_ip_id:
        out["outside_ip"] = outside_ip_id
    return out


def _sync_tunnel_terminations(api, tunnel_id, desired_terms):
    ep = getattr(api.vpn, "tunnel_terminations", None)
    if ep is None:
        return 0
    existing = list(ep.filter(tunnel_id=tunnel_id))
    resolved = []
    seen_keys = set()
    for t in desired_terms:
        fields = _resolve_termination(api, t)
        if not fields:
            continue
        key = (
            fields.get("termination_type"),
            fields.get("termination_id"),
            fields.get("outside_ip"),
            fields["role"],
        )
        if key not in seen_keys:
            seen_keys.add(key)
            resolved.append((key, fields))

    existing_by_key = {}
    stale = []
    for rec in existing:
        rec_key = (
            getattr(rec, "termination_type", None),
            getattr(rec, "termination_id", None),
            _obj_id(getattr(rec, "outside_ip", None)),
            _choice_val(getattr(rec, "role", None), "peer"),
        )
        if rec_key in seen_keys and rec_key not in existing_by_key:
            existing_by_key[rec_key] = rec
        else:
            stale.append(rec)

    for rec in stale:
        try:
            rec.delete()
        except Exception:
            pass

    synced = 0
    for key, fields in resolved:
        if key in existing_by_key:
            synced += 1
            continue
        payload = {"tunnel": tunnel_id, **fields}
        try:
            ep.create(payload)
            synced += 1
        except Exception as exc:
            log("DEBUG", f"  TunnelTermination create skipped for tunnel {tunnel_id}: {exc}")
    return synced


def sync_vpn_tunnels(tunnels, default_device_id=None, default_device_name=None, api=None):
    """Idempotently sync normalized VPN tunnel dicts to NetBox `vpn` models.

    Returns {"tunnels": n_synced, "terminations": n_terms}. Guarded cleanly when
    NetBox API lacks `.vpn` (e.g. legacy mock APIs).
    """
    if not tunnels:
        return {"tunnels": 0, "terminations": 0}
    api = api or get_netbox()
    vpn_api = getattr(api, "vpn", None)
    tunnels_ep = getattr(vpn_api, "tunnels", None) if vpn_api else None
    if tunnels_ep is None:
        return {"tunnels": 0, "terminations": 0}

    dev_prefix = ""
    if default_device_id and not default_device_name:
        try:
            dev_rec = api.dcim.devices.get(id=default_device_id)
            default_device_name = getattr(dev_rec, "name", None)
        except Exception:
            pass
    if default_device_name:
        dev_prefix = f"{default_device_name}: "

    synced_tunnels = 0
    synced_terms = 0
    for t in tunnels:
        raw_name = (t.get("name") or "").strip()
        if not raw_name:
            continue
        full_name = (f"{dev_prefix}{raw_name}" if dev_prefix and not raw_name.startswith(dev_prefix) else raw_name)[:100]
        status = str(t.get("status") or "active").strip().lower()
        if status not in _VALID_STATUS:
            status = "active"
        encap = str(t.get("encapsulation") or "ipsec-tunnel").strip().lower()
        if encap not in _VALID_ENCAP:
            encap = "ipsec-tunnel"

        group_id = _ensure_tunnel_group(api, t.get("group") or "Site-to-Site IPsec")
        profile_id = None
        if encap.startswith("ipsec"):
            try:
                profile_id = _ensure_ipsec_profile(api, t.get("ike"), t.get("ipsec"))
            except Exception as exc:
                log("DEBUG", f"  IPSecProfile skipped for {full_name}: {exc}")

        payload = {
            "name": full_name,
            "status": status,
            "encapsulation": encap,
            "description": str(t.get("description") or "")[:200],
            "comments": str(t.get("comments") or ""),
        }
        if group_id:
            payload["group"] = group_id
        if profile_id:
            payload["ipsec_profile"] = profile_id

        existing = tunnels_ep.get(name=full_name)
        if existing:
            payload["id"] = existing.id
            tunnels_ep.update([payload])
            tunnel_id = existing.id
        else:
            tunnel_id = tunnels_ep.create(payload).id
        synced_tunnels += 1

        raw_terms = list(t.get("terminations") or [])
        if default_device_id:
            for item in raw_terms:
                if item.get("is_local"):
                    item = dict(item)
                    item.setdefault("device_id", default_device_id)
        terms = []
        for item in raw_terms:
            nt = dict(item)
            if nt.get("is_local") and default_device_id and not nt.get("device_id"):
                nt["device_id"] = default_device_id
            terms.append(nt)
        synced_terms += _sync_tunnel_terminations(api, tunnel_id, terms)

    return {"tunnels": synced_tunnels, "terminations": synced_terms}
