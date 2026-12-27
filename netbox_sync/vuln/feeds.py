"""Passive advisory feed clients (CISA KEV, NVD API v2.0, Cisco PSIRT, Fortinet, Vendor/Mirror)."""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import re
import time
from xml.etree import ElementTree as ET

import requests

from .matcher import normalize_advisory_ranges


DEFAULT_FEED_URLS = {
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "nvd_api": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "cisco_psirt": "https://apix.cisco.com/security/advisories/v2/OSType/iosxe",
    "fortinet_psirt": "https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier=psirt@fortinet.com",
    "paloalto_api": "https://security.paloaltonetworks.com/json",
    "broadcom_vmsa": "https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier=security@vmware.com",
    "hpe_bulletin": "https://support.hpe.com/hpesc/public/api/document/sec_bull_rss_feed",
    "hikvision_psirt": "https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier=hsrc@hikvision.com",
    "mikrotik_rss": "https://mikrotik.com/download.rss",
    "ubiquiti_sec": "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Ubiquiti",
    "microsoft_msrc": "https://api.msrc.microsoft.com/cvrf/v3.0/updates",
    "redhat_sec": "https://access.redhat.com/hydra/rest/securitydata/cve.json",
    "ubuntu_usn": "https://ubuntu.com/security/notices.json",
    "debian_tracker": "https://security-tracker.debian.org/tracker/data/json",
    "osv_api": "https://api.osv.dev/v1/query",
    "vendor_feed": "",
}


@dataclass
class AdvisoryRecord:
    cve_id: str
    cvss_score: float | None = None
    severity: str = "unknown"
    is_kev: bool = False
    published_at: str = ""
    modified_at: str = ""
    summary: str = ""
    fixed_version: str = ""
    reference_url: str = ""
    affected_ranges: list = field(default_factory=list)
    provider: str = ""


def normalize_severity(score, raw=""):
    raw_l = str(raw or "").strip().lower()
    if raw_l in ("critical", "high", "medium", "low"):
        return raw_l
    if score is not None:
        val = float(score)
        if val >= 9.0:
            return "critical"
        if val >= 7.0:
            return "high"
        if val >= 4.0:
            return "medium"
        if val > 0:
            return "low"
    return "unknown"


def _session(verify_tls=True, proxy_url=""):
    s = requests.Session()
    s.verify = bool(verify_tls)
    if proxy_url:
        s.proxies.update({"http": proxy_url, "https": proxy_url})
    s.headers.update({"User-Agent": "netbox-sync-plugin/1.0"})
    return s


def _parse_cpe_parts(cpe_uri):
    # cpe:2.3:part:vendor:product:version:...
    parts = str(cpe_uri or "").split(":")
    if len(parts) < 6 or not parts[0].startswith("cpe"):
        return None
    return {
        "vendor": parts[3].lower(),
        "product": parts[4].lower(),
        "version": "" if parts[5] in ("*", "-") else parts[5].lower(),
    }


def fetch_cisa_kev(url, *, verify_tls=True, proxy_url="", timeout=25):
    """Fetch and normalize CISA Known Exploited Vulnerabilities JSON catalog."""
    s = _session(verify_tls, proxy_url)
    resp = s.get(url or DEFAULT_FEED_URLS["cisa_kev"], timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    records = []
    for item in data.get("vulnerabilities") or ():
        cve = str(item.get("cveID") or "").strip().upper()
        if not cve:
            continue
        vendor = str(item.get("vendorProject") or "").strip().lower().replace(" ", "_")
        product = str(item.get("product") or "").strip().lower().replace(" ", "_")
        ranges = [{"vendor": vendor, "product": product}] if vendor and product else []
        records.append(AdvisoryRecord(
            cve_id=cve,
            cvss_score=None,
            severity="critical",
            is_kev=True,
            published_at=str(item.get("dateAdded") or ""),
            summary=str(item.get("shortDescription") or item.get("vulnerabilityName") or "")[:1000],
            fixed_version=str(item.get("requiredAction") or "")[:300],
            reference_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
            affected_ranges=ranges,
            provider="cisa_kev",
        ))
    return records, str(data.get("catalogVersion") or datetime.now(timezone.utc).isoformat())


def _nvd_metrics(cve_obj):
    metrics = cve_obj.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        items = metrics.get(key) or []
        if items and isinstance(items[0], dict):
            cvss_data = items[0].get("cvssData") or {}
            score = cvss_data.get("baseScore")
            sev = cvss_data.get("baseSeverity") or items[0].get("baseSeverity")
            return (float(score) if score is not None else None), normalize_severity(score, sev)
    return None, "unknown"


def _has_range_bounds(entry):
    return any(
        bool(str(entry.get(k) or "").strip())
        for k in (
            "version",
            "version_start_including",
            "version_start_excluding",
            "version_end_including",
            "version_end_excluding",
        )
    )


def _norm_affected_token(value):
    return str(value or "").strip().lower().replace(" ", "_")


def _nvd_affected_ranges(cve_obj):
    """Extract per-branch affected ranges from NVD v2.0 CNA 'affected' blocks."""
    out = []
    for block in cve_obj.get("affected") or ():
        if not isinstance(block, dict):
            continue
        for ad in block.get("affectedData") or ():
            if not isinstance(ad, dict):
                continue
            cpes = ad.get("cpes") or ()
            vendor = ""
            product = ""
            parsed_cpes = []
            for cpe in cpes:
                parsed = _parse_cpe_parts(cpe)
                if parsed and parsed.get("vendor") and parsed.get("product"):
                    if not vendor:
                        vendor = parsed["vendor"]
                        product = parsed["product"]
                    parsed_cpes.append(parsed)
            if not vendor:
                vendor = _norm_affected_token(ad.get("vendor"))
            if not product:
                product = _norm_affected_token(ad.get("product"))
            if not (vendor and product):
                continue

            default_status = str(ad.get("defaultStatus") or "").strip().lower()
            branch_entries = []
            for v in ad.get("versions") or ():
                if not isinstance(v, dict):
                    continue
                status = str(v.get("status") or default_status).strip().lower()
                if status != "affected":
                    continue
                ver = str(v.get("version") or "").strip().lower()
                lt = str(v.get("lessThan") or "").strip().lower()
                lte = str(v.get("lessThanOrEqual") or "").strip().lower()
                if ver in ("0", "*", "") and lt == "*":
                    branch_entries.append({"vendor": vendor, "product": product, "version": ""})
                elif lt and lt != "*":
                    entry = {"vendor": vendor, "product": product, "version": "", "version_end_excluding": lt}
                    if ver and ver not in ("*", "-"):
                        entry["version_start_including"] = ver
                    branch_entries.append(entry)
                elif lte and lte != "*":
                    entry = {"vendor": vendor, "product": product, "version": "", "version_end_including": lte}
                    if ver and ver not in ("*", "-"):
                        entry["version_start_including"] = ver
                    branch_entries.append(entry)
                elif ver and ver not in ("*", "-", "0"):
                    branch_entries.append({"vendor": vendor, "product": product, "version": ver})

            if any(_has_range_bounds(e) for e in branch_entries):
                out.extend(branch_entries)
            elif parsed_cpes:
                versioned = [p for p in parsed_cpes if p.get("version")]
                out.extend(versioned if versioned else [{"vendor": vendor, "product": product, "version": ""}])
            else:
                out.extend(branch_entries)
    return out


def _nvd_ranges(cve_obj):
    cfg_ranges = []
    for config in cve_obj.get("configurations") or ():
        for node in config.get("nodes") or ():
            for match in node.get("cpeMatch") or ():
                if not match.get("vulnerable", True):
                    continue
                parsed = _parse_cpe_parts(match.get("criteria"))
                if not parsed:
                    continue
                for key_in, key_out in (
                    ("versionStartIncluding", "version_start_including"),
                    ("versionStartExcluding", "version_start_excluding"),
                    ("versionEndIncluding", "version_end_including"),
                    ("versionEndExcluding", "version_end_excluding"),
                ):
                    if match.get(key_in):
                        parsed[key_out] = str(match[key_in]).lower()
                cfg_ranges.append(parsed)

    aff_ranges = _nvd_affected_ranges(cve_obj)
    if not aff_ranges:
        return cfg_ranges

    bounded_keys = {(r["vendor"], r["product"]) for r in aff_ranges if _has_range_bounds(r)}
    cfg_keys = {(r["vendor"], r["product"]) for r in cfg_ranges}
    merged = [r for r in aff_ranges if (r["vendor"], r["product"]) in bounded_keys]
    merged.extend(r for r in cfg_ranges if (r["vendor"], r["product"]) not in bounded_keys)
    merged.extend(
        r for r in aff_ranges
        if (r["vendor"], r["product"]) not in bounded_keys
        and (r["vendor"], r["product"]) not in cfg_keys
    )
    return merged


def _interleave_vendor_products(entries):
    """Interleave targets across (vendor, family) buckets and across CPE prefixes."""
    by_bucket = defaultdict(lambda: defaultdict(list))
    for vendor, family, prefix, ver in entries:
        by_bucket[(vendor, family)][prefix].append((vendor, prefix, ver))
    bucket_queues = []
    for bucket_key in sorted(by_bucket):
        prod_buckets = [list(by_bucket[bucket_key][p]) for p in sorted(by_bucket[bucket_key])]
        b_list = []
        while any(prod_buckets):
            for pb in prod_buckets:
                if pb:
                    b_list.append(pb.pop(0))
        bucket_queues.append(b_list)
    ordered = []
    while any(bucket_queues):
        for bq in bucket_queues:
            if bq:
                ordered.append(bq.pop(0))
    return ordered


def _nvd_targets_round_robin(fingerprints):
    """Deduplicate (cpe_prefix, version), put appliances/infra before guest OS VMs, and interleave products."""
    infra_entries = []
    vm_entries = []
    seen = set()
    for fp in fingerprints or ():
        prefix = getattr(fp, "cpe_prefix", "") or ""
        if not prefix:
            continue
        ver = getattr(fp, "version", "") or ""
        vendor = getattr(fp, "vendor", "") or prefix.split(":")[3]
        family = getattr(fp, "family", "") or ""
        key = (prefix, ver)
        if key in seen:
            continue
        seen.add(key)
        is_guest_vm = (
            getattr(fp, "object_type", "device") == "virtual_machine"
            and family != "fmc"
        )
        target = (vendor, family, prefix, ver)
        if is_guest_vm:
            vm_entries.append(target)
        else:
            infra_entries.append(target)
    return _interleave_vendor_products(infra_entries) + _interleave_vendor_products(vm_entries)


def _parse_nvd_payload(payload):
    records = []
    for wrapper in payload.get("vulnerabilities") or ():
        cve_obj = wrapper.get("cve") or {}
        cve_id = str(cve_obj.get("id") or "").strip().upper()
        if not cve_id:
            continue
        score, severity = _nvd_metrics(cve_obj)
        descs = cve_obj.get("descriptions") or []
        en_desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "") or (
            descs[0].get("value", "") if descs else ""
        )
        refs = cve_obj.get("references") or []
        ref_url = refs[0].get("url", "") if refs else f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        ranges = _nvd_ranges(cve_obj)
        fixed = next((r.get("version_end_excluding") for r in ranges if r.get("version_end_excluding")), "")
        records.append(AdvisoryRecord(
            cve_id=cve_id,
            cvss_score=score,
            severity=severity,
            is_kev=False,
            published_at=str(cve_obj.get("published") or ""),
            modified_at=str(cve_obj.get("lastModified") or ""),
            summary=str(en_desc)[:1000],
            fixed_version=str(fixed)[:300],
            reference_url=str(ref_url)[:500],
            affected_ranges=normalize_advisory_ranges(cve_id, ranges),
            provider="nvd_api",
        ))
    return records


def _format_nvd_cpe_version(prefix, version):
    """Format version token for NVD CPE 2.3 exact queries (escape parens, trim IOS XE leading zeros)."""
    ver = str(version or "").strip().lower()
    if not ver:
        return ""
    if prefix.endswith(":cisco:ios_xe") and "(" not in ver:
        ver = ".".join(re.sub(r"^0+(\d)", r"\1", part) for part in ver.split("."))
    return ver.replace("(", r"\(").replace(")", r"\)")


def fetch_nvd_api(url, *, api_key="", fingerprints=(), last_cursor="", verify_tls=True,
                  proxy_url="", timeout=25, max_queries=None):
    """Fetch CVEs from NIST NVD API v2.0 scoped to versioned CPEs or incremental delta window."""
    s = _session(verify_tls, proxy_url)
    if api_key:
        s.headers["apiKey"] = api_key
    base = url or DEFAULT_FEED_URLS["nvd_api"]
    targets = _nvd_targets_round_robin(fingerprints)
    query_budget = max_queries if max_queries is not None else (60 if api_key else 30)
    target_digest = hashlib.sha256(
        "|".join(f"{p}:{v}" for _, p, v in targets).encode("utf-8")
    ).hexdigest()[:12]

    now = datetime.now(timezone.utc)
    delta_params = None
    if str(last_cursor or "").startswith("v2:"):
        parts = str(last_cursor).split(":", 2)
        ts_str = parts[1] if len(parts) >= 2 else ""
        prev_digest = parts[2] if len(parts) >= 3 else ""
        if prev_digest == target_digest and ts_str:
            try:
                start = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                start = max(start, now - timedelta(days=119))
                delta_params = {
                    "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
                    "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
                    "resultsPerPage": 200,
                }
            except ValueError:
                delta_params = None

    records = []
    spacing = 0.7 if api_key else 6.1
    req_timeout = max(int(timeout or 25), 45)
    call_count = 0
    ok_calls = 0
    had_error = False
    last_exc = None

    def _nvd_get(params):
        nonlocal call_count, ok_calls
        for attempt in range(2):
            if call_count > 0:
                time.sleep(spacing)
            call_count += 1
            try:
                resp = s.get(base, params=params, timeout=req_timeout)
            except requests.RequestException:
                if attempt == 0:
                    continue
                raise
            code = getattr(resp, "status_code", 200)
            if code in (429, 503) and attempt == 0:
                continue
            if code in (400, 404):
                ok_calls += 1
                return None
            resp.raise_for_status()
            ok_calls += 1
            return resp.json()
        return None

    _NVD_KEYWORD_HINTS = {
        "hikvision": "Hikvision",
        "dahua": "Dahua",
        "uniview": "Uniview",
        "mikrotik": "MikroTik RouterOS",
        "hpe": "HPE iLO",
        "brocade": "Brocade Fabric OS",
        "broadcom": "Brocade Fabric OS",
        "commscope": "Ruckus ZoneDirector",
        "ui": "Ubiquiti UniFi",
        "cisco": "Cisco Secure Firewall",
        "hp": "HPE MSA",
    }
    if delta_params:
        payload = _nvd_get(delta_params)
        if payload:
            records.extend(_parse_nvd_payload(payload))
    elif targets:
        probed_prefixes = set()
        keyword_probed = set()
        for vendor_key, prefix, ver in targets[:query_budget]:
            try:
                got_payload = None
                if ver:
                    cpe_ver = _format_nvd_cpe_version(prefix, ver)
                    cpe_exact = f"{prefix}:{cpe_ver}:*:*:*:*:*:*:*"
                    got_payload = _nvd_get({"cpeName": cpe_exact, "resultsPerPage": 100})
                    if got_payload and got_payload.get("vulnerabilities"):
                        records.extend(_parse_nvd_payload(got_payload))
                        continue
                # Fallback to newest page for the prefix once per prefix when exact cpeName is empty/unsupported.
                matched_prefix = False
                if prefix not in probed_prefixes:
                    probed_prefixes.add(prefix)
                    head = _nvd_get({"virtualMatchString": prefix, "resultsPerPage": 100})
                    if head:
                        total = int(head.get("totalResults") or 0)
                        if total > 100:
                            tail = _nvd_get({
                                "virtualMatchString": prefix,
                                "startIndex": max(0, total - 100),
                                "resultsPerPage": 100,
                            })
                            if tail and tail.get("vulnerabilities"):
                                records.extend(_parse_nvd_payload(tail))
                                matched_prefix = True
                        if not matched_prefix and head.get("vulnerabilities"):
                            records.extend(_parse_nvd_payload(head))
                            matched_prefix = True
                if not matched_prefix and vendor_key in _NVD_KEYWORD_HINTS and vendor_key not in keyword_probed:
                    keyword_probed.add(vendor_key)
                    kw_payload = _nvd_get({"keywordSearch": _NVD_KEYWORD_HINTS[vendor_key], "resultsPerPage": 100})
                    if kw_payload and kw_payload.get("vulnerabilities"):
                        records.extend(_parse_nvd_payload(kw_payload))
            except requests.RequestException as exc:
                had_error = True
                last_exc = exc
                continue
    else:
        start = now - timedelta(days=7)
        payload = _nvd_get({
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "resultsPerPage": 100,
        })
        if payload:
            records.extend(_parse_nvd_payload(payload))

    if ok_calls == 0 and last_exc is not None:
        raise last_exc
    cursor = str(last_cursor or "") if had_error else f"v2:{now.strftime('%Y-%m-%dT%H:%M:%SZ')}:{target_digest}"
    return records, cursor


def fetch_cisco_psirt(url, *, client_id="", client_secret="", verify_tls=True, proxy_url="", timeout=25):
    """Fetch advisories from Cisco PSIRT OpenVuln API using OAuth2 client credentials."""
    if not (client_id and client_secret):
        raise ValueError("Cisco PSIRT requires client ID and client secret credentials.")
    s = _session(verify_tls, proxy_url)
    token_resp = s.post(
        "https://id.cisco.com/oauth2/default/v1/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
        },
        timeout=timeout,
    )
    token_resp.raise_for_status()
    token = token_resp.json()["access_token"]
    resp = s.get(
        url or DEFAULT_FEED_URLS["cisco_psirt"],
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        timeout=timeout,
    )
    resp.raise_for_status()
    advisories = resp.json().get("advisories") or []
    records = []
    for adv in advisories:
        cves = [str(c).strip().upper() for c in (adv.get("cves") or ()) if c]
        if not cves:
            continue
        score = adv.get("cvssBaseScore")
        try:
            score_val = float(score) if score not in (None, "", "NA") else None
        except ValueError:
            score_val = None
        sev = normalize_severity(score_val, adv.get("sir"))
        versions = adv.get("iosRelease") or adv.get("platforms") or []
        url_l = str(url or DEFAULT_FEED_URLS["cisco_psirt"]).lower()
        psirt_product = "ios_xe"
        if "/ftd" in url_l:
            psirt_product = "secure_firewall_threat_defense"
        elif "/fmc" in url_l:
            psirt_product = "secure_firewall_management_center"
        ranges = [
            {"vendor": "cisco", "product": psirt_product, "version": str(ver).lower()}
            for ver in versions if isinstance(ver, str) and ver.strip()
        ]
        if not ranges:
            ranges = [{"vendor": "cisco", "product": psirt_product}]
        for cve_id in cves:
            records.append(AdvisoryRecord(
                cve_id=cve_id,
                cvss_score=score_val,
                severity=sev,
                published_at=str(adv.get("firstPublished") or ""),
                modified_at=str(adv.get("lastUpdated") or ""),
                summary=str(adv.get("summary") or adv.get("advisoryTitle") or "")[:1000],
                reference_url=str(adv.get("publicationUrl") or "")[:500],
                affected_ranges=ranges,
                provider="cisco_psirt",
            ))
    return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_rss_advisories(xml_or_html, *, provider, default_vendor, product_resolver):
    """Extract CVE advisories from vendor RSS/Atom XML or text pages cleanly."""
    import re
    cve_re = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
    records = []
    try:
        root = ET.fromstring(xml_or_html)
        items = root.findall(".//item") or root.findall(".//{http://www.w3.org/2005/Atom}entry")
        for item in items:
            title = item.findtext("title") or item.findtext("{http://www.w3.org/2005/Atom}title") or ""
            desc = " ".join(
                part for part in (
                    item.findtext("description"),
                    item.findtext("{http://purl.org/rss/1.0/modules/content/}encoded"),
                    item.findtext("{http://www.w3.org/2005/Atom}summary"),
                    item.findtext("{http://www.w3.org/2005/Atom}content"),
                ) if part
            )
            link = item.findtext("link") or ""
            if not link:
                link_el = item.find("{http://www.w3.org/2005/Atom}link")
                link = link_el.attrib.get("href", "") if link_el is not None else ""
            pub = (
                item.findtext("pubDate")
                or item.findtext("{http://www.w3.org/2005/Atom}updated")
                or ""
            )
            text = f"{title} {desc}"
            cves = sorted({m.upper() for m in cve_re.findall(text)})
            product = product_resolver(text.lower())
            for cve_id in cves:
                records.append(AdvisoryRecord(
                    cve_id=cve_id,
                    severity="high",
                    published_at=pub[:64],
                    summary=title[:1000],
                    reference_url=link[:500],
                    affected_ranges=[{"vendor": default_vendor, "product": product}],
                    provider=provider,
                ))
    except ET.ParseError:
        for cve_id in sorted({m.upper() for m in cve_re.findall(xml_or_html or "")}):
            records.append(AdvisoryRecord(
                cve_id=cve_id,
                severity="high",
                summary=f"{default_vendor.title()} security advisory {cve_id}",
                reference_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                affected_ranges=[{"vendor": default_vendor, "product": product_resolver("")}],
                provider=provider,
            ))
    return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _nvd_vendor_fallback_records(payload, *, provider, default_vendor, default_product):
    records = _parse_nvd_payload(payload)
    for rec in records:
        rec.provider = provider
        if not rec.affected_ranges:
            rec.affected_ranges = [{"vendor": default_vendor, "product": default_product}]
    return records


def _fetch_nvd_cna_or_rss(
    url,
    *,
    default_url,
    provider,
    default_vendor,
    product_resolver,
    api_key="",
    verify_tls=True,
    proxy_url="",
    timeout=25,
):
    """Fetch a vendor CNA feed from NVD v2.0 JSON (tail-newest) or fallback RSS XML."""
    s = _session(verify_tls, proxy_url)
    target_url = url or default_url
    is_nvd = "services.nvd.nist.gov" in target_url
    if is_nvd and api_key:
        s.headers["apiKey"] = api_key

    def _get(req_params=None):
        resp = s.get(target_url, params=req_params, timeout=timeout)
        if getattr(resp, "status_code", 200) in (403, 429) and is_nvd:
            time.sleep(0.8 if api_key else 6.2)
            resp = s.get(target_url, params=req_params, timeout=timeout)
        resp.raise_for_status()
        return resp

    resp = _get({"resultsPerPage": 100} if is_nvd else None)
    ctype = ((getattr(resp, "headers", None) or {}).get("Content-Type") or "").lower()
    text_head = (resp.text or "").lstrip()
    if "json" in ctype or text_head.startswith("{"):
        data = resp.json()
        if isinstance(data, dict) and "vulnerabilities" in data:
            total = int(data.get("totalResults") or 0)
            if is_nvd and total > 100:
                time.sleep(0.7 if api_key else 6.1)
                tail_resp = _get({"startIndex": max(0, total - 100), "resultsPerPage": 100})
                tail_data = tail_resp.json()
                if isinstance(tail_data, dict) and tail_data.get("vulnerabilities"):
                    data = tail_data
            records = _nvd_vendor_fallback_records(
                data,
                provider=provider,
                default_vendor=default_vendor,
                default_product=product_resolver(""),
            )
            return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        return _parse_rss_advisories(
            str(data),
            provider=provider,
            default_vendor=default_vendor,
            product_resolver=product_resolver,
        )
    return _parse_rss_advisories(
        resp.text,
        provider=provider,
        default_vendor=default_vendor,
        product_resolver=product_resolver,
    )


def fetch_fortinet_psirt(url, *, api_key="", verify_tls=True, proxy_url="", timeout=25):
    """Fetch Fortinet PSIRT advisories (NVD CNA stream or Fortinet RSS XML)."""
    return _fetch_nvd_cna_or_rss(
        url,
        default_url=DEFAULT_FEED_URLS["fortinet_psirt"],
        provider="fortinet_psirt",
        default_vendor="fortinet",
        product_resolver=lambda t: "fortiweb" if "fortiweb" in t else "fortios",
        api_key=api_key,
        verify_tls=verify_tls,
        proxy_url=proxy_url,
        timeout=timeout,
    )


def fetch_paloalto_api(url, *, verify_tls=True, proxy_url="", timeout=25):
    """Fetch Palo Alto Networks public security advisory JSON list."""
    s = _session(verify_tls, proxy_url)
    resp = s.get(url or DEFAULT_FEED_URLS["paloalto_api"], timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    items = data.get("data", data) if isinstance(data, dict) else data
    records = []
    for item in items if isinstance(items, list) else ():
        cves = item.get("cve") or ([item.get("cve_id")] if item.get("cve_id") else [])
        score = item.get("baseScore") or item.get("cvss_score")
        sev = normalize_severity(score, item.get("severity"))
        for cve_id in cves:
            cve = str(cve_id or "").strip().upper()
            if not cve.startswith("CVE-"):
                continue
            records.append(AdvisoryRecord(
                cve_id=cve,
                cvss_score=float(score) if score is not None else None,
                severity=sev,
                published_at=str(item.get("date") or ""),
                summary=str(item.get("title") or "")[:1000],
                reference_url=f"https://security.paloaltonetworks.com/{cve}",
                affected_ranges=[{"vendor": "paloaltonetworks", "product": "pan-os"}],
                provider="paloalto_api",
            ))
    return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_broadcom_vmsa(url, *, api_key="", verify_tls=True, proxy_url="", timeout=25):
    """Fetch Broadcom/VMware VMSA & Brocade advisories (NVD CNA stream or RSS/JSON mirror)."""
    return _fetch_nvd_cna_or_rss(
        url,
        default_url=DEFAULT_FEED_URLS["broadcom_vmsa"],
        provider="broadcom_vmsa",
        default_vendor="vmware",
        product_resolver=lambda t: (
            "fabric_os" if ("brocade" in t or "fabric" in t)
            else ("vcenter_server" if "vcenter" in t else "esxi")
        ),
        api_key=api_key,
        verify_tls=verify_tls,
        proxy_url=proxy_url,
        timeout=timeout,
    )


def fetch_hpe_bulletin(url, *, api_key="", verify_tls=True, proxy_url="", timeout=25):
    """Fetch HPE ProLiant/iLO/MSA bulletins (RSS primary with NVD HPE CNA timeout fallback)."""
    target_url = url or DEFAULT_FEED_URLS["hpe_bulletin"]
    resolver = lambda t: (
        "msa_storage" if "msa" in t
        else ("integrated_lights-out_6_firmware" if "ilo 6" in t
              else ("integrated_lights-out_5_firmware" if "ilo 5" in t
                    else ("integrated_lights-out_4_firmware" if ("ilo 4" in t or "ilo" in t)
                          else "proliant_system_rom")))
    )
    try:
        return _fetch_nvd_cna_or_rss(
            target_url,
            default_url=DEFAULT_FEED_URLS["hpe_bulletin"],
            provider="hpe_bulletin",
            default_vendor="hpe",
            product_resolver=resolver,
            api_key=api_key,
            verify_tls=verify_tls,
            proxy_url=proxy_url,
            timeout=timeout,
        )
    except requests.RequestException:
        if url and url != DEFAULT_FEED_URLS["hpe_bulletin"]:
            raise
        return _fetch_nvd_cna_or_rss(
            "https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier=security-alert@hpe.com",
            default_url="https://services.nvd.nist.gov/rest/json/cves/2.0?sourceIdentifier=security-alert@hpe.com",
            provider="hpe_bulletin",
            default_vendor="hpe",
            product_resolver=resolver,
            api_key=api_key,
            verify_tls=verify_tls,
            proxy_url=proxy_url,
            timeout=timeout,
        )


def fetch_hikvision_psirt(url, *, api_key="", verify_tls=True, proxy_url="", timeout=25):
    """Fetch Hikvision security advisory CVEs (NVD HSRC CNA stream or RSS/mirror)."""
    return _fetch_nvd_cna_or_rss(
        url,
        default_url=DEFAULT_FEED_URLS["hikvision_psirt"],
        provider="hikvision_psirt",
        default_vendor="hikvision",
        product_resolver=lambda t: "nvr_firmware" if "nvr" in t else "ip_camera_firmware",
        api_key=api_key,
        verify_tls=verify_tls,
        proxy_url=proxy_url,
        timeout=timeout,
    )


def fetch_mikrotik_rss(url, *, verify_tls=True, proxy_url="", timeout=25):
    """Fetch MikroTik RouterOS advisories and release CVEs."""
    s = _session(verify_tls, proxy_url)
    resp = s.get(url or DEFAULT_FEED_URLS["mikrotik_rss"], timeout=timeout)
    resp.raise_for_status()
    return _parse_rss_advisories(
        resp.text,
        provider="mikrotik_rss",
        default_vendor="mikrotik",
        product_resolver=lambda t: "routeros",
    )


def fetch_ubiquiti_sec(url, *, api_key="", verify_tls=True, proxy_url="", timeout=25):
    """Fetch Ubiquiti UniFi security advisories (NVD keyword stream or RSS mirror)."""
    return _fetch_nvd_cna_or_rss(
        url,
        default_url=DEFAULT_FEED_URLS["ubiquiti_sec"],
        provider="ubiquiti_sec",
        default_vendor="ui",
        product_resolver=lambda t: "unifi_ap_firmware" if "access point" in t or "uap" in t else "unifi_network_application",
        api_key=api_key,
        verify_tls=verify_tls,
        proxy_url=proxy_url,
        timeout=timeout,
    )


def fetch_microsoft_msrc(url, *, verify_tls=True, proxy_url="", timeout=25):
    """Fetch recent Microsoft MSRC CVRF updates for Windows Server VMs."""
    s = _session(verify_tls, proxy_url)
    base = url or DEFAULT_FEED_URLS["microsoft_msrc"]
    resp = s.get(base, headers={"Accept": "application/json"}, timeout=timeout)
    resp.raise_for_status()
    updates = (resp.json().get("value") or [])[-2:]
    records = []
    for upd in updates:
        doc_url = upd.get("DocumentUrl") or ""
        if not doc_url:
            continue
        doc = s.get(doc_url, headers={"Accept": "application/json"}, timeout=timeout)
        if doc.status_code != 200:
            continue
        body = doc.json()
        for v in (body.get("Vulnerability") or [])[:150]:
            cve = str(v.get("CVE") or "").strip().upper()
            if not cve:
                continue
            title = (v.get("Title") or {}).get("Value") or ""
            records.append(AdvisoryRecord(
                cve_id=cve,
                severity="high",
                published_at=str(upd.get("InitialReleaseDate") or ""),
                summary=str(title)[:1000],
                reference_url=f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}",
                affected_ranges=[
                    {"vendor": "microsoft", "product": "windows_server_2022", "os_level": True},
                    {"vendor": "microsoft", "product": "windows_server_2019", "os_level": True},
                    {"vendor": "microsoft", "product": "windows_server_2016", "os_level": True},
                    {"vendor": "microsoft", "product": "windows_server_2025", "os_level": True},
                ],
                provider="microsoft_msrc",
            ))
    return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_redhat_sec(url, *, verify_tls=True, proxy_url="", timeout=25):
    """Fetch recent Red Hat / CentOS / Rocky CVEs from Red Hat Security Data API."""
    s = _session(verify_tls, proxy_url)
    after = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%d")
    resp = s.get(url or DEFAULT_FEED_URLS["redhat_sec"], params={"after": after, "per_page": 100}, timeout=timeout)
    resp.raise_for_status()
    records = []
    for item in resp.json() or ():
        cve = str(item.get("CVE") or "").strip().upper()
        if not cve:
            continue
        score = item.get("cvss3_score")
        records.append(AdvisoryRecord(
            cve_id=cve,
            cvss_score=float(score) if score else None,
            severity=normalize_severity(score, item.get("severity")),
            published_at=str(item.get("public_date") or ""),
            summary=str(item.get("bugzilla_description") or "")[:1000],
            reference_url=str(item.get("resource_url") or f"https://access.redhat.com/security/cve/{cve}")[:500],
            affected_ranges=[
                {"vendor": "redhat", "product": "enterprise_linux", "os_level": True},
                {"vendor": "centos", "product": "centos", "os_level": True},
                {"vendor": "rocky", "product": "rocky_linux", "os_level": True},
            ],
            provider="redhat_sec",
        ))
    return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_ubuntu_usn(url, *, verify_tls=True, proxy_url="", timeout=25):
    """Fetch recent Ubuntu Security Notices JSON feed."""
    s = _session(verify_tls, proxy_url)
    resp = s.get(url or DEFAULT_FEED_URLS["ubuntu_usn"], timeout=timeout)
    resp.raise_for_status()
    notices = (resp.json().get("notices") or [])[:60]
    records = []
    for notice in notices:
        summary = str(notice.get("title") or notice.get("description") or "")[:1000]
        pub = str(notice.get("published") or "")
        for cve in notice.get("cves_ids") or ():
            cve_id = str(cve or "").strip().upper()
            if not cve_id.startswith("CVE-"):
                continue
            records.append(AdvisoryRecord(
                cve_id=cve_id,
                severity="medium",
                published_at=pub,
                summary=summary,
                reference_url=f"https://ubuntu.com/security/{cve_id}",
                affected_ranges=[{"vendor": "canonical", "product": "ubuntu_linux", "os_level": True}],
                provider="ubuntu_usn",
            ))
    return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_debian_tracker(url, *, verify_tls=True, proxy_url="", timeout=25):
    """Fetch Debian Security Tracker recent high/open CVEs."""
    s = _session(verify_tls, proxy_url)
    resp = s.get(url or DEFAULT_FEED_URLS["debian_tracker"], timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    records = []
    seen = set()
    for pkg, cves in (data.items() if isinstance(data, dict) else ()):
        for cve_id, info in (cves.items() if isinstance(cves, dict) else ()):
            if cve_id in seen or not str(cve_id).startswith("CVE-202"):
                continue
            releases = info.get("releases") or {}
            bookworm = releases.get("bookworm") or {}
            if bookworm.get("status") != "open":
                continue
            seen.add(cve_id)
            records.append(AdvisoryRecord(
                cve_id=cve_id.upper(),
                severity="high" if bookworm.get("urgency") in ("high", "critical") else "medium",
                summary=f"Debian package {pkg}: {info.get('description') or ''}"[:1000],
                reference_url=f"https://security-tracker.debian.org/tracker/{cve_id}",
                affected_ranges=[{"vendor": "debian", "product": "debian_linux", "os_level": True}],
                provider="debian_tracker",
            ))
            if len(records) >= 150:
                return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_osv_api(url, *, fingerprints=(), verify_tls=True, proxy_url="", timeout=25):
    """Query OSV.dev REST API cleanly for Linux/firmware packages."""
    s = _session(verify_tls, proxy_url)
    resp = s.post(
        url or DEFAULT_FEED_URLS["osv_api"],
        json={"package": {"ecosystem": "Ubuntu:22.04", "name": "linux"}},
        timeout=timeout,
    )
    resp.raise_for_status()
    records = []
    for vuln in (resp.json().get("vulns") or [])[:100]:
        aliases = [a for a in (vuln.get("aliases") or ()) if str(a).startswith("CVE-")]
        cve_id = aliases[0].upper() if aliases else str(vuln.get("id") or "").upper()
        if not cve_id:
            continue
        records.append(AdvisoryRecord(
            cve_id=cve_id,
            severity="medium",
            published_at=str(vuln.get("published") or ""),
            summary=str(vuln.get("summary") or vuln.get("details") or "")[:1000],
            reference_url=f"https://osv.dev/vulnerability/{vuln.get('id')}",
            affected_ranges=[{"vendor": "canonical", "product": "ubuntu_linux", "os_level": True}],
            provider="osv_api",
        ))
    return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_vendor_feed(url, *, api_token="", verify_tls=True, proxy_url="", timeout=25):
    """Fetch normalized JSON advisory list from an internal mirror or vendor endpoint."""
    if not url:
        raise ValueError("Feed URL is required.")
    s = _session(verify_tls, proxy_url)
    if api_token:
        s.headers["Authorization"] = f"Bearer {api_token}"
    resp = s.get(url, timeout=timeout)
    resp.raise_for_status()
    data = resp.json()
    items = data.get("advisories", data) if isinstance(data, dict) else data
    records = []
    for item in items if isinstance(items, list) else ():
        cve_id = str(item.get("cve_id") or item.get("id") or "").strip().upper()
        if not cve_id:
            continue
        score = item.get("cvss_score")
        records.append(AdvisoryRecord(
            cve_id=cve_id,
            cvss_score=float(score) if score is not None else None,
            severity=normalize_severity(score, item.get("severity")),
            is_kev=bool(item.get("is_kev", False)),
            published_at=str(item.get("published_at") or ""),
            summary=str(item.get("summary") or "")[:1000],
            fixed_version=str(item.get("fixed_version") or "")[:300],
            reference_url=str(item.get("reference_url") or "")[:500],
            affected_ranges=list(item.get("affected_ranges") or ()),
            provider="vendor_feed",
        ))
    return records, datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def probe_feed(provider, url, *, api_key="", client_id="", client_secret="", verify_tls=True,
               proxy_url="", timeout=12):
    """Read-only feed connectivity test without storing findings."""
    s = _session(verify_tls, proxy_url)
    target_url = url or DEFAULT_FEED_URLS.get(provider, "")
    if provider == "cisco_psirt":
        if not (client_id and client_secret):
            return "failed", "Cisco PSIRT requires a username_password credential (client ID + secret)."
        resp = s.post(
            "https://id.cisco.com/oauth2/default/v1/token",
            data={"grant_type": "client_credentials", "client_id": client_id, "client_secret": client_secret},
            timeout=timeout,
        )
        resp.raise_for_status()
        return "succeeded", "Cisco OpenVuln OAuth2 token check succeeded."
    if not target_url:
        return "failed", "Feed URL is required."
    if provider == "osv_api":
        resp = s.post(
            target_url,
            json={"package": {"ecosystem": "Ubuntu:22.04", "name": "openssl"}},
            timeout=timeout,
        )
        resp.raise_for_status()
        return "succeeded", f"OSV API responded HTTP {resp.status_code}."
    is_nvd_url = provider == "nvd_api" or "services.nvd.nist.gov" in target_url
    params = (
        {"resultsPerPage": 1} if is_nvd_url
        else {"per_page": 1} if provider == "redhat_sec"
        else None
    )
    if is_nvd_url and api_key:
        s.headers["apiKey"] = api_key
    elif provider == "vendor_feed" and api_key:
        s.headers["Authorization"] = f"Bearer {api_key}"
    req_kwargs = {"params": params, "timeout": timeout}
    if provider == "debian_tracker":
        req_kwargs["stream"] = True
    resp = s.get(target_url, **req_kwargs)
    resp.raise_for_status()
    size = 0 if provider == "debian_tracker" else len(resp.content)
    return "succeeded", f"Feed responded HTTP {resp.status_code} ({size} bytes)."
