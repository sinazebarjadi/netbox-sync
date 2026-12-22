"""Passive advisory feed clients (CISA KEV, NVD API v2.0, Cisco PSIRT, Fortinet, Vendor/Mirror)."""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import time
from xml.etree import ElementTree as ET

import requests


DEFAULT_FEED_URLS = {
    "cisa_kev": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "nvd_api": "https://services.nvd.nist.gov/rest/json/cves/2.0",
    "cisco_psirt": "https://apix.cisco.com/security/advisories/v2/OSType/iosxe",
    "fortinet_psirt": "https://filestore.fortinet.com/product-downloads/psirt/fortinet-psirt.rss",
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


def _nvd_ranges(cve_obj):
    ranges = []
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
                ranges.append(parsed)
    return ranges


def _nvd_targets_round_robin(fingerprints):
    """Deduplicate (cpe_prefix, version) and interleave vendors so one vendor never crowds out others."""
    by_vendor = defaultdict(list)
    seen = set()
    for fp in fingerprints or ():
        prefix = getattr(fp, "cpe_prefix", "") or ""
        if not prefix:
            continue
        ver = getattr(fp, "version", "") or ""
        vendor = getattr(fp, "vendor", "") or prefix.split(":")[3]
        key = (prefix, ver)
        if key in seen:
            continue
        seen.add(key)
        by_vendor[vendor].append((vendor, prefix, ver))
    ordered = []
    buckets = [list(by_vendor[v]) for v in sorted(by_vendor)]
    while any(buckets):
        for b in buckets:
            if b:
                ordered.append(b.pop(0))
    return ordered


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
            affected_ranges=ranges,
            provider="nvd_api",
        ))
    return records


def fetch_nvd_api(url, *, api_key="", fingerprints=(), last_cursor="", verify_tls=True,
                  proxy_url="", timeout=25, max_queries=None):
    """Fetch CVEs from NIST NVD API v2.0 scoped to versioned CPEs or incremental delta window."""
    s = _session(verify_tls, proxy_url)
    if api_key:
        s.headers["apiKey"] = api_key
    base = url or DEFAULT_FEED_URLS["nvd_api"]
    targets = _nvd_targets_round_robin(fingerprints)
    query_budget = max_queries if max_queries is not None else (60 if api_key else 22)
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
    call_count = 0

    def _nvd_get(params):
        nonlocal call_count
        if call_count > 0:
            time.sleep(spacing)
        call_count += 1
        resp = s.get(base, params=params, timeout=timeout)
        if getattr(resp, "status_code", 200) in (400, 404):
            return None
        resp.raise_for_status()
        return resp.json()

    if delta_params:
        payload = _nvd_get(delta_params)
        if payload:
            records.extend(_parse_nvd_payload(payload))
    elif targets:
        probed_prefixes = set()
        for _, prefix, ver in targets[:query_budget]:
            got_payload = None
            if ver:
                cpe_exact = f"{prefix}:{ver}:*:*:*:*:*:*:*"
                got_payload = _nvd_get({"cpeName": cpe_exact, "resultsPerPage": 100})
                if got_payload and got_payload.get("vulnerabilities"):
                    records.extend(_parse_nvd_payload(got_payload))
                    continue
            # Fallback to newest page for the prefix once per prefix when exact cpeName is empty/unsupported.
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
                        if tail:
                            records.extend(_parse_nvd_payload(tail))
                            continue
                    records.extend(_parse_nvd_payload(head))
    else:
        start = now - timedelta(days=7)
        payload = _nvd_get({
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "pubEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "resultsPerPage": 100,
        })
        if payload:
            records.extend(_parse_nvd_payload(payload))

    cursor = f"v2:{now.strftime('%Y-%m-%dT%H:%M:%SZ')}:{target_digest}"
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
        ranges = [
            {"vendor": "cisco", "product": "ios_xe", "version": str(ver).lower()}
            for ver in versions if isinstance(ver, str) and ver.strip()
        ]
        if not ranges:
            ranges = [{"vendor": "cisco", "product": "ios_xe"}]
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


def fetch_fortinet_psirt(url, *, verify_tls=True, proxy_url="", timeout=25):
    """Fetch Fortinet PSIRT RSS advisories and map CVE identifiers cleanly."""
    import re
    s = _session(verify_tls, proxy_url)
    resp = s.get(url or DEFAULT_FEED_URLS["fortinet_psirt"], timeout=timeout)
    resp.raise_for_status()
    root = ET.fromstring(resp.text)
    cve_re = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
    records = []
    for item in root.findall(".//item"):
        title = item.findtext("title") or ""
        desc = item.findtext("description") or ""
        link = item.findtext("link") or ""
        pub = item.findtext("pubDate") or ""
        text = f"{title} {desc}"
        cves = sorted({m.upper() for m in cve_re.findall(text)})
        product = "fortiweb" if "fortiweb" in text.lower() else "fortios"
        for cve_id in cves:
            records.append(AdvisoryRecord(
                cve_id=cve_id,
                severity="high",
                published_at=pub[:64],
                summary=title[:1000],
                reference_url=link[:500],
                affected_ranges=[{"vendor": "fortinet", "product": product}],
                provider="fortinet_psirt",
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
    params = {"resultsPerPage": 1} if provider == "nvd_api" else None
    if provider == "nvd_api" and api_key:
        s.headers["apiKey"] = api_key
    elif provider == "vendor_feed" and api_key:
        s.headers["Authorization"] = f"Bearer {api_key}"
    resp = s.get(target_url, params=params, timeout=timeout)
    resp.raise_for_status()
    return "succeeded", f"Feed responded HTTP {resp.status_code} ({len(resp.content)} bytes)."
