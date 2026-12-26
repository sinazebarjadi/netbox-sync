"""Reusable native catalogs compiled into immutable synchronizer revisions."""
import re

from django.core.exceptions import ValidationError
from django.db import connection, transaction

from .config_schema import FAMILY_SPECS, PUBLIC_SPECS, normalize
from .credentials import CredentialStore
from .models import (
    SyncCollectorProfile, SyncConfigurationRevision, SyncConfigurationState,
    SyncCredential, SyncCredentialVersion, SyncMapping,
)

ROLE_NAMES = tuple(name for name in PUBLIC_SPECS
                   if name.startswith("DEFAULT_") and name != "DEFAULT_SITE_NAME")
COLLECTOR_SECRET_NAMES = {spec.name for specs in FAMILY_SPECS.values()
                          for spec in specs["credentials"]}
MAPPING_TYPES = {
    "site_keyword": "SITE_KEYWORD_MAP", "site_network": "SITE_IP_MAP",
    "ha_group": "RUCKUS_HA_MAP", "power_override": "POWER_DEFAULT_WATTS_JSON",
}


def family_ports(family):
    return {spec.name: spec for spec in PUBLIC_SPECS.values()
            if spec.family == family and spec.kind == "port"}


def primary_port_name(family):
    return next(name for name in family_ports(family) if name != "FORTIGATE_SSH_PORT")


def secret_values_for_references(references):
    """Decrypt only for a selected run, with each legacy setting mapped explicitly."""
    from .models import SyncCredentialVersion
    store = CredentialStore()
    versions = {str(version.uuid): version for version in SyncCredentialVersion.objects.filter(
        uuid__in=set(references.values()))}
    if set(versions) != set(references.values()):
        raise ValidationError("Selected configuration credentials are unavailable.")
    result = {}
    for name, version_uuid in references.items():
        version = versions[version_uuid]
        if not version.structured:
            result[name] = store.decrypt(version)
            continue
        parts = store.decrypt_parts(version)
        key = "password" if name.endswith("_PASS") else "username" if name.endswith("_USER") else "value"
        if not parts.get(key):
            raise ValidationError("Selected configuration credentials are unavailable.")
        result[name] = parts[key]
    return result


class CatalogService:
    @staticmethod
    def state():
        return SyncConfigurationState.objects.get_or_create(key="default")[0]

    @staticmethod
    def ordered_profiles(enabled_only=False):
        query = SyncCollectorProfile.objects.select_related("credential", "credential__current_version")
        if enabled_only:
            query = query.filter(enabled=True)
        return list(query.order_by("position", "created_at", "pk"))

    @staticmethod
    def secret_references():
        state = CatalogService.state()
        references = {}
        for name, credential_id, credential in (
            ("NETBOX_TOKEN", state.netbox_credential_id, state.netbox_credential),
            ("AE_API_KEY", state.assetexplorer_credential_id, state.assetexplorer_credential),
            ("VCENTER_USER", state.vcenter_credential_id, state.vcenter_credential),
            ("VCENTER_PASS", state.vcenter_credential_id, state.vcenter_credential),
        ):
            if credential_id and credential.current_version_id:
                references[name] = str(credential.current_version.uuid)
        for profile in CatalogService.ordered_profiles(enabled_only=True):
            if not profile.addresses or not profile.credential.current_version_id:
                continue
            version_uuid = str(profile.credential.current_version.uuid)
            if profile.family == "vcenter":
                references.setdefault("VCENTER_USER", version_uuid)
                references.setdefault("VCENTER_PASS", version_uuid)
                continue
            if profile.family in FAMILY_SPECS:
                for spec in FAMILY_SPECS[profile.family]["credentials"]:
                    references.setdefault(spec.name, version_uuid)
        return references

    @staticmethod
    def _vcenter_slug(name, fallback_index):
        slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(name or "").strip()).strip("-")
        return slug or f"vc{fallback_index}"

    @staticmethod
    def catalog_values(payload=None):
        """Current objects override their corresponding public legacy settings."""
        payload = payload or {}
        values = normalize(payload)
        # An optional empty URL stays empty; normalize turns missing settings into defaults.
        for name in ("NETBOX_URL", "AE_URL"):
            if name in payload:
                values[name] = payload[name]
        ordered = CatalogService.ordered_profiles(enabled_only=False)
        enabled_profiles = [profile for profile in ordered if profile.enabled]
        for family, specs in FAMILY_SPECS.items():
            selected = [profile for profile in enabled_profiles if profile.family == family]
            addresses = []
            for profile in selected:
                for address in profile.addresses:
                    if address not in addresses:
                        addresses.append(address)
            values[specs["range"].name] = addresses
            if selected:
                values[primary_port_name(family)] = selected[0].primary_port
                for name, spec in family_ports(family).items():
                    if name != primary_port_name(family):
                        values[name] = selected[0].additional_ports.get(name, spec.default)
                if family == "san_switch" and "strict_host_key" in (selected[0].options or {}):
                    values["SWITCH_STRICT_HOST_KEY"] = bool(selected[0].options["strict_host_key"])
                if family == "storage" and (selected[0].options or {}).get("auth_hash") in ("md5", "sha256"):
                    values["STORAGE_AUTH_HASH"] = selected[0].options["auth_hash"]
        vcenter_profiles = [profile for profile in ordered if profile.family == "vcenter"]
        if vcenter_profiles:
            enabled_vc = [profile for profile in vcenter_profiles if profile.enabled and profile.addresses]
            values["VCENTERS"] = [
                [CatalogService._vcenter_slug(profile.name, idx + 1), profile.addresses[0]]
                for idx, profile in enumerate(enabled_vc)
            ]
            values["VCENTER_SYNC_ENABLED"] = bool(enabled_vc)
            merged_dc_map = list(values.get("VCENTER_DC_SITE_MAP") or [])
            seen_dc = {str(pair[0]).strip().lower() for pair in merged_dc_map if len(pair) == 2}
            for profile in enabled_vc:
                for pair in (profile.options or {}).get("dc_site_map", []):
                    if isinstance(pair, (list, tuple)) and len(pair) == 2:
                        k, v = str(pair[0]).strip(), str(pair[1]).strip()
                        if k and v and k.lower() not in seen_dc:
                            merged_dc_map.append([k, v])
                            seen_dc.add(k.lower())
            values["VCENTER_DC_SITE_MAP"] = merged_dc_map
        mappings = SyncMapping.objects.filter(enabled=True)
        if mappings.exists() or payload:
            for kind, setting in MAPPING_TYPES.items():
                selected = mappings.filter(kind=kind)
                if kind == "power_override":
                    values[setting] = {mapping.key: int(mapping.value)
                                       for mapping in selected} or None
                elif kind == "ha_group":
                    values[setting] = [[mapping.key, mapping.value, mapping.secondary_value]
                                       for mapping in selected]
                else:
                    values[setting] = [[mapping.key, mapping.value] for mapping in selected]
            for role in ROLE_NAMES:
                selected = mappings.filter(kind="default_role", key=role).first()
                values[role] = selected.value if selected is not None else PUBLIC_SPECS[role].default
        return values

    @staticmethod
    def candidate_values(snapshot):
        """Project a stored public catalog snapshot without mutating live objects."""
        values = normalize({})
        by_family = {family: [] for family in FAMILY_SPECS}
        vcenter_items = []
        for item in snapshot.get("collectors", []):
            if item.get("family") == "vcenter":
                vcenter_items.append(item)
            elif item.get("enabled") and item.get("family") in by_family:
                by_family[item["family"]].append(item)
        for family, specs in FAMILY_SPECS.items():
            selected = sorted(by_family[family], key=lambda item: item.get("position", 0))
            values[specs["range"].name] = [address for item in selected
                                           for address in item.get("addresses", [])]
            if selected:
                values[primary_port_name(family)] = selected[0]["primary_port"]
                for name, spec in family_ports(family).items():
                    if name != primary_port_name(family):
                        values[name] = selected[0].get("additional_ports", {}).get(name, spec.default)
        if vcenter_items:
            enabled_vc = [
                item for item in sorted(vcenter_items, key=lambda x: x.get("position", 0))
                if item.get("enabled") and item.get("addresses")
            ]
            values["VCENTERS"] = [
                [CatalogService._vcenter_slug(item.get("name"), idx + 1), item["addresses"][0]]
                for idx, item in enumerate(enabled_vc)
            ]
            values["VCENTER_SYNC_ENABLED"] = bool(enabled_vc)
        for kind, setting in MAPPING_TYPES.items():
            selected = sorted((item for item in snapshot.get("mappings", [])
                               if item.get("enabled") and item.get("kind") == kind),
                              key=lambda item: item.get("position", 0))
            if kind == "power_override":
                values[setting] = {item["key"]: int(item["value"]) for item in selected} or None
            elif kind == "ha_group":
                values[setting] = [[item["key"], item["value"], item["secondary_value"]]
                                   for item in selected]
            else:
                values[setting] = [[item["key"], item["value"]] for item in selected]
        for item in snapshot.get("mappings", []):
            if item.get("enabled") and item.get("kind") == "default_role":
                values[item["key"]] = item["value"]
        for name, version_uuid in snapshot.get("general_credentials", {}).items():
            values[name] = bool(version_uuid)
        for item in snapshot.get("collectors", []):
            if item.get("enabled") and item.get("credential_version_uuid"):
                if item.get("family") == "vcenter":
                    values["VCENTER_USER"] = True
                    values["VCENTER_PASS"] = True
                elif item.get("family") in FAMILY_SPECS:
                    for spec in FAMILY_SPECS[item["family"]]["credentials"]:
                        values[spec.name] = True
        return values

    @staticmethod
    def collector_runtime_entries(revision, store):
        """Resolve per-profile runtime credentials, ports, and options for non-vCenter collectors."""
        collectors = (revision.catalog_payload or {}).get("collectors") or []
        items = [
            item for item in collectors
            if item.get("family") in FAMILY_SPECS and item.get("enabled") and item.get("addresses")
        ]
        if not items:
            return [], []
        version_uuids = {
            str(item["credential_version_uuid"])
            for item in items if item.get("credential_version_uuid")
        }
        versions = {
            str(ver.uuid): ver
            for ver in SyncCredentialVersion.objects.filter(uuid__in=version_uuids)
        }
        entries = []
        secret_strings = []
        for item in sorted(items, key=lambda x: x.get("position", 0)):
            ver = versions.get(str(item.get("credential_version_uuid") or ""))
            if ver is None or not ver.structured:
                continue
            parts = store.decrypt_parts(ver)
            user = parts.get("username") or ""
            pwd = parts.get("password") or ""
            if not user or not pwd:
                continue
            secret_strings.extend((user, pwd))
            entries.append({
                "uuid": str(item.get("uuid") or ""),
                "family": item["family"],
                "addresses": list(item.get("addresses") or []),
                "primary_port": int(item.get("primary_port") or 443),
                "additional_ports": dict(item.get("additional_ports") or {}),
                "options": dict(item.get("options") or {}),
                "username": user,
                "password": pwd,
            })
        return entries, secret_strings

    @staticmethod
    def vcenter_runtime_entries(revision, store):
        """Resolve per-vCenter runtime connection configs and decrypted secrets for worker execution."""
        collectors = (revision.catalog_payload or {}).get("collectors") or []
        vcenter_items = [
            item for item in collectors
            if item.get("family") == "vcenter" and item.get("enabled") and item.get("addresses")
        ]
        if not vcenter_items:
            return [], []
        version_uuids = {
            str(item["credential_version_uuid"])
            for item in vcenter_items if item.get("credential_version_uuid")
        }
        versions = {
            str(ver.uuid): ver
            for ver in SyncCredentialVersion.objects.filter(uuid__in=version_uuids)
        }
        entries = []
        secret_strings = []
        for idx, item in enumerate(sorted(vcenter_items, key=lambda x: x.get("position", 0))):
            ver = versions.get(str(item.get("credential_version_uuid") or ""))
            if ver is None or not ver.structured:
                continue
            parts = store.decrypt_parts(ver)
            user = parts.get("username") or ""
            pwd = parts.get("password") or ""
            if not user or not pwd:
                continue
            secret_strings.extend((user, pwd))
            opts = item.get("options") or {}
            entries.append({
                "name": CatalogService._vcenter_slug(item.get("name"), idx + 1),
                "display_name": item.get("name") or "",
                "host": item["addresses"][0],
                "port": int(item.get("primary_port") or 443),
                "username": user,
                "password": pwd,
                "dc_site_map": opts.get("dc_site_map") or [],
                "cabling_enabled": bool(opts.get("cabling_enabled", True)),
                "ethernet_enabled": bool(opts.get("ethernet_enabled", True)),
                "ilo_enabled": bool(opts.get("ilo_enabled", True)),
            })
        return entries, secret_strings

    @staticmethod
    def public_snapshot():
        state = CatalogService.state()
        snapshot = {
            "collectors": [profile.public_snapshot() for profile in CatalogService.ordered_profiles()],
            "mappings": [mapping.public_snapshot() for mapping in SyncMapping.objects.all()],
            "credentials": {}, "general_credentials": {},
        }
        for name, credential_id, credential in (
            ("NETBOX_TOKEN", state.netbox_credential_id, state.netbox_credential),
            ("AE_API_KEY", state.assetexplorer_credential_id, state.assetexplorer_credential),
            ("VCENTER_USER", state.vcenter_credential_id, state.vcenter_credential),
            ("VCENTER_PASS", state.vcenter_credential_id, state.vcenter_credential),
        ):
            if credential_id and credential.current_version_id:
                snapshot["general_credentials"][name] = str(credential.current_version.uuid)
                snapshot["credentials"][str(credential.uuid)] = credential.name
        for profile in CatalogService.ordered_profiles():
            snapshot["credentials"][str(profile.credential.uuid)] = profile.credential.name
        return snapshot

    @staticmethod
    def apply_legacy(payload=None, secret_versions=None, database=None):
        """Copy legacy envelopes into typed objects, retaining every historical envelope."""
        database = database or "default"
        revision = (SyncConfigurationRevision.objects.using(database).order_by("-number").first()
                    if payload is None else None)
        if payload is None:
            if revision is None or not SyncConfigurationState.objects.using(database).exists():
                return
            payload = revision.payload
        store = CredentialStore()
        state = SyncConfigurationState.objects.using(database).get_or_create(key="default")[0]
        by_name = {credential.name: credential for credential in SyncCredential.objects.using(database)}
        for setting, field in (("NETBOX_TOKEN", "netbox_credential"),
                               ("AE_API_KEY", "assetexplorer_credential")):
            if by_name.get(setting) and getattr(state, field + "_id") is None:
                setattr(state, field, by_name[setting])
        vcenter_versions = [by_name.get("VCENTER_USER").current_version if by_name.get("VCENTER_USER") else None,
                            by_name.get("VCENTER_PASS").current_version if by_name.get("VCENTER_PASS") else None]
        if state.vcenter_credential_id is None and all(vcenter_versions):
            state.vcenter_credential = store.replace_parts(
                "Imported vCenter", "username_password",
                {"username": store.decrypt(vcenter_versions[0]),
                 "password": store.decrypt(vcenter_versions[1])},
                None, database=database, _migration_backfill=True)
        for name, kind in (("NETBOX_TOKEN", "api_token"), ("AE_API_KEY", "api_key")):
            if by_name.get(name):
                credential = by_name[name]
                credential.kind = kind
                credential.save(using=database, update_fields=("kind",))
        paired = {}
        for family, specs in FAMILY_SPECS.items():
            ranges = payload.get(specs["range"].name) or []
            names = [spec.name for spec in specs["credentials"]]
            versions = [by_name.get(name).current_version if by_name.get(name) else None for name in names]
            if not ranges or not all(versions):
                continue
            pair_key = tuple(version.uuid for version in versions)
            if pair_key not in paired:
                pair_name = f"Imported {specs['range'].category}"
                paired[pair_key] = store.replace_parts(pair_name, "username_password", {
                    "username": store.decrypt(versions[0]), "password": store.decrypt(versions[1])}, None,
                    database=database, _migration_backfill=True)
            SyncCollectorProfile.objects.using(database).get_or_create(
                name=f"Imported {specs['range'].category}", family=family,
                defaults={"credential": paired[pair_key], "addresses": ranges,
                          "primary_port": payload.get(primary_port_name(family), 443),
                          "additional_ports": {name: payload[name] for name in family_ports(family)
                                               if name != primary_port_name(family) and name in payload}})
        for setting, kind in ((setting, kind) for kind, setting in MAPPING_TYPES.items()):
            rows = payload.get(setting) or []
            rows = rows.items() if isinstance(rows, dict) else rows
            for position, row in enumerate(rows):
                key, value, *rest = row
                SyncMapping.objects.using(database).get_or_create(kind=kind, key=str(key), defaults={
                    "name": str(key), "value": str(value), "secondary_value": str(rest[0]) if rest else "",
                    "position": position})
        for role in ROLE_NAMES:
            if payload.get(role) is not None:
                SyncMapping.objects.using(database).get_or_create(kind="default_role", key=role, defaults={
                    "name": role.replace("_", " ").title(), "value": payload[role]})
        if (state.vcenter_credential_id and payload.get("VCENTERS")
                and not SyncCollectorProfile.objects.using(database).filter(family="vcenter").exists()):
            common_opts = {
                "dc_site_map": payload.get("VCENTER_DC_SITE_MAP") or [],
                "cabling_enabled": bool(payload.get("HOST_CABLING_ENABLED", True)),
                "ethernet_enabled": bool(payload.get("HOST_ETHERNET_ENABLED", True)),
                "ilo_enabled": bool(payload.get("HOST_ILO_ENABLED", True)),
            }
            for idx, entry in enumerate(payload.get("VCENTERS") or []):
                if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                    continue
                vc_name, vc_host = str(entry[0]).strip(), str(entry[1]).strip()
                if not vc_host:
                    continue
                profile_name = f"vCenter {vc_name}" if vc_name else f"vCenter {idx + 1}"
                if SyncCollectorProfile.objects.using(database).filter(name=profile_name).exists():
                    profile_name = f"{profile_name} ({idx + 1})"
                SyncCollectorProfile.objects.using(database).get_or_create(
                    name=profile_name[:100], family="vcenter",
                    defaults={
                        "enabled": bool(payload.get("VCENTER_SYNC_ENABLED", True)),
                        "credential": state.vcenter_credential,
                        "addresses": [vc_host.lower()],
                        "position": idx,
                        "primary_port": 443,
                        "additional_ports": {},
                        "options": dict(common_opts),
                    },
                )
        state.save()
        return state


    def save_revision(self, actor, base_revision=None):
        from .configuration import ConfigurationService
        base_revision = base_revision or ConfigurationService().current()
        references = self.secret_references()
        # Keep API credentials from older legacy-only revisions until the user selects a replacement.
        if base_revision:
            state = self.state()
            general_selected = {"NETBOX_TOKEN": state.netbox_credential_id is not None,
                                "AE_API_KEY": state.assetexplorer_credential_id is not None,
                                "VCENTER_USER": state.vcenter_credential_id is not None,
                                "VCENTER_PASS": state.vcenter_credential_id is not None}
            general_cleared = {
                "AE_API_KEY": (not state.assetexplorer_credential_id
                               and bool(base_revision.catalog_payload.get(
                                   "general_credentials", {}).get("AE_API_KEY"))),
                "VCENTER_USER": (not state.vcenter_credential_id
                                 and bool(base_revision.catalog_payload.get(
                                     "general_credentials", {}).get("VCENTER_USER"))),
                "VCENTER_PASS": (not state.vcenter_credential_id
                                 and bool(base_revision.catalog_payload.get(
                                     "general_credentials", {}).get("VCENTER_PASS")))}
            for name, uuid in base_revision.secret_versions.items():
                if (name not in COLLECTOR_SECRET_NAMES and name not in references
                        and base_revision.payload.get(name, {}).get("configured")
                        and not general_selected.get(name, False)
                        and not general_cleared.get(name, False)):
                    references[name] = uuid
            # Raw legacy versions coexist with structured object references. Preserve every
            # still-configured legacy secret unless its general selection was explicitly cleared.
            for version in base_revision.credential_versions.select_related("credential"):
                name = version.credential.name
                if (name not in references and base_revision.payload.get(name, {}).get("configured")
                        and not general_selected.get(name, False)
                        and not general_cleared.get(name, False)):
                    references[name] = str(version.uuid)
        general_cleared = {}
        if base_revision:
            state = self.state()
            general_cleared = {
                "AE_API_KEY": (not state.assetexplorer_credential_id
                               and bool(base_revision.catalog_payload.get(
                                   "general_credentials", {}).get("AE_API_KEY"))),
                "VCENTER_USER": (not state.vcenter_credential_id
                                 and bool(base_revision.catalog_payload.get(
                                     "general_credentials", {}).get("VCENTER_USER"))),
                "VCENTER_PASS": (not state.vcenter_credential_id
                                 and bool(base_revision.catalog_payload.get(
                                     "general_credentials", {}).get("VCENTER_PASS")))}
        values = self.catalog_values(base_revision.payload if base_revision else {})
        # Current catalog membership is authoritative for collector presence; an old revision
        # must not keep a deleted or disabled family configured through inherited metadata.
        values.update({name: False for name in COLLECTOR_SECRET_NAMES})
        state = self.state()
        values["NETBOX_TOKEN"] = state.netbox_credential_id is not None
        values["AE_API_KEY"] = state.assetexplorer_credential_id is not None
        values["VCENTER_USER"] = state.vcenter_credential_id is not None
        values["VCENTER_PASS"] = state.vcenter_credential_id is not None
        if not values["AE_API_KEY"] and "AE_API_KEY" not in references:
            # AssetExplorer URL and key are an atomic optional integration pair.
            values["AE_URL"] = ""
        values.update({name: True for name in references})
        if general_cleared.get("AE_API_KEY"):
            values["AE_API_KEY"] = False
        if general_cleared.get("VCENTER_USER") and "VCENTER_USER" not in references:
            values["VCENTER_USER"] = False
        if general_cleared.get("VCENTER_PASS") and "VCENTER_PASS" not in references:
            values["VCENTER_PASS"] = False
        with transaction.atomic():
            return ConfigurationService().save(
                values, actor, base_revision, source="catalog", secret_versions=references,
                catalog_payload=self.public_snapshot())
