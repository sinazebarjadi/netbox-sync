"""Run, schedule, or clean up managed synchronization from NetBox."""
import os
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from django.core.exceptions import ImproperlyConfigured
from django.core.management.base import BaseCommand, CommandError

from netbox_sync_plugin.models import SyncState
from netbox_sync_plugin.services import SyncService


def _wipe_endpoint(api, endpoint_name, headers, *, verify=False, workers=20, stdout=None):
    url = f"{api}/{endpoint_name}/?limit=1000&brief=1"
    ids = []
    while url:
        response = requests.get(url, headers=headers, verify=verify, timeout=30)
        if response.status_code != 200:
            break
        data = response.json()
        ids.extend(item["id"] for item in data.get("results", []))
        url = data.get("next")
    if not ids:
        if stdout is not None:
            stdout.write(f"No {endpoint_name} records found.")
        return 0
    deleted = 0
    with ThreadPoolExecutor(max_workers=max(1, int(workers))) as executor:
        futures = [
            executor.submit(
                lambda item_id: requests.delete(
                    f"{api}/{endpoint_name}/{item_id}/",
                    headers=headers, verify=verify, timeout=10,
                ).status_code in (204, 404),
                item_id,
            )
            for item_id in ids
        ]
        for future in as_completed(futures):
            try:
                if future.result():
                    deleted += 1
            except Exception:
                pass
    if stdout is not None:
        stdout.write(f"Deleted {deleted}/{len(ids)} {endpoint_name} records.")
    return deleted


class Command(BaseCommand):
    help = "Manage NetBox synchronization execution, scheduling, and history"

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(dest="action", required=True)
        run = subparsers.add_parser("run", help="Run synchronization from NetBox")
        run.add_argument("--skip-assetexplorer", action="store_true")
        run.add_argument("--assetexplorer-only", action="store_true")
        run.add_argument("--vcenter-only", action="store_true")
        run.add_argument("--device-ip", default="")
        run.add_argument("--device-type", default="")
        run.add_argument("--lock-timeout", type=int, default=0,
                         help="Seconds to wait for shared ownership (default: fail immediately)")
        subparsers.add_parser("schedule", help="Install or update the native recurring job")
        subparsers.add_parser("cleanup", help="Apply configured completed-run retention")
        subparsers.add_parser(
            "rotate-credentials", help="Re-encrypt stored credentials with the active deployment key")
        wipe = subparsers.add_parser("wipe", help="Delete all NetBox cables and devices (requires --confirm)")
        wipe.add_argument("--confirm", action="store_true",
                          help="Confirm deletion of all NetBox cables and devices")
        wipe.add_argument("--workers", type=int, default=20,
                          help="Parallel HTTP workers for deletion (default: 20)")

    def _wipe(self, options):
        if not options["confirm"]:
            raise CommandError("Explicit --confirm is required to wipe all NetBox cables and devices.")
        from netbox_sync_plugin.configuration import ConfigurationService
        from netbox_sync_plugin.credentials import CredentialStore
        from netbox_sync_plugin.models import SyncCredentialVersion
        rev = ConfigurationService(worker=True).current()
        if rev is not None:
            refs = ConfigurationService.version_references(rev)
            netbox_url = (rev.payload.get("NETBOX_URL") or "").rstrip("/")
            netbox_token = ""
            if "NETBOX_TOKEN" in refs:
                ver = SyncCredentialVersion.objects.filter(uuid=refs["NETBOX_TOKEN"]).first()
                if ver is not None:
                    if ver.structured:
                        from netbox_sync_plugin.catalog import secret_values_for_references
                        netbox_token = secret_values_for_references({"NETBOX_TOKEN": str(ver.uuid)}).get("NETBOX_TOKEN", "")
                    else:
                        netbox_token = CredentialStore().decrypt(ver)
            verify = bool(rev.payload.get("NETBOX_VERIFY_TLS", False))
        else:
            netbox_url = (os.getenv("NETBOX_URL") or "").rstrip("/")
            netbox_token = os.getenv("NETBOX_TOKEN") or ""
            verify = str(os.getenv("NETBOX_VERIFY_TLS") or "false").lower() in ("1", "true", "yes", "on")
        if not netbox_url or not netbox_token:
            raise CommandError("NETBOX_URL and NETBOX_TOKEN are required.")
        headers = {"Authorization": f"Token {netbox_token}", "Content-Type": "application/json"}
        api = f"{netbox_url}/api"
        _wipe_endpoint(api, "dcim/cables", headers, verify=verify, workers=options["workers"], stdout=self.stdout)
        _wipe_endpoint(api, "dcim/devices", headers, verify=verify, workers=options["workers"], stdout=self.stdout)
        self.stdout.write(self.style.SUCCESS("All cables and devices wiped."))

    def handle(self, *args, **options):
        if options["action"] == "wipe":
            self._wipe(options)
            return
        if options["action"] == "rotate-credentials":
            from netbox_sync_plugin.credentials import CredentialError, CredentialStore
            try:
                rotated = CredentialStore().rotate()
            except (CredentialError, ImproperlyConfigured):
                raise CommandError("Credential rotation failed") from None
            self.stdout.write(self.style.SUCCESS(
                f"Credential rotation completed ({rotated} versions re-encrypted)"))
            return
        service = SyncService()
        state = service.get_state()
        if options["action"] == "schedule":
            job = service.reconcile_schedule(state)
            if job is None:
                self.stdout.write("Synchronization scheduling is disabled or could not be scheduled")
                return
            self.stdout.write(self.style.SUCCESS(f"Synchronization scheduled (job {job.pk})"))
            return
        if options["action"] == "cleanup":
            service.cleanup(state.retention_runs)
            self.stdout.write(self.style.SUCCESS("Synchronization history cleanup completed"))
            return
        if options["device_ip"]:
            result = service.execute_cli(
                include_assetexplorer=False, lock_timeout=options["lock_timeout"],
                stage="single_device", target_ip=options["device_ip"],
                target_family=options["device_type"])
        elif options["vcenter_only"]:
            result = service.execute_cli(
                include_assetexplorer=False, lock_timeout=options["lock_timeout"],
                stage="vcenter")
        elif options["assetexplorer_only"]:
            result = service.execute_cli(
                include_assetexplorer=True, lock_timeout=options["lock_timeout"],
                stage="assetexplorer")
        else:
            result = service.execute_cli(include_assetexplorer=not options["skip_assetexplorer"],
                                         lock_timeout=options["lock_timeout"])
        self.stdout.write(result.summary or f"Synchronization {result.status}")
        if not result.succeeded:
            raise SystemExit(1)
