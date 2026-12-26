"""Fresh-process worker entry point for discovery, AssetExplorer, and single-device sync."""
import os
import sys
from dataclasses import dataclass, field

from netbox_sync.assetexplorer_sync import sync_assetexplorer
from netbox_sync.config import _validate_config, log
from netbox_sync.report import sanitize_text
from netbox_sync.sync import run_sync


@dataclass
class PipelineResult:
    main_succeeded: bool = False
    assetexplorer_state: str = "skipped"
    assetexplorer_succeeded: bool | None = None
    succeeded: bool = False
    partial: bool = False
    failures: list[dict] = field(default_factory=list)
    families: dict = field(default_factory=dict)
    summary: str = ""


def _record_vcenter(result, summary, reporter):
    completed = failed = 0
    for name, stats in (summary or {}).items():
        errors = int(stats.get("failed", 0))
        failed += errors
        completed += int(stats.get("created", 0)) + int(stats.get("updated", 0))
        if errors:
            result.failures.append({"stage": "vcenter", "message": f"{name}: {errors} failure(s)"})
            if reporter is not None:
                reporter.record_processing_failure("vcenter", name, "Collection or VM reconciliation failed")
                if errors > 1:
                    reporter.record_device_outcome("failed", family="vcenter", count=errors - 1)
        if reporter is not None:
            for outcome, key in (("discovered", "vms"), ("created", "created"), ("updated", "updated")):
                reporter.record_device_outcome(outcome, family="vcenter", count=int(stats.get(key, 0)))
    if reporter is not None:
        reporter.finish_family("vcenter")
    return bool(completed), failed


def _run_assets(result, reporter):
    if reporter is not None:
        reporter.start_family("assetexplorer", "AssetExplorer")
    stats = sync_assetexplorer() or {}
    errors = stats.get("failed", 0)
    if errors:
        message = f"{errors} AssetExplorer operation(s) failed"
        result.failures.append({"stage": "assetexplorer", "message": message})
        if reporter is not None:
            reporter.record_processing_failure("assetexplorer", "AssetExplorer", message)
            if errors > 1:
                reporter.record_device_outcome("failed", family="assetexplorer", count=errors - 1)
    if reporter is not None:
        reporter.finish_family("assetexplorer", "partial" if errors and stats.get("completed") else None)
    result.assetexplorer_succeeded = not errors
    result.assetexplorer_state = "failed" if errors else "succeeded"
    return bool(stats.get("completed"))


def run_pipeline(*, include_assetexplorer=True, reporter=None, logger=None,
                 mode="pipeline", target_ip="", target_family=""):
    result = PipelineResult()
    logger = logger or log
    if mode == "discovery":
        include_assetexplorer = False

    if mode == "single_device":
        from netbox_sync.single_device import sync_single_device
        try:
            sync_single_device(target_ip, family=target_family or None, reporter=reporter)
            result.main_succeeded = True
            result.succeeded = True
            result.summary = sanitize_text(f"Single-device synchronization completed for {target_ip}")
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            result.failures.append({"stage": "single_device", "message": str(exc)})
            logger("ERROR", f"Single-device sync failed: {exc}")
            result.summary = sanitize_text(
                f"Synchronization failed: single_device: {sanitize_text(str(exc), 350)}")
        if reporter is not None and not result.main_succeeded:
            reporter.finish_active_families()
        if reporter is not None:
            result.families = reporter.snapshot().get("families", {})
        return result

    if mode == "vcenter":
        from netbox_sync.vcenter_sync import sync_vcenter_all
        has_json_vc = bool(os.getenv("NETBOX_SYNC_VCENTERS_JSON"))
        has_env_vc = bool(os.getenv("VCENTERS") and os.getenv("VCENTER_USER") and os.getenv("VCENTER_PASS"))
        if not has_json_vc and not has_env_vc:
            message = "VCENTERS, VCENTER_USER, and VCENTER_PASS are required for vCenter synchronization"
            result.failures.append({"stage": "vcenter", "message": message})
            result.summary = sanitize_text(f"Synchronization failed: vcenter: {message}")
            return result
        try:
            if reporter is not None:
                reporter.start_family("vcenter", "vCenter")
            summary = sync_vcenter_all()
            if not summary:
                raise RuntimeError("No vCenter sources were synchronized")
            completed, failed = _record_vcenter(result, summary, reporter)
            result.main_succeeded = result.succeeded = not failed
            result.partial = completed and bool(failed)
            result.summary = (f"vCenter synchronization had {failed} failure(s)" if failed
                              else "vCenter synchronization completed successfully")
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            if reporter is not None:
                reporter.finish_active_families()
            result.failures.append({"stage": "vcenter", "message": str(exc)})
            logger("ERROR", f"vCenter sync failed: {exc}")
            result.summary = sanitize_text(
                f"Synchronization failed: vcenter: {sanitize_text(str(exc), 350)}")
        if reporter is not None:
            result.families = reporter.snapshot().get("families", {})
        return result

    if mode == "assetexplorer":
        configured = bool(os.getenv("AE_URL") and os.getenv("AE_API_KEY"))
        if not configured:
            message = "AE_URL and AE_API_KEY are required for AssetExplorer synchronization"
            result.assetexplorer_state = "failed"
            result.assetexplorer_succeeded = False
            result.failures.append({"stage": "assetexplorer", "message": message})
            result.summary = sanitize_text(f"Synchronization failed: assetexplorer: {message}")
            return result
        try:
            completed = _run_assets(result, reporter)
            result.main_succeeded = result.succeeded = result.assetexplorer_succeeded
            result.partial = completed and not result.succeeded
            result.summary = ("AssetExplorer synchronization completed successfully"
                              if result.succeeded else result.failures[0]["message"])
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            if reporter is not None:
                reporter.finish_active_families()
            result.assetexplorer_state = "failed"
            result.assetexplorer_succeeded = False
            result.failures.append({"stage": "assetexplorer", "message": str(exc)})
            logger("ERROR", f"AssetExplorer sync failed: {exc}")
            result.summary = sanitize_text(
                f"Synchronization failed: assetexplorer: {sanitize_text(str(exc), 350)}")
        if reporter is not None:
            result.families = reporter.snapshot().get("families", {})
        return result

    try:
        vcenters = run_sync()
        if reporter is not None:
            processing_errors = reporter.snapshot().get("processing_failures", 0)
            if processing_errors:
                result.failures.append({"stage": "discovery",
                                        "message": f"{processing_errors} processing failure(s)"})
        if vcenters:
            if reporter is not None:
                reporter.start_family("vcenter", "vCenter")
            _record_vcenter(result, vcenters, reporter)
        result.main_succeeded = True
    except KeyboardInterrupt:
        raise
    except Exception as exc:
        result.failures.append({"stage": "discovery", "message": str(exc)})
        logger("ERROR", f"Discovery sync failed: {exc}")

    configured = bool(os.getenv("AE_URL") and os.getenv("AE_API_KEY"))
    if result.main_succeeded and include_assetexplorer and configured:
        try:
            _run_assets(result, reporter)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            result.assetexplorer_state = "failed"
            result.assetexplorer_succeeded = False
            result.failures.append({"stage": "assetexplorer", "message": str(exc)})
            logger("ERROR", f"AssetExplorer sync failed: {exc}")

    result.succeeded = result.main_succeeded and not result.failures and (
        not include_assetexplorer
        or not configured
        or result.assetexplorer_succeeded is True
    )
    result.partial = result.main_succeeded and not result.succeeded
    if reporter is not None and not result.main_succeeded:
        reporter.finish_active_families()
    if result.failures:
        stage = result.failures[0]["stage"]
        message = sanitize_text(result.failures[0]["message"], 350)
        result.summary = sanitize_text(
            f"Synchronization {'partially completed' if result.partial else 'failed'}: {stage}: {message}")
    else:
        result.summary = "Synchronization completed successfully"
    if reporter is not None:
        result.families = reporter.snapshot().get("families", {})
    return result


def main(argv=None):
    import argparse
    import json
    from netbox_sync.report import get_reporter, sanitize_text

    parser = argparse.ArgumentParser(description="NetBox plugin worker synchronization runner")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--result-file", help=argparse.SUPPRESS)
    parser.add_argument("--skip-assetexplorer", action="store_true")
    parser.add_argument("--mode", choices=("pipeline", "discovery", "assetexplorer", "vcenter", "single_device"),
                        default="pipeline", help=argparse.SUPPRESS)
    parser.add_argument("--target-ip", default="", help=argparse.SUPPRESS)
    parser.add_argument("--target-family", default="", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not args.worker:
        log("ERROR", "Standalone CLI execution is retired; run synchronizations from NetBox Operations.")
        return 1
    effective_mode = "discovery" if (args.mode == "pipeline" and args.skip_assetexplorer) else args.mode
    try:
        _validate_config(mode=effective_mode)
    except RuntimeError as exc:
        log("ERROR", str(exc))
        return 1
    try:
        result = run_pipeline(
            include_assetexplorer=not args.skip_assetexplorer,
            reporter=get_reporter(),
            mode=effective_mode,
            target_ip=args.target_ip,
            target_family=args.target_family,
        )
    except KeyboardInterrupt:
        log("INFO", "Aborted by user.")
        return 130
    if args.result_file:
        snapshot = get_reporter().snapshot()
        payload = {
            "main_succeeded": result.main_succeeded,
            "assetexplorer_state": result.assetexplorer_state,
            "assetexplorer_succeeded": result.assetexplorer_succeeded,
            "succeeded": result.succeeded,
            "partial": result.partial,
            "summary": result.summary,
            "failures": [{"stage": item["stage"],
                          "message": sanitize_text(item["message"])} for item in result.failures],
            "counters": snapshot["counters"],
            "families": snapshot["families"],
            "issues": snapshot["issues"],
        }
        with open(args.result_file, "w", encoding="utf-8") as stream:
            json.dump(payload, stream)
    return 0 if result.succeeded else 1


if __name__ == "__main__":
    sys.exit(main())
