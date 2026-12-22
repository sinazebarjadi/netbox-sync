"""Plugin URLs; execution and configuration changes are deliberately POST-only."""
from django.urls import path

from . import cancellation_views, catalog_views, configuration_views, tests_views, views, vuln_views

app_name = "netbox_sync_plugin"

urlpatterns = [
    path("operations/", views.OperationsView.as_view(), name="operations"),
    path("operations/status/", views.OperationsStatusView.as_view(), name="operations_status"),
    path("run/", views.RunSyncView.as_view(), name="run"),
    path("sync-device/", views.SyncSingleDeviceView.as_view(), name="sync_device"),
    path("runs/<int:run_id>/cancel/", cancellation_views.CancelSyncView.as_view(), name="cancel"),
    path("settings/general/", configuration_views.GeneralSettingsView.as_view(), name="general_settings"),
    path("settings/collectors/", catalog_views.CollectorCatalogView.as_view(), name="collectors"),
    path("settings/mappings/", catalog_views.MappingCatalogView.as_view(), name="mappings"),
    path("settings/credentials/", catalog_views.CredentialCatalogView.as_view(), name="credentials"),
    path("settings/credentials/add/", catalog_views.CredentialObjectView.as_view(), name="credential_add"),
    path("settings/credentials/<uuid:object_uuid>/edit/", catalog_views.CredentialObjectView.as_view(), name="credential_edit"),
    path("settings/credentials/<uuid:object_uuid>/rotate/", catalog_views.CredentialRotationView.as_view(), name="credential_rotate"),
    path("settings/credentials/<uuid:object_uuid>/delete/", catalog_views.CredentialDeleteView.as_view(), name="credential_delete"),
    path("settings/credentials/general/", catalog_views.GeneralCredentialsView.as_view(), name="general_credentials"),
    path("settings/collectors/add/", catalog_views.CollectorObjectView.as_view(), name="collector_add"),
    path("settings/collectors/<uuid:object_uuid>/edit/", catalog_views.CollectorObjectView.as_view(), name="collector_edit"),
    path("settings/collectors/<uuid:object_uuid>/delete/", catalog_views.CollectorDeleteView.as_view(), name="collector_delete"),
    path("settings/collectors/<uuid:object_uuid>/run/", views.RunSourceView.as_view(), name="collector_run"),
    path("settings/mappings/add/", catalog_views.MappingObjectView.as_view(), name="mapping_add"),
    path("settings/mappings/<uuid:object_uuid>/edit/", catalog_views.MappingObjectView.as_view(), name="mapping_edit"),
    path("settings/mappings/<uuid:object_uuid>/delete/", catalog_views.MappingDeleteView.as_view(), name="mapping_delete"),
    path("settings/import/", configuration_views.ImportConfigurationView.as_view(), name="import_configuration"),
    path("settings/history/", configuration_views.ConfigurationHistoryView.as_view(), name="configuration_history"),
    path("settings/history/export/", configuration_views.ExportConfigurationView.as_view(), name="export_configuration"),
    path("settings/history/<uuid:revision_uuid>/clone/", configuration_views.CloneRevisionView.as_view(), name="clone_revision"),
    path("settings/history/<uuid:revision_uuid>/retry/", configuration_views.RetryActivationView.as_view(), name="retry_activation"),
    path("tests/", tests_views.ConnectionTestView.as_view(), name="connection_tests"),
    path("tests/status/", tests_views.ConnectionTestStatusView.as_view(), name="connection_tests_status"),
    path("vulnerabilities/", vuln_views.VulnerabilitiesView.as_view(), name="vulnerabilities"),
    path("vulnerabilities/status/", vuln_views.VulnerabilitiesStatusView.as_view(), name="vulnerabilities_status"),
    path("vulnerabilities/api/", vuln_views.VulnerabilityApiView.as_view(), name="vulnerabilities_api"),
    path("vulnerabilities/scan/", vuln_views.RunVulnerabilityScanView.as_view(), name="vulnerability_scan"),
    path("vulnerabilities/scans/<int:scan_id>/cancel/", vuln_views.CancelVulnerabilityScanView.as_view(), name="vulnerability_scan_cancel"),
    path("vulnerabilities/schedule/", vuln_views.VulnerabilityScheduleView.as_view(), name="vulnerability_schedule"),
    path("vulnerabilities/findings/<uuid:finding_uuid>/triage/", vuln_views.TriageFindingView.as_view(), name="vulnerability_triage"),
    path("vulnerabilities/feeds/", vuln_views.VulnerabilityFeedsView.as_view(), name="vulnerability_feeds"),
    path("vulnerabilities/feeds/add/", vuln_views.VulnerabilityFeedFormView.as_view(), name="vulnerability_feed_add"),
    path("vulnerabilities/feeds/<uuid:object_uuid>/edit/", vuln_views.VulnerabilityFeedFormView.as_view(), name="vulnerability_feed_edit"),
    path("vulnerabilities/feeds/<uuid:object_uuid>/probe/", vuln_views.VulnerabilityFeedProbeView.as_view(), name="vulnerability_feed_probe"),
    path("vulnerabilities/feeds/<uuid:object_uuid>/toggle/", vuln_views.VulnerabilityFeedToggleView.as_view(), name="vulnerability_feed_toggle"),
]
