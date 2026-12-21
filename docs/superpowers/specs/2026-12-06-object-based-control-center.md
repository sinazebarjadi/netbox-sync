# Object-Based NetBox Sync Control Center

The approved flow has separate credential, collector-profile, and typed mapping object lists. Users create a credential once, select a compatible credential on each collector, and manage independent objects without scrolling through one long settings form.

## Requirements

- Credentials have a unique name, a kind (`username_password`, `api_token`, `api_key`), metadata-only usage counts, encrypted immutable versions, and write-only UI values. Rotation creates a new version without rewriting historical snapshots.
- Referenced credentials cannot be deleted. Legacy logical credentials retain their identity and relationship metadata; unreferenced legacy rows remain available for safe migration/history.
- Collector profiles have a unique name, one of the existing family keys, enabled state, one compatible username/password credential, separate IPv4 addresses/ranges, and a primary port plus existing family-specific ports.
- Mapping objects are independently editable lists for site keywords, site networks, HA groups, default roles, and per-model power overrides. Default roles have a setting key and a value; power overrides have a model keyword and watts.
- General settings use four smaller, purpose-built fieldsets: Connections, Execution, Scheduling and history, and Inventory and power defaults.
- Catalog saves and secret rotation use confirmed POST requests, CSRF protection, atomic database writes, and superuser-only authorization. No web request probes a target, reads a plaintext secret into HTML, or writes to NetBox inventory.
- Catalog edits compile into the existing canonical payload and immutable revision service. Activation and its worker confirmation stay unchanged. Each run pins the exact credential version selected by its active revision.
- Existing revisions and credentials are preserved. Data migration backfills catalog objects from the newest existing revision; cloning/history can project older payload revisions into the catalog without discarding credentials.

## Design Decisions

- Catalog models are the interactive source of truth; `SyncConfigurationRevision.payload` stays the immutable execution snapshot. No second runtime configuration engine is introduced.
- Credentials store a JSON dictionary only in ciphertext: `{username, password}` for collector credentials and `{value}` for API credentials. The mapping from each legacy secret name to its catalog credential/version stays on the immutable revision.
- Collector profiles serialize to one existing family range setting with a stable order derived from enabled profiles, then creation time and UUID. Deleting a profile does not delete its credential.
- Mapping objects serialize to their corresponding existing public setting names. Existing schema validation remains authoritative before a revision can be saved.
- Initial migration occurs in an atomic data migration using a dedicated migration Fernet key derived from the existing key-holder service, not plaintext secrets. Existing ciphertext remains untouched.
- No live synchronization, connectivity tests, production access, or deployment is part of this feature work. The local `netbox-sync-tuning` Compose project is the only target for functional verification.
