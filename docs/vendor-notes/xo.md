# Xen Orchestra vendor notes

These are driftsniff's own notes on the Xen Orchestra (XO) interface that the XO collector
reads. They are written for the people who build and review the collector and the type table
`src/driftsniff/rules/types/xo.yaml`. Nothing here is copied or vendored from the vendor; every
statement is in our own words, with its source and the date it was read.

## Lab check: two Xen Orchestra 5 servers (2026-11-13)

Two lab Xen Orchestra servers that manage one pool were read with an administrator's authentication
token in the `authenticationToken` cookie.

- `GET /rest/v0` no longer answers JSON: it redirects to the API documentation (`/rest/v0/docs/`,
  an HTML page). Redirects are never followed, so every probe failed with "the controller
  answered with a redirect". The probe now reads `/rest/v0/pools?fields=id&ndjson=true`, a small
  collection that answers directly.
- `GET /rest/v0/users/me/authentication_tokens` redirects to `/rest/v0/users/<user id>/...`, so the
  expiry of the credential in use is not read from XO (statement 16); that read was already
  tolerated, and the expiry date the administrator enters on the source is used.
- The collections themselves (`/rest/v0/<collection>?fields=...&ndjson=true`) answer without a
  redirect.
- With the probe fixed, all twenty collections answered 200 on both servers (495 and 375 objects).
  Every object carries `href` (its REST link): ignore. Backup job `settings` is a map keyed by
  schedule id plus an empty key for the job defaults (statement 12 holds), so `settings`, the VM
  selection pattern `vms` and `remotes` are subtrees of the class config. Host `otherConfig`,
  pool `otherConfig` and network `other_config` are config subtrees too, except the host
  timestamps `boot_time`, `agent_start_time`, `last_blob_sync_time` and
  `rpm_patch_installation_time`, which change on a reboot or an agent restart and are ignore
  (their volatility is not yet measured on a lab Xen Orchestra). VM and template `blockedOperations` is a config subtree.
  `tests/unit/test_xo_real_shapes.py` holds the paths.
- A pool's `otherConfig` holds one `xo:clientInfo:<random id>` entry per XO instance that ever
  connected: a JSON text with `lastConnected` and that instance's network interfaces, rewritten
  every hour. It raised a medium change every hour on both servers, so the collector drops those
  keys (normaliser version 3: the first reading after the upgrade is a new baseline).

## Status in one paragraph

The statements below were first written from driftsniff's own design notes (S1), without the
vendor's reference,
which was not read. The lab check above (two Xen Orchestra 5 servers, 2026-11-13) then read every
collection and settled the field paths the collector stores: those are in the type table and in
`tests/unit/test_xo_real_shapes.py`. The labels in the table below are those of 2026-10-22 and
were not all revisited; where a statement and the lab check disagree, the lab check wins. Still
open after the lab: a non-admin user with a read-only ACL role (statement 13), and the expiry of
the credential in use (statement 16).

## Sources

All sources were read on **2026-10-22**.

| Id | Source | What it was used for |
|---|---|---|
| S1 | driftsniff design notes, the Xen Orchestra section | Every collection, kept field, ignored field, excluded collection and design decision below |
| S2 | the first skeleton of `rules/types/xo.yaml` | The starting field list and the names of the backup job settings |
| S3 | Design decision | No derived resource `backup-job-settings`; the settings are nested fields of `backup-jobs` |
| S4 | Our own reading of how a REST interface of this kind is laid out (no document) | The REST prefix, the credential endpoint and the marker of a built in template (statements 15 to 17) |

Neither source is a vendor document. Statements whose status is *design* are driftsniff's
own design decisions, not vendor facts.

## Statements

Status values: **design** (a driftsniff design choice, not a vendor fact), **unverified** (a
name or behaviour the design assumes, not checked against the vendor reference or a lab),
**unknown** (no
source at all; the table makes a placeholder choice).

| # | Statement | Source | Date read | Status |
|---|---|---|---|---|
| 1 | XO offers a REST interface with one collection per object type, and a collection can be requested with an explicit field list and as newline delimited JSON. | S1 (the client is written on this) | 2026-10-22 | unverified |
| 2 | The session credential is sent in a cookie named `authenticationToken`. | S1 | 2026-10-22 | unverified |
| 3 | Collections are not paginated, and the returned order is not trusted. | S1 | 2026-10-22 | design (the collector sorts by id) |
| 4 | The collections the collector requests are: vms, vm-templates, hosts, pools, networks, pifs, pbds, srs, vifs, vbds, vdis, backup-jobs, schedules, backup-repositories, proxies, servers, users, groups, acl-roles and, when reachable, acl-privileges. | S1 | 2026-10-22 | unverified (the collection names) |
| 5 | The collections tasks, alarms, messages, backup-logs, restore-logs, backup-archives, events, vm-snapshots, vdi-snapshots, licenses, sms, pcis, pgpus, vm-controller and xoa are never requested. They have no type table, so the field list built from the tables cannot name them. | S1 | 2026-10-22 | design |
| 6 | Plugin configuration, legacy ACLs, resource sets, cloud-config templates, custom fields, IP pools and the audit log are reachable only through JSON-RPC and are not in CE v1. | S1 | 2026-10-22 | unverified (that they have no REST collection) |
| 7 | The names of the fields kept for each collection are the ones in the table below. | S1 | 2026-10-22 | unverified |
| 8 | A VM object holds a nested object `boot` with `firmware` and `order`, and nested `CPUs` (`max`, `number`) and `memory` (`static`, `dynamic`, `size`, `usage`). The dotted names are how the table writes them. | S1 (the design notes write "CPUs max and number" and "memory static and dynamic limits"); the nesting is our reading | 2026-10-22 | unverified |
| 9 | `memory.size` and `memory.usage` change with use and are not configuration. | S1 | 2026-10-22 | design |
| 10 | Power state, start times, current operations, guest reported values, snapshot lists, VDI lists and parent references change without an administrator changing anything, so they are ignore class. | S1 | 2026-10-22 | design (volatility not yet measured on a lab Xen Orchestra) |
| 11 | The server credential (a password or token), the credential part of a remote address and plugin secrets are hidden by XO. | S1 | 2026-10-22 | unverified (whether hidden credentials arrive is not yet checked); the field names `password` and `token` of a server: no source |
| 12 | Backup job settings are a map keyed by schedule id inside the backup job. The type table names the settings the design lists as fixed nested fields (`settings.exportRetention` and so on); a key shaped by a schedule id is not named and stays unclassified. | S2, S3 | 2026-10-22 | unverified (the shape of the map and every settings name) |
| 13 | A read-only role reaches fewer collections than an admin session; the expected 403 collections are users, groups, servers and remotes. | S1 | 2026-10-22 | unverified (which collections a read-only role reaches is not yet checked) |
| 14 | The XO configuration export holds credentials and is never ingested. | S1 | 2026-10-22 | design |
| 15 | The REST interface lives below `/rest/v0`; the root answers with JSON and no version, and a collection is `/rest/v0/<collection>` with the query `fields=<list>&ndjson=true`. | S4 | 2026-10-22 | unverified |
| 16 | The credentials of the signed in user, with their expiry, are listed at `/rest/v0/users/me/authentication_tokens`; the entry whose id is the credential in use carries `expiration` (epoch milliseconds or ISO 8601). | S4 | 2026-10-22 | unverified; 403 or 404 is tolerated by the collector |
| 17 | A template that is built in carries the field `isDefaultTemplate` with the value true. | S4 | 2026-10-22 | unverified |

## The type table

`rules/types/xo.yaml` holds twenty resources. XO collections keep their plain names (the UniFi
tables carry the prefix `unifi-`). Every kept field has class `config` unless noted. Every name has
status **unverified** (statement 7) unless the "No source" column says there is not even that.

| Resource | Kept fields | Ignored fields | Lists | No source |
|---|---|---|---|---|
| `vms` | `name_label`, `name_description`, `tags`, `notes`, `CPUs.max`, `CPUs.number`, `coresPerSocket`, `cpuCap`, `cpuMask`, `cpuWeight`, `memory.static`, `memory.dynamic`, `auto_poweron`, `high_availability`, `secureBoot`, `virtualizationMode`, `boot.firmware`, `boot.order`, `blockedOperations`, `affinityHost`, `startDelay`, `nicType`, `vga`, `videoram`, `viridian`, `PV_args`, `resourceSet`, `suspendSr` | `uuid`, `type`, `_xapiRef`, `$pool`, `$poolId`, `$container`, `power_state`, `startTime`, `agentStartTime`, `installTime`, `memory.size`, `memory.usage`, `current_operations`, `addresses`, `mainIpAddress`, `os_version`, `xenTools`, `vulnerabilities`, `docker`, `snapshots`, `VDIs`, `parent` | `tags` set; `boot.order` ordered scalar | `$container`, the driver fields |
| `vm-templates` | the same list as `vms` | the identity, back reference, memory, `current_operations`, `snapshots`, `VDIs` and `parent` fields of `vms`, and `isDefaultTemplate` | as `vms` | `isDefaultTemplate` (statement 17) |
| `hosts` | `name_label`, `name_description`, `hostname`, `enabled`, `version`, `build`, `productBrand`, `multipathing`, `powerOnMode`, `supplementalPacks`, `certificates.notAfter`, `license_expiry`, `logging`, `otherConfig` | `uuid`, `type`, `_xapiRef`, `$pool`, `$poolId`, `power_state`, `startTime`, `agentStartTime`, `current_operations`, `rebootRequired`, `residentVms`, `memory.size`, `memory.usage` | `supplementalPacks`, `certificates` sets | |
| `pools` | `name_label`, `name_description`, `HA_enabled`, `haSrs`, `default_SR`, `crashDumpSr`, `suspendSr`, `migrationCompression`, `platform_version`, `otherConfig` | `uuid`, `type`, `_xapiRef`, `current_operations` | `haSrs` set | |
| `networks` | `name_label`, `name_description`, `MTU`, `bridge`, `automatic`, `defaultIsLocked`, `isBonded`, `nbd`, `insecureNbd`, `other_config` | `uuid`, `type`, `_xapiRef`, `$pool`, `$poolId`, `current_operations` | | |
| `pifs` | `device`, `vlan`, `mode`, `ip`, `netmask`, `gateway`, `dns` | `currently_attached`, `attached`, identity fields | | `ip`, `netmask`, `gateway`, `dns`: the design notes say only "IP settings" |
| `pbds` | none; `device_config` is **secret** | `currently_attached`, `attached`, identity fields | | `device_config` |
| `srs` | `name_label`, `name_description`, `SR_type`, `content_type`, `shared`, `allocationStrategy`, `inMaintenanceMode`, `is_tools_sr` | `size`, `usage`, `physical_usage`, `current_operations`, `VDIs`, identity fields | | |
| `vifs` | `MAC`, `MTU`, `device`, `lockingMode`, `allowedIpv4Addresses`, `allowedIpv6Addresses`, `rateLimit`, `txChecksumming` | `attached`, `currently_attached`, identity fields | the two address lists are sets | |
| `vbds` | `bootable`, `device`, `is_cd_drive`, `position`, `read_only` | `attached`, `currently_attached`, `parent`, identity fields | | |
| `vdis` | `name_label`, `VDI_type`, `size`, `cbt_enabled`, `image_format` | `usage`, `physical_usage`, `current_operations`, `snapshots`, `parent`, identity fields | | |
| `backup-jobs` | `name`, `type`, `mode`, `compression`, `proxy`, `remotes`, `srs`, `vms`, and the nested settings `settings.exportRetention`, `settings.snapshotRetention`, `settings.copyRetention`, `settings.reportRecipients`, `settings.reportWhen`, `settings.timeout`, `settings.concurrency`, `settings.offlineBackup`, `settings.offlineSnapshot`, `settings.fullInterval`, `settings.checkpointSnapshot` | `userId` | `remotes`, `srs`, `vms`, `settings.reportRecipients` sets | the shape of `vms` (list or filter); every `settings.*` name and the shape of the settings map (statement 12) |
| `schedules` | `jobId`, `cron`, `enabled`, `name`, `timezone` | none | | |
| `backup-repositories` (floor high) | `name`, `enabled`, `url`, `options` | none | | |
| `proxies` | `name`, `address`, `version` | none | | |
| `servers` (floor high) | `label`, `host`, `username`, `httpProxy`, `allowUnauthorized`, `readOnly`, `enabled` | `status`, `error` | | |
| `users` (floor high) | `username`, `email`, `permission`, `groups`; `authProviders` is **secret** | `last_uses` | `groups` set | `username` (the skeleton used `email` as the name) |
| `groups` (floor high) | `name`, `provider`, `users`, `aclRoleIds` | none | `users`, `aclRoleIds` sets | |
| `acl-roles` (floor high) | `name` | none | | |
| `acl-privileges` (floor high) | none yet | none | | every field name |

Identity fields are `uuid`, `type` and `_xapiRef`. "Floor high" means the object floor of the design: an added, removed, modified or moved object of the type is at least high.

A field that is not in the table is **unclassified** (a change shows as a fingerprint only) until
a maintainer classifies it and a reviewer agrees. A credential field that is not
listed (a server password or token, a password hash) is therefore never shown as a value.

### What Xen Orchestra hides (`hidden_by_xo`)

The table marks the values that XO itself does not return in clear, so the interface can say
"hidden by XO, changes not observable" instead of showing a field that never moves (acceptance 2).
The marker is the key `hidden_by_xo` of a type, read by `ResourceTable.is_hidden_by_xo`.

| Resource | Marked | Why | Status |
|---|---|---|---|
| `servers` | `password`, `token` | The server credential is hidden by XO (statement 11) | unverified; the two names have no source |
| `backup-repositories` | `url.credentials` | The user and password part of a remote address. `url.credentials` is a **virtual** path: it stands for that part of `url`, which the collector strips before storage and scans in full | unverified |
| plugin configuration | not a collection | Plugin secrets are hidden by XO, and plugin configuration is not collected in CE v1 (statement 6) | unverified |

The marker changes no field class. The collector never relies on it to drop a value: a credential
that does arrive is still unclassified or secret.

### Decisions the table makes

1. **Boot order.** The design says ordered-keyed for the boot order. That mode needs a field that keys
   the members and the shape of `boot.order` is unverified (a string of device letters and a list
   are both possible). The table declares `boot.order` an **ordered scalar** list, which keeps the
   order and is also what an undeclared list gets. Revisit with the vendor reference.
2. **VM selection of a backup job.** `vms` is declared a set. If it is a filter object it holds no
   list and the mode has no effect.
3. **Built in templates.** The table cannot say which templates are built in. The collector
   requests the marker `isDefaultTemplate` for `vm-templates` only and drops the templates where it
   is true, with a test; the marker is unverified (statement 17, open item 3). The table classes
   the marker ignore.
4. **No derived resource for the backup job settings** (design decision, S3). The settings names
   of S1 are nested fields of `backup-jobs`. The collector asks for `settings` whole, so a
   key that the table does not name (for example one keyed by a schedule id) arrives, is scanned for
   secrets with every other value, and shows as a fingerprint until it is classified.
5. **Ignore class names that are not listed.** The design also names "driver fields" and
   "dollar-prefixed back-references". Only the names the design or the skeleton gives are
   classified.
   Any other name is unclassified until it is read from a real answer, and a volatile one would then
   raise a fingerprint change. The fixtures of the XO volatility tests (docs/xo-volatility.md, the
   simulated backup run) are the test.

## Open items

1. **Vendor reference.** Every name above must be checked against the vendor reference or the lab
   (the lab checks below). The most important are the dotted nested names (`CPUs.max`, `memory.static`,
   `boot.order`, `certificates.notAfter`) and the `settings.*` names of `backup-jobs`, with the real
   shape of the settings map (statement 12).
2. **Read-only role.** Which collections a non-admin read-only role reaches decides how the setup guide
   (docs/guides/xo-setup.md) is worded, not whether the collector is built.
3. **Built in templates.** The name of the field that marks a built in template.
4. **Driver and back reference fields.** The names of the guest driver fields and the other
   dollar-prefixed references of VMs, hosts and VBDs.
5. **ACL privileges.** No field of a privilege is known, so only the key is classified.
6. **Credential names.** The server and remote credential field names, and whether any other
   credential field reaches the collector (whether hidden credentials arrive).

## Carried over, not settled here

- **`backup-job-settings`.** Settled before the client was written: the derived resource is dropped (S3), see
  decision 4 above.
- **Collector factory.** Settled: `serve` builds the collector factory and the scheduler
  (`sources/wiring.py`).
- **Cloud base address option** of the UniFi collector: not built; nothing reads a cloud address.
- **UniFi setup guide, step 3.** The write probe in step 3 should be run in the lab only.
- **404 handling.** The XO client reports a 404 as coverage `404` and a 403 as coverage `403`, as
  the design says, but the shared run pipeline counts such a collection as failed, so the run is
  `partial` (the same as for UniFi). The previous state of the collection stays.
