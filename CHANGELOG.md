# Changelog

All notable changes to driftsniff CE are recorded in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow one line, `27.x.y`:
the first release is 27.0.0.

## [Unreleased]

## [27.1.0] - 2026-12-17

A maintenance release. The full notes are in
[docs/release-notes/v27.1.0.md](docs/release-notes/v27.1.0.md).

### Security

- The image carries the Debian security update of the `login` and `passwd` packages
  (shadow-utils, CVE-2026-150246).

### Changed

- The documentation describes how releases are built and published, how CI checks a pull
  request and how to verify an image as they work now.
- The image is `ghcr.io/theriark/driftsniff-ce:27.1.0`; the application reports version 27.1.0.

## [27.0.0] - 2026-12-17

The first release. The full notes are in
[docs/release-notes/v27.0.0.md](docs/release-notes/v27.0.0.md).

### Added

- Reads the configuration of fourteen kinds of system on a schedule: UniFi Network, UniFi
  Protect, Xen Orchestra, Proxmox VE, Portainer, TrueNAS, Synology DSM, QNAP QTS / QuTS hero,
  Redfish BMCs (iDRAC, iLO, Supermicro), Home Assistant, Grafana, Prometheus, Zabbix and Checkmk,
  each with a setup guide. Push sources take a configuration from a sender you run.
- Records only what changed, with the before and after values, keeps secret values out of
  storage as keyed fingerprints, and rates each change low, medium, high or critical with the
  rule and its reason.
- A web interface: a dashboard with a 3D view of your sources, the change list and change page
  with acknowledgements, notes and mutes, sources with change replay and coverage, history and
  configuration, settings and an Account page. Light and dark themes, phone and tablet layouts.
- Viewer, operator and admin roles, first-admin setup, API tokens, the `/api/v1` API and one
  notification channel (webhook or SMTP mail).
- Changing a user's role and deleting a user (Settings › Users › Manage). Taking the admin role
  away revokes the user's API tokens; the name of a deleted user is not given to a new user.
- A health route, online backup, nightly retention, master key rotation and a hardened container
  image at `ghcr.io/theriark/driftsniff-ce:27.0.0`.

[Unreleased]: https://github.com/Theriark/driftsniff-ce/compare/v27.1.0...HEAD
[27.1.0]: https://github.com/Theriark/driftsniff-ce/releases/tag/v27.1.0
[27.0.0]: https://github.com/Theriark/driftsniff-ce/releases/tag/v27.0.0
