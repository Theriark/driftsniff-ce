# driftsniff CE

driftsniff Community Edition (CE) is a self-hosted tool that records changes to the configuration
of your network, virtualisation, storage, home automation and monitoring systems, keeps the before
and after values, and gives each change an explainable risk label.

It reads UniFi Network, UniFi Protect, Xen Orchestra, Proxmox VE, Portainer, TrueNAS, Synology DSM, QNAP, Redfish BMCs (iDRAC, iLO, Supermicro), Home Assistant, Grafana, Prometheus, Zabbix and Checkmk, and takes configurations that a sender pushes to it.

> **driftsniff CE 27.1.0, the latest release.** Run the image
> `ghcr.io/theriark/driftsniff-ce:27.1.0` or build it from this repository. What changed is in
> the [release notes](docs/release-notes/v27.1.0.md); what the product contains and its known
> limits are in the [27.0.0 release notes](docs/release-notes/v27.0.0.md); every change is in the
> [changelog](CHANGELOG.md).
>
> **No warranty.** The software is provided "as is" under the MIT licence, without warranty of any
> kind. See [LICENSE](LICENSE).

![The driftsniff dashboard at 1440 px: four stat cards, open changes by severity, and the Needs attention list with a critical change at the top](docs/images/dashboard-1440.png)

*The dashboard, signed in as an admin, light theme, 1440 px wide. Screenshots show driftsniff CE 27.0.0 with sample data.*

## What it does

- Reads the configuration of UniFi Network, UniFi Protect, Xen Orchestra, Proxmox VE, Portainer, TrueNAS, Synology DSM, QNAP, Redfish BMCs (iDRAC, iLO, Supermicro), Home Assistant, Grafana, Prometheus, Zabbix and Checkmk with read-only access where the
  system offers it, on a schedule, or takes a configuration that a sender pushes to it. Each one has
  a setup guide in [docs/guides](docs/guides).
- Stores only what changed, with the before and after values.
- Keeps secret values out of storage: a secret is recorded as a keyed fingerprint only.
- Labels each change low, medium, high or critical, and names the rule that produced the label and
  the reason.
- Never claims to know who made a change: it says when it noticed it.

## The screens

| Screen | What it answers |
|---|---|
| [Dashboard](docs/user-guide.md#the-dashboard) | What changed in the last 30 days, and what still needs a decision |
| [Changes](docs/user-guide.md#the-change-list) | Every change with its severity, source, time and status |
| [Change detail](docs/user-guide.md#a-change) | Each changed field, before and after, with its rule and why it is rated that way |
| [Sources](docs/user-guide.md#sources) | Which systems are watched and how each answered its last check |
| [History and Configuration](docs/user-guide.md#history-and-configuration) | The stored readings of a source and the configuration it holds now |
| [Settings](docs/admin-guide.md) | Users, API tokens, notifications, retention and the build that runs (admins only) |

More desktop screens are in the [user guide](docs/user-guide.md) and the
[tutorials](docs/tutorials/README.md).

## Quick start

You need Docker with the Compose plugin.

```
git clone https://github.com/Theriark/driftsniff-ce.git
cd driftsniff-ce
docker compose up --build -d
docker compose logs driftsniff
```

The log of the first start prints a one-time setup code. Open `http://localhost:8080`, enter the
code, choose the admin user name and a password of at least 12 characters. Then add your first
source. The full steps are in the [installation guide](docs/install.md) and the tutorial
[Sign in for the first time](docs/tutorials/01-first-sign-in.md).

The master key is created on the `keys` volume at the first start. Back it up separately from the
`data` volume: without it the stored credentials and secret fingerprints cannot be read. See
[operations](docs/operations.md).

## Documentation

Start at the [documentation index](docs/README.md). The main guides:

- [Installation](docs/install.md) and [configuration](docs/configuration.md)
- [User guide](docs/user-guide.md) and [admin guide](docs/admin-guide.md)
- [API guide](docs/api-guide.md)
- [Operations: health, backup, restore and upgrade](docs/operations.md)
- [Tutorials](docs/tutorials/README.md), step by step with screenshots
- Release notes for [27.1.0](docs/release-notes/v27.1.0.md) and
  [27.0.0](docs/release-notes/v27.0.0.md), and the [changelog](CHANGELOG.md)

## On a phone

The same pages work on a phone and a tablet. The navigation folds into a menu below 1024 px, and
the stat cards stack into one column.

| Dashboard, 390 px | Navigation menu, 390 px, dark theme | Change detail, 390 px |
|---|---|---|
| ![The dashboard on a 390 px phone screen, light theme](docs/images/dashboard-390.png) | ![The folded navigation menu open on a 390 px phone screen, dark theme](docs/images/menu-390-dark.png) | ![A critical change opened on a 390 px phone screen](docs/images/change-detail-390.png) |

## Develop

See [CONTRIBUTING.md](CONTRIBUTING.md) for the branch flow, the sign-off rule and how to run the
tests. The design and engineering notes of each part are listed under
[reference documents](docs/README.md#reference-documents).

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Licence

MIT, Copyright (c) 2026 Theriark. The licences of the packages the image ships are in the image,
in `/licenses/THIRD_PARTY_NOTICES` (driftsniff's own licence is `/licenses/driftsniff-LICENSE`).
Read them with `docker compose exec driftsniff cat /licenses/THIRD_PARTY_NOTICES`, or without a
running container with `docker run --rm --entrypoint cat ghcr.io/theriark/driftsniff-ce:27.1.0
/licenses/THIRD_PARTY_NOTICES`. The file is built from the lock files by `scripts/gen_notices.py`
and is not kept in the repository (see [CONTRIBUTING.md](CONTRIBUTING.md#run-the-tests)).
