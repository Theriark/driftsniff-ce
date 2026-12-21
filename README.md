<p align="center">
  <img src="brand/logo-mark-512x512.png" width="200" alt="Driftsniff logo">
</p>

<h1 align="center">Driftsniff CE</h1>

<p align="center">
  <strong>Something changed. Driftsniff knows what.</strong><br>
  Community Edition · free & open source · self-hosted
</p>

<p align="center">
  <a href="https://github.com/Theriark/driftsniff-ce/releases"><img src="https://img.shields.io/badge/release-v27.1.0-C8312B" alt="Current release v27.1.0"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.12-blue" alt="Python 3.12"></a>
  <img src="https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white" alt="Docker ready">
  <img src="https://img.shields.io/badge/database-SQLite-003B57?logo=sqlite&logoColor=white" alt="SQLite">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT licence">
</p>

**Self-hosted configuration change tracking for UniFi, Xen Orchestra, Proxmox VE, Portainer, TrueNAS, Synology, QNAP, Redfish BMCs, Home Assistant, Grafana, Prometheus, Zabbix and Checkmk.**

Driftsniff CE is the free, open-source, self-hosted Community Edition of Driftsniff. It
reads the configuration of your network, virtualisation, storage, home automation and
monitoring systems on a schedule, stores only what changed with the before and after
values, and gives each change an explainable risk label: low, medium, high or critical,
with the rule that set it and the reason.

**Read → Redact → Compare → Rate → Review**

**MIT · One container · Two volumes · No separate database server**

[Quick Start](#-quick-start) · [Preview](#-preview) · [Supported systems](#-supported-systems) · [Documentation](docs/README.md) · [Releases](https://github.com/Theriark/driftsniff-ce/releases) · [Website](https://theriark.com/ecosystem/driftsniff/)

---

# 🚀 Quick Start

The current release is **v27.1.0**, published as the image
`ghcr.io/theriark/driftsniff-ce:27.1.0`. You need Docker with the Compose plugin.

## 1. Clone and choose the release image

```bash
git clone https://github.com/Theriark/driftsniff-ce.git
cd driftsniff-ce
echo "DRIFTSNIFF_IMAGE=ghcr.io/theriark/driftsniff-ce:27.1.0" > .env
```

Compose reads `.env` next to `compose.yaml`, so every later `docker compose` command runs
the release image. Leave `DRIFTSNIFF_IMAGE` out to build the image from the repository
instead (`docker compose up --build -d`).

## 2. Validate and start

```bash
docker compose config
docker compose pull
docker compose up -d
docker compose ps
curl --fail http://localhost:8080/healthz
```

`/healthz` answers a JSON object with `status` `ok`, the `version` and the `commit` of
the build.

## 3. Create the first admin

The first start prints a one-time setup code to the log, once:

```bash
docker compose logs driftsniff
```

Open `http://localhost:8080`, enter the code, choose the admin user name and a password
of at least 12 characters. If the code is lost before it was used, print a new one with
`docker compose exec driftsniff python -m driftsniff create-admin-code`.

There is no default password.

## 4. Add your first source

Choose **Add source**, pick the kind of system, give its `https://` address and a
read-only credential, and press **Test connection**. The
[setup guide](docs/guides) of each kind says which account to make.

## The Compose file

`compose.yaml` runs one hardened service with two named volumes. Without cloning the
repository, the same service is:

```yaml
name: driftsniff

services:
  driftsniff:
    image: ghcr.io/theriark/driftsniff-ce:27.1.0
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      DRIFTSNIFF_BASE_URL: http://localhost:8080
      DRIFTSNIFF_TRUSTED_PROXY: "false"
      DRIFTSNIFF_LOG_LEVEL: info
      DRIFTSNIFF_PORT: "8080"
      DRIFTSNIFF_DATA_DIR: /data
      DRIFTSNIFF_KEY_FILE: /keys/master.key
    volumes:
      - data:/data
      - keys:/keys
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 512m
    restart: unless-stopped

volumes:
  data:
  keys:
```

| Volume | What it holds |
|---|---|
| `data` | the SQLite database `driftsniff.db`, backups under `/data/backups` and CA bundles under `/data/ca` |
| `keys` | the master key, created at the first start |

**Back up the `keys` volume separately from `data`.** Without the master key the stored
credentials and secret fingerprints cannot be read. Port 8080 is published on
`127.0.0.1` only, so nothing outside the host reaches it until you put a proxy in front.

---

# 🚀 Project Status

| Property | Value |
|---|---|
| **Status** | v27.1.0 released |
| **Current release** | **v27.1.0** ([release notes](docs/release-notes/v27.1.0.md)) |
| **Previous release** | v27.0.0, the first release ([release notes](docs/release-notes/v27.0.0.md)) |
| **Image** | `ghcr.io/theriark/driftsniff-ce:27.1.0` |
| **License** | MIT |
| **Python** | 3.12 |
| **Database** | SQLite with write-ahead logging, in the `data` volume |
| **Systems read** | 14 kinds, plus push sources |
| **Roles** | viewer, operator, admin |

## What changed in v27.1.0

27.1.0 is a maintenance release: the image carries the Debian security update of the
`login` and `passwd` packages, and the release documentation was corrected. The
application is unchanged: the same pages, settings, API and database schema as 27.0.0.
To upgrade from 27.0.0, take a backup and a copy of the key volume, run the new image
with `docker compose up -d` and check that `/healthz` reports `27.1.0`.

---

# 📸 Preview

Driftsniff CE is a desktop web application that also works on a tablet and a phone. The
captures below show it at desktop width (1440 px) with sample data, signed in as an
admin; the application of 27.1.0 is the same as 27.0.0. Account names, source names and
addresses are neutral sample data, and addresses on a source page are covered.

## Dashboard

What changed across your sources in the last 30 days, and what still needs a decision:
open changes, critical and high, source health, storage, the severity ring and **Needs
attention**.

![Driftsniff CE dashboard at 1440 px: four stat cards, open changes by severity and the Needs attention list with critical changes at the top](docs/images/dashboard-1440.png)

## Your lab, in 3D

Your sources as a small lab: each device is a source, and its status lights show its
worst open change (red critical, orange high, amber medium, blue low), green when nothing
is open and dark when the source is failing or stale. Point at a device to read its
source; select it to open the source.

![The 3D lab on the Driftsniff CE dashboard: racks, NAS units, a router, a camera, a Raspberry Pi, a small PC and monitoring screens standing for thirteen sources, with Turn left, Turn right and Reset view](docs/images/dashboard-lab-1440.png)

## A change, before and after

Each changed field with its before and after values, the rule that rated it and why,
with acknowledgements, notes and external analysis beside it.

![A critical Driftsniff CE change at 1440 px, dark theme: Authentication method changed on Portainer, with the registry URL before and after and the Acknowledge and Notes cards](docs/images/change-detail-1440-dark.png)

## Change replay

Day by day, which resource types of a source changed: in 3D they rise out of the
source's own device as cards, larger with more change items, striped in the colour of
their worst one.

![The change replay of a Home Assistant source at 1440 px: busiest day, first change and critical items, the day slider, and the replay's day in 3D with three cards rising from a Raspberry Pi](docs/images/source-replay-1440.png)

## Sources

Which systems are watched, how each answered its last check, its version and its drift
line over 30 days.

![The Driftsniff CE sources list at 1440 px: thirteen sources with status, last attempt, version and the drift line of the last 30 days](docs/images/sources-1440.png)

## On a phone

| Dashboard, 390 px | Navigation menu, 390 px, dark theme | Change detail, 390 px |
|---|---|---|
| ![The dashboard on a 390 px phone screen, light theme](docs/images/dashboard-390.png) | ![The folded navigation menu open on a 390 px phone screen, dark theme](docs/images/menu-390-dark.png) | ![A critical change opened on a 390 px phone screen](docs/images/change-detail-390.png) |

The [user guide](docs/user-guide.md) describes every page, and the
[tutorials](docs/tutorials/README.md) show each step with a screenshot.

---

# What is Driftsniff?

**Driftsniff records changes to the configuration of the systems you run, keeps the
before and after values of every change and tells you how much each one matters.**

Each reading is redacted, normalised and compared with the one before; only the
differences are stored. Secret values never are: a secret is recorded as a keyed
fingerprint, so a changed password shows as changed without the password being kept.
Each changed item is rated by a named rule that gives its reason.

Driftsniff only reads. It does not change your systems, and it never claims to know who
made a change: it shows the window in which it noticed it.

---

# 🦡 Why the name?

**Driftsniff** combines configuration **drift**, the slow pile-up of changes nobody
wrote down, with a **sniff**: the ferret of the logo, nose down, finding what moved since
the last look.

Notice. Compare. Explain.

---

# Why Driftsniff?

Configuration changes hide in a dozen consoles, each with its own audit log or none at
all. Driftsniff gives them one record.

| Without it | Driftsniff |
|---|---|
| Each console with its own change log, or none | One change list across 14 kinds of system |
| "What was it before?" | The before and after value of every changed field |
| Every change looks equally urgent | Low, medium, high or critical, with the rule and its reason |
| Secrets copied into backups and diffs | Secrets kept only as keyed fingerprints |
| An admin account to read a config | Read-only credentials where the system offers them |
| A guess about who did it | The window in which the change was detected, and nothing more |
| A chat thread as the review trail | Acknowledgements and notes kept with each change |

---

# ✨ Features

## Collection

- 14 kinds of system read on a schedule, every 1 to 60 minutes;
- push sources: a sender you run posts its own configuration with a per-source key;
- read-only credentials where the system offers them, and a read-only **Test
  connection**;
- four TLS modes per source: verify, your own CA file, a pinned certificate, or
  insecure for a lab;
- **Run now**, and resources of a source that an admin can turn off.

## Change detection

- each reading redacted, normalised and compared with the one before;
- only differences stored, with before and after values;
- secrets stored as keyed fingerprints only;
- each change item rated low, medium, high or critical by a named rule pack, with its
  reason;
- mutes for paths that change on their own.

## Web interface

- a dashboard with stat cards, open changes by severity, **Needs attention**, the 3D lab,
  drift lines, a 30 day trend and an activity timeline;
- the change list with filters, sorting and search;
- the change page with before and after, rules, acknowledgements, notes and external
  analysis;
- sources with filters, change replay and coverage; history and the configuration a
  source holds now;
- light and dark themes, layouts from phone to desktop, keyboard operation;
- an Account page for display name, picture, password and theme.

## Access and integrations

- viewer, operator and admin roles;
- first-admin setup with a one-time code, sign-in limits and locks;
- API tokens with read and enrich scopes for `/api/v1`;
- one notification channel: a signed webhook or SMTP mail, which says that something
  changed and where to look, never the changed values.

## Operations

- a health route reporting version and commit;
- online backup with an integrity check, while the application runs;
- nightly retention from 30 to 365 days;
- master key rotation;
- an audit event for every admin action.

## Security

- non-root container with a read-only root filesystem;
- all Linux capabilities dropped and `no-new-privileges`;
- port published on `127.0.0.1` only by default;
- credentials encrypted with AES-256-GCM under the master key, push keys stored as hashes;
- CSRF protection, origin checks and strict response headers;
- outbound addresses checked: link-local and metadata addresses always refused, redirects never followed.

---

# 🔌 Supported Systems

Each kind has a setup guide that names the account to make and what it reads. Seven were
checked on real systems in November 2026; the others are tested against simulations, and
their guides mark the vendor statements no real system has confirmed yet.

| System | Key | Category | Setup guide | Checked on a real system |
|---|---|---|---|---|
| UniFi Network | `unifi` | Networking | [UniFi Network](docs/guides/unifi-setup.md) | yes |
| UniFi Protect | `unifi_protect` | Security cameras | [UniFi Protect](docs/guides/unifi-protect-setup.md) | simulation |
| Xen Orchestra | `xo` | Virtualisation | [Xen Orchestra](docs/guides/xo-setup.md) | yes |
| Proxmox VE | `proxmox` | Virtualisation | [Proxmox VE](docs/guides/proxmox-setup.md) | simulation |
| Portainer | `portainer` | Containers | [Portainer](docs/guides/portainer-setup.md) | yes |
| TrueNAS | `truenas` | Storage | [TrueNAS](docs/guides/truenas-setup.md) | yes |
| Synology DSM | `synology` | Storage | [Synology DSM](docs/guides/synology-setup.md) | simulation |
| QNAP QTS / QuTS hero | `qnap` | Storage | [QNAP](docs/guides/qnap-setup.md) | simulation |
| Redfish BMCs (iDRAC, iLO, Supermicro) | `redfish` | Hardware | [Redfish](docs/guides/redfish-setup.md) | simulation |
| Home Assistant | `homeassistant` | Home automation | [Home Assistant](docs/guides/homeassistant-setup.md) | yes |
| Grafana | `grafana` | Monitoring | [Grafana](docs/guides/grafana-setup.md) | yes |
| Prometheus | `prometheus` | Monitoring | [Prometheus](docs/guides/prometheus-setup.md) | simulation |
| Zabbix | `zabbix` | Monitoring | [Zabbix](docs/guides/zabbix-setup.md) | simulation |
| Checkmk | `checkmk` | Monitoring | [Checkmk](docs/guides/checkmk-setup.md) | yes |
| Push source | `push` | Any sender | [Push source](docs/push.md) | not applicable |

The versions, accounts and change tests of the seven real checks are in the
[27.0.0 release notes](docs/release-notes/v27.0.0.md#checked-on-real-systems).

---

# 🧩 Core Concepts

## Source

One system Driftsniff watches: its kind, its `https://` address, its encrypted
credential, its interval and its TLS mode. A push source has a key instead of an
address. See [sources](docs/sources.md).

## Reading

One collection of a source's configuration, redacted and normalised before it is
compared. The [history](docs/history-service.md) keeps the stored readings.

## Change event

What one reading found different from the one before: one or more change items, with
the highest severity among them. See [changes](docs/changes-service.md).

## Change item

One changed field of one object, with its before and after value, its severity and the
rule that set it.

## Rule pack

The rules of one kind of system: which path is rated how, and why. See
[rules](docs/rules.md).

## Acknowledgement

A person's record that a change was seen and decided on, with their name, the time and
an optional comment. It never changes the severity.

---

# 🏗️ Architecture

```text
UniFi / XO / Proxmox / Portainer / TrueNAS / Synology / QNAP /
Redfish / Home Assistant / Grafana / Prometheus / Zabbix / Checkmk
        |                                   push sender
        | HTTPS, read-only credential            |
        v                                        v
+-----------------------------+   +-----------------------------+
| Collectors (scheduler)      |   | Push endpoint (per-source   |
|                             |   | key)                        |
+-----------------------------+   +-----------------------------+
        |                                        |
        +-------------------+--------------------+
                            v
+--------------------------------------------------------+
| Redaction + normaliser: secrets become fingerprints    |
+--------------------------------------------------------+
                            |
                            v
+--------------------------------------------------------+
| Diff against the previous reading: only changes kept   |
+--------------------------------------------------------+
                            |
                            v
+--------------------------------------------------------+
| Rule engine: low / medium / high / critical + reason   |
+--------------------------------------------------------+
                            |
          +-----------------+------------------+
          v                 v                  v
     Web interface      /api/v1          Notification channel
                                         (webhook or SMTP)
```

Everything is stored in one place:

```text
web interface <-> FastAPI <-> SQLite (data volume)
                       |
                       +-> master key (keys volume)
                       +-> backups, retention, audit events
```

---

# ⚡ Design Principles

## Read, never write

Driftsniff reads with the least access the system offers and never changes it.

## Explain every label

Every severity comes from a named rule with a reason you can read on the change page.

## Secrets stay secret

A secret value is never stored: only a keyed fingerprint, so its change is visible
without its value.

## Claim only what is known

Driftsniff says when it noticed a change, not who made it. Integrations tested only
against simulations are marked as such.

---

# ⚙️ Configuration

Every setting is an environment variable with a default; put them in `.env` next to
`compose.yaml`. Never put a secret value in that file.

| Variable | Default | What it does |
|---|---|---|
| `DRIFTSNIFF_IMAGE` | `driftsniff:local` | the image to run, or the tag of the local build |
| `DRIFTSNIFF_BASE_URL` | `http://localhost:8080` | the address people open; writes from another origin are refused |
| `DRIFTSNIFF_TRUSTED_PROXY` | `false` | `true` only behind a reverse proxy you control |
| `DRIFTSNIFF_LOG_LEVEL` | `info` | `debug`, `info`, `warning`, `error` or `critical` |

See [configuration](docs/configuration.md) for every setting, and
[TLS](docs/tls.md) for the TLS modes of a source.

---

# 🛡️ Production Deployment

1. Point a reverse proxy at port 8080 of the host and let it terminate TLS.
2. Set `DRIFTSNIFF_BASE_URL` to the address people open, for example
   `https://driftsniff.example.internal`.
3. Set `DRIFTSNIFF_TRUSTED_PROXY=true` only when that proxy overwrites the
   `X-Forwarded-For` and `X-Forwarded-Proto` headers and the container port cannot be
   reached except through it.
4. Restart with `docker compose up -d`.

See [installation](docs/install.md) and the [security model](docs/security-model.md).

---

# 💾 Backup, Restore, and Upgrade

```bash
docker compose exec driftsniff python -m driftsniff backup
```

The command writes a consistent copy to `/data/backups/driftsniff-<UTC time>.db` while
the application keeps running, checks it with SQLite's integrity check and never
overwrites a file. Copy it off the host, and keep a copy of the master key from the
`keys` volume with it: the key is not part of the backup.

To upgrade, take a backup and a copy of the key volume, set `DRIFTSNIFF_IMAGE` to the new
release and run `docker compose up -d`; the database is migrated at start. To pin the
exact image, use its digest (`ghcr.io/theriark/driftsniff-ce@sha256:<digest>`).

See [operations](docs/operations.md) and [retention and backup](docs/retention-and-backup.md).

---

# 🚢 Releases

Each release is one image, published to GitHub Container Registry as
`ghcr.io/theriark/driftsniff-ce:<version>` with the Git tag `v<version>`. The version is
shown in the footer, under Settings › About and in `/healthz`. Pin a version (or its
digest) in `.env` and keep a backup and a copy of the key volume before each upgrade.

Every change is in the [changelog](CHANGELOG.md).

---

# ⚠️ Known Limits

From the [27.0.0 release notes](docs/release-notes/v27.0.0.md#known-limits), still true
for 27.1.0:

- The seven integrations checked on real systems were not checked with every option.
- A CA bundle is not uploaded in the browser: put the PEM file in `/data/ca` and type its
  file name in the source form.
- A credential's expiry warning comes from the date an admin enters; the expiry Xen
  Orchestra reports itself is not read.
- Another user's password cannot be reset from the interface; a locked user is unlocked
  after 15 minutes.
- No bulk acknowledge and no CSV export of changes.
- A nightly retention run missed while the application is stopped is not made up.
- One notification channel per installation.

---

# 📚 Documentation

Start with the [documentation index](docs/README.md).

- [Installation](docs/install.md) and [configuration](docs/configuration.md)
- [User guide](docs/user-guide.md) and [admin guide](docs/admin-guide.md)
- [API guide](docs/api-guide.md)
- [Operations: health, backup, restore and upgrade](docs/operations.md)
- [Tutorials](docs/tutorials/README.md), step by step with screenshots
- [Setup guides](docs/guides) for each kind of system
- [Security model](docs/security-model.md)
- Release notes for [27.1.0](docs/release-notes/v27.1.0.md) and
  [27.0.0](docs/release-notes/v27.0.0.md), and the [changelog](CHANGELOG.md)

The design and engineering notes of each part are listed under
[reference documents](docs/README.md#reference-documents).

---

# 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the branch flow, the sign-off rule and how to
run the tests.

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

---

# 📄 License

MIT, Copyright (c) 2026 Theriark. The software is provided "as is" under the MIT licence,
without warranty of any kind. See [LICENSE](LICENSE).

The licences of the packages the image ships are in the image, in
`/licenses/THIRD_PARTY_NOTICES` (Driftsniff's own licence is
`/licenses/driftsniff-LICENSE`):

```bash
docker run --rm --entrypoint cat ghcr.io/theriark/driftsniff-ce:27.1.0 /licenses/THIRD_PARTY_NOTICES
```

The file is built from the lock files by `scripts/gen_notices.py` and is not kept in the
repository (see [CONTRIBUTING.md](CONTRIBUTING.md#run-the-tests)).

Powered by **Theriark**.
