# Database

driftsniff keeps everything in one SQLite file, `driftsniff.db`, inside the data directory
(`DRIFTSNIFF_DATA_DIR`, default `/data`).

## Settings of the connections

- Write-ahead logging (WAL) is on. The mode is stored in the file.
- Foreign keys are enforced, the busy timeout is 5000 ms and `synchronous` is `NORMAL`.
- There is one writer. Every write takes one process-wide lock, so writers never wait on each
  other inside SQLite. Reads use up to four read-only connections.

## Migrations

The schema is created and upgraded by numbered Alembic revisions that ship inside the package
(`driftsniff/db/migrations/versions`). A revision file keeps the name it shipped with, even one
that mentions a past internal project phase: renaming a migration would break every installed
database that already recorded it.

- `python -m driftsniff migrate` upgrades the database to the newest revision (it creates the
  file when it does not exist). The upgrade runs in one transaction: it is applied completely
  or not at all.
- `python -m driftsniff serve` does the same before it starts listening.
- A database whose revision is newer than the installed version is never touched. The command
  prints a message and exits with code **3**. Start the newer version again, or restore a
  database backup made by this version.
- Downgrades are not supported.
- Revision 0008 adds the table `source_ids`, which hands out source ids (AUTOINCREMENT): an id is
  never given twice, so what the audit trail recorded for a deleted source never names a newer
  one.

## Stored configuration

States, manifests and snapshots, and how little a run without changes stores, are described in
[snapshots.md](snapshots.md). Old history is deleted every day and the database is backed up with
`python -m driftsniff backup`: see [retention-and-backup.md](retention-and-backup.md).

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Invalid setting or database error (the message says which) |
| 2 | Usage error (no command, or an unknown one) |
| 3 | The database is newer than this version of driftsniff |
