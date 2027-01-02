# Data protection: encryption, keys, backups and upgrades

Taisclann keeps everything in one DuckDB database file, `data/taisclann.duckdb`, encrypted with AES-256-GCM under the **database key**. The key is held only in memory while Taisclann runs; it comes from `TAISCLANN_DB_KEY` (or `_FILE`), or is unwrapped at start-up by a key service (Vault Transit or AWS KMS: [SAAS.md](SAAS.md#keys-envelope-encryption-and-crypto-shredding)). This page covers the rest:

- [Sensitive attributes](#sensitive-attributes), encrypted a second time and shown only to those allowed to see them;
- [Backups](#backups), scheduled, encrypted with a key of their own and checked;
- [Rotating the database key](#rotating-the-database-key);
- [Upgrading DuckDB](#upgrading-duckdb), as 0.5.5 does, from 1.5 to 2.0.

## Sensitive attributes

Some attributes need more care than the rest: a contract's value, a supplier's bank details, a note about a security weakness, a named person's phone number. Mark such a field **Sensitive** in **Administration → Metamodel** (the checkbox beside each field). Then:

- **Its values are encrypted again**, value by value, under the **field key** (AES-256-GCM), with the record's type, ID and field bound in, so a value copied to another record or field does not open there.
- **People without the `sensitive:read` permission see `[restricted]`** in its place, on fact sheets, in lists and searches, in exports and in answers on the Ask page and the MCP server. Administrators have it; give it to other roles in **Administration → Roles**. Saving a fact sheet without the permission keeps the value as it was.
- **It cannot be searched or filtered**, by anyone, and conditions on it are refused on the Ask page for those without the permission, so it cannot be guessed one question at a time.
- Marking a field sensitive, or no longer sensitive, re-saves that type's fact sheets in the background, so their stored values are encrypted, or decrypted, straight away.
- The name of a record cannot be sensitive: everything is found and shown by it.

**The field key.** By default Taisclann makes a field key the first time it starts and keeps it inside the encrypted database, so it moves with backups and key rotation and needs no care. That protects sensitive values from people and tokens without the permission. To protect them also from someone who holds the database and its key, give a field key of its own, kept somewhere else:

```sh
taisclann gen-key > field_key        # or: make key
TAISCLANN_FIELD_KEY_FILE=/run/secrets/field_key
```

Set it before marking any field sensitive: values already encrypted under one field key do not open under another (they show as `[restricted]`, even to administrators).

## Backups

Set a folder and a backup key, and Taisclann copies its whole database there while it runs:

```sh
taisclann gen-key > backup_key
TAISCLANN_BACKUP_DIR=/backups
TAISCLANN_BACKUP_KEY_FILE=/run/secrets/backup_key
TAISCLANN_BACKUP_EVERY_HOURS=24      # the default
TAISCLANN_BACKUP_KEEP_DAYS=14        # the default; the newest is always kept
```

- **Each backup is a consistent copy** of the database at one moment (`COPY FROM DATABASE`), written as `taisclann-YYYYMMDD-HHMMSS.duckdb` without stopping Taisclann.
- **It is encrypted with the backup key**, not the database key, so someone with a backup and the live key still cannot read it, and the backup key can be kept offline.
- **It is checked** after it is written: Taisclann opens it with the backup key and counts its records. A copy that does not open is removed and the failure reported. A manifest beside each (`.json`) records when it was made, its size and SHA-256, the DuckDB version and how many records of each kind it holds.
- **Failures are reported**: under **Administration → Settings → Backups**, in the log, and as the `security.backup_failed` event to webhooks and integrations (subscribe Teams, Slack or PagerDuty to it).
- **Back up now** is on the same page, and `POST /api/backups` does the same (settings:manage).

Put the folder on other storage than the data: another disk, a network share, or a mounted bucket (for example with `s3fs`, `gcsfuse` or Azure Blob's `blobfuse2`). With Docker Compose, add a volume for it and point `TAISCLANN_BACKUP_DIR` at it; on Kubernetes, mount a second persistent volume the same way.

**Restoring.** Stop Taisclann. Move `data/taisclann.duckdb` aside, copy the backup in its place, and start Taisclann with the **backup key as the database key**. Then, if you want the database back under its usual key, rotate to it (below). A backup made with a field key of its own needs that same field key to open its sensitive values.

## Rotating the database key

`taisclann key rotate` re-encrypts the whole database under a new key. Stop Taisclann first (DuckDB allows one process), then:

```sh
docker compose stop taisclann
taisclann gen-key > new_db_key
docker compose run --rm -T taisclann key rotate < new_db_key
```

It makes a complete copy under the new key, checks that the copy opens with it and holds every record, then puts it in place. The old file is kept beside it, still under the old key, as `taisclann.duckdb.before-rotation-<time>`, until you remove it. Nothing changes if any step fails.

Then put the new key where the old one was (`TAISCLANN_DB_KEY_FILE`) and start Taisclann. With a key service (`TAISCLANN_KEY_PROVIDER` of `vault` or `aws-kms`), the command wraps the new key and prints it: set `TAISCLANN_DB_KEY_WRAPPED` to it. `key rotate --generate` makes the new key itself and prints it.

Sensitive values, and the field key kept in the database, move across unchanged. Backups already made stay under the backup key.

Rotate when someone who knew the key leaves, if the key may have been exposed, or on a schedule your policy sets.

## Upgrading DuckDB

0.5.5 moves from DuckDB 1.5 to **DuckDB 2.0**, a long-term support release. DuckDB 1.5 is supported until March 2027.

- **Your database is not converted.** DuckDB 2.0 reads and writes files made by 1.5 in their own format, so the upgrade changes nothing in the file, and 0.5.4 can still open it if you go back. Only databases *created* by 0.5.5 or later use DuckDB 2.0's newer format, which 1.x cannot read.
- **A copy is made first anyway.** The first time a new DuckDB version opens the database, Taisclann copies the file, as it is and still encrypted, to `taisclann.duckdb.before-<version>-<time>`, and logs it. Remove it once you are happy.
- **Nothing else to do.** The container image brings DuckDB 2.0's `httpfs` extension (the secure random numbers encryption needs), as before.
- A `taisclann.duckdb.engine` file beside the database records which DuckDB version last opened it.

Going back to 0.5.4 or earlier: stop Taisclann and start the older image. If a backup or key rotation made a new file with 0.5.5 or later, that file is in DuckDB 2.0's format: use the `before-` copy instead.
