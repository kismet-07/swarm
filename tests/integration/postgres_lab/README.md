# SWARM PostgreSQL Integration Lab

This lab is intentionally vulnerable and exists only for local, authorized SWARM testing.

## Architecture and exposure

- PostgreSQL 16 runs in a container on a private, internal Docker network.
- The PHP/Apache application is published only on host loopback at `http://127.0.0.1:8080`.
- PostgreSQL port 5432 is not published to the host.
- `/` is intentionally vulnerable and concatenates the `id` query parameter into SQL.
- `/safe.php` is a prepared-statement negative control.

Do not expose this service to a LAN, VPN, public interface, or production environment.

## Requirements

- Docker Engine
- Docker Compose v2

## Start

From this directory:

```bash
docker compose up --build -d
docker compose ps
```

Open:

- Vulnerable: `http://127.0.0.1:8080/?id=1`
- Safe control: `http://127.0.0.1:8080/safe.php?id=1`

The database is ready before the web container starts. The initial SQL fixture runs only when the named volume is first created.

## SQLi request-size compatibility

The vulnerable `id` parameter accepts bounded test inputs up to 512 bytes.
PostgreSQL catalog extraction keeps its first generated Boolean scalar predicate
within 256 bytes so it remains compatible with older local lab images that
used the smaller input bound. PostgreSQL row-dump predicates stay within the
current 512-byte bound for the lab fixture identifiers by using the
semantically equivalent `NOT BETWEEN 32 AND 126` character-range guard when the
duplicated-expression form would be too long. HTTP 400 responses are treated as
rejected requests, not as a Boolean false result or a PostgreSQL syntax
diagnosis.

## Known fixture coverage

The `public.articles`, `public.lab_accounts`, and `public.lab_binary` tables include known records, NULL, empty strings, duplicate values, Unicode, a large text field, and binary data. The `reporting.monthly_summary` table provides a second schema.

## Inspect and reset

```bash
docker compose logs --tail=100
docker compose exec db psql -U swarm_lab -d swarm_lab -c '\\dn+'
docker compose exec db psql -U swarm_lab -d swarm_lab -c '\\dt *.*'
```

To reset all lab data and rerun initialization:

```bash
docker compose down -v
docker compose up --build -d
```

The reset command permanently deletes this lab's PostgreSQL volume.

## Stop

```bash
docker compose down
```

## Security notes

This is a deliberately vulnerable training target. The database has no host-published port and the application binds to loopback only. The default password is a lab-only placeholder, not a production credential. Keep the lab isolated and stopped when not in use.
