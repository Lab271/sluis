# 0035: Two log classes shipped from the journal: `app` to Grafana, `security` to MDR; the db-core tables stay the record

**Status:** Accepted · **Date:** 2026-12-12 · **Issue:** #325. Amends 0018 and 0023.

## Context

sluis has two kinds of log. The operational lines on stdout and stderr (ADR-0018) and the db-core tables (ADR-0023) are written by the layers. Neither says yet where the lines go, how long they are kept, or which of them an operator or MDR must see. FRANK decided this for its test environment (its `docs/logging.md`, 2026-11-26): an `app` class for operations and a `security` class for MDR, one label set, 90 days for `app`, 180 days hot and a year at MDR for `security`. sluis needs the same answer before it ships, so that one Grafana reads both and the labels do not have to be renamed later.

ADR-0023 rejected "a separate shipper that reads the JSON-lines files" and said nothing extra runs next to the server. A shipper that reads the journal is a different thing: it does not read the tables, and it is not a second copy of the record.

## Decision

1. **Two classes.** `app` holds what the system did: the operational lines of the three layers, Caddy's lines, the OS journal, podman. `security` holds what MDR watches: the `class=security` lines (ADR-0018, item 10), Caddy's access lines as a copy, sudo, PAM, user and group changes, auditd.
2. **Shipped from the journal.** A collector on each host reads the journal and routes by `log_class`. `app` goes to the Grafana store, `security` to the MDR store as well. One store per class and per cloud.
3. **The tables are not shipped.** `decisions`, `downloads`, `upstream` and `served` (ADR-0023) stay on the host as the record. Nothing reads them into Grafana or MDR.
4. **Labels:** `service_name=sluis`, `component` (`sluis`, `caddy`, `host`, `podman`), `log_class`, `deployment_environment`, `cloud_provider`. `request_id` is structured metadata.
5. **Caddy's access lines are in both classes**: `app` for the request-id join, `security` because MDR's defaults want the reverse proxy's access log.
6. **Retention:** `app` 90 days hot. `security` 180 days hot (the STACKIT Logs maximum), and MDR keeps a year once connected. The tables keep `log-retention-days` on the host.
7. **Sources** are listed with a status in `docs/logging.md`. A source is `planned` until its shipper exists in the repository.

## Departures from FRANK

- **sluis has no web/app split.** All three layers log as `component=sluis`; the `layer` field tells them apart. FRANK's ADR-024 web and app streams are one `app` class here.
- **The `security` class is marked in the line** (`class=security`, `emit_security`), not only by a selector list. The selector list still covers the OS and auditd sources.
- **sluis's record is the db-core tables,** the counterpart of FRANK's audit table. Both stay out of the shipped streams (FRANK decision 3).
- **MDR scope is not yet checked** against MDR's Linux list, and sluis has no separate trust domain. Both are open, as FRANK recorded them for its test environment.

## Consequences

- A shipper runs on each host. This amends ADR-0023's "nothing extra runs next to the server": it is a journal collector, not a copy of the record.
- A host loss loses the tables; the journal buffer does not cover them. The backup of spec 006, Requirement 12 (planned) does.
- Changing a class or a label after data is shipped is a rename in Grafana. The labels are fixed here so that does not happen.
- ADR-0018's item 10 is now the rule the shipper uses: a line carries `class=security` or it goes to `app`.
