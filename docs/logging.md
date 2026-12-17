# Logging

Status: **decided** (ADR-0035, 2026-12-12, #325). Two log classes, one taxonomy, so one Grafana reads every sluis deployment and MDR receives the security class. It follows FRANK's decision for its test environment, with the differences listed in ADR-0035.

sluis keeps three kinds of record, each in its own place.

| Record | Holds | Where | Shipped |
|---|---|---|---|
| Transactions | decisions, downloads, upstream fetches, served artifacts | the log tables ([logs.md](logs.md)) | no: they stay on the host (ADR-0023) |
| `app` | operational lines of the three layers, Caddy, the OS, podman | the journal, then Grafana | yes, to Grafana |
| `security` | sign-in, sign-out, admin changes, enrollment, refusals, Caddy's access log, sudo/PAM/auditd | the journal, then MDR | yes, to MDR (and Grafana) |

## Operational lines

One line per event, logfmt (ADR-0018):

```
ts=2026-12-03T09:00:00Z level=info layer=3 event=sign-in class=security
```

`info` and `warn` go to stdout, `error` to stderr. `req=<id>` joins a line to
the other layers and to `request_id` in the log tables.

## Security events

A line with `class=security` is a security event. A shipper sends it to the
security stream, and the application stream too if you want the whole picture.

| Event | Level | Fields | When |
|---|---|---|---|
| `sign-in` | info | none | the SSO callback ended in the redirect home |
| `sign-out` | info | none | `POST /sso/logout` redirected |
| `sso-refused` | warn | `why` | a sign-in or a session was refused |
| `admin-write` | info | `who`, `path`, `status` | a signed-in admin posted a change under `/admin/` |
| `enroll-refused`, `enroll-throttled` | warn | see the line | a redemption failed or was throttled |
| `enroll-redeemed`, `enroll-renewed` | info | see the line | a client enrolled or renewed; `enroll-renewed` names the new `cert-fingerprint` and the `enrolment-id` |
| `tls-refused` | warn | `peer`, `reason`, `name`, `cert-fingerprint`, `issuer-fingerprint`, `enrolment-id` | a handshake on 7272 or 7273 was refused; the certificate fields are empty when none was presented |

These events are the only sluis lines that keep a client address (`peer`, `ip`); the app log and the db-core tables never do (ADR-0036).

These lines never hold a query string, an authorization code, a state, a
cookie, a token or a form body. The reason an admin gave, and the hashes before
and after, are in the `decisions` log, not in the line.

## Labels and fields

Labels say where a line comes from and what class it is: few, fixed values. What varies per request stays a field in the line.

| Label | Values | Note |
|---|---|---|
| `service_name` | `sluis` | OpenTelemetry `service.name` |
| `component` | `sluis`, `caddy`, `host`, `podman` | `sluis` covers all three layers; the `layer` field tells them apart |
| `log_class` | `app`, `security` | see Records above |
| `deployment_environment` | the deployment's name, for example `test` or `production` | OpenTelemetry `deployment.environment.name` |
| `cloud_provider` | `stackit`, `aws`, `local` | OpenTelemetry `cloud.provider` |

`request_id` goes along as Loki structured metadata, so one request is followed across Caddy and the layers without parsing the line.

## Retention

| Class | Hot (searchable) | Cold | Note |
|---|---|---|---|
| `app` | 90 days, Grafana | none | the Best Practice's 90 days for application and OS logs |
| `security` | 180 days, Grafana | MDR keeps 365 days | 180 is the STACKIT Logs maximum; CloudWatch keeps 365 |
| Transaction tables | `log-retention-days` (30) on the host | none | not shipped; covered by the backup of spec 006, Req 12 (planned) |

## Sources

| Source | `component` | `log_class` | Selector | Status |
|---|---|---|---|---|
| sluis operational lines | `sluis` | `app` | the sluis units' journal | planned |
| sluis security events | `sluis` | `security` | the same, `class=security` | planned |
| Caddy, all lines | `caddy` | `app` | `_SYSTEMD_UNIT=caddy.service` | planned |
| Caddy access lines | `caddy` | `security` (a copy) | the same | planned |
| systemd, kernel, apt, cron, podman | `host`, `podman` | `app` | the rest of the journal, `PRIORITY<=6` | planned |
| sudo, PAM, user and group changes | `host` | `security` | auth and authpriv facilities | planned |
| auditd | `host` | `security` | `/var/log/audit/audit.log` | planned |
| Transaction tables | | not shipped | | decided |
| Laptop `sluis-bar` text log | | not shipped | launchd file | decided |

"Planned" means the source is decided and the shipper that reads it is not in the repository yet.

## Shipping

One collector (Fluent Bit or the like) on each host reads the journal and
routes by `log_class`: `app` to the Grafana store, `security` to MDR as well.
Each store is one per class and per cloud. The collector reads text lines only;
it never reads the log tables, which stay the record on the host.

## MDR scope

The `security` class above is the candidate scope for MDR. It has not yet been
checked line by line against MDR's Linux list, and the trust domain (a separate
project or account from the deployment's) is not yet in place. Until both are
done, the class is an accepted risk for the test environment, as FRANK records
it; the decision for production is open.
