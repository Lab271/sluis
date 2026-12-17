---
domain: observability-storage-transport
version: 0.1.0
status: draft
date: 2026-11-29
---

# 006: Observability, storage and transport

This spec covers what the other specs rest on: how sluis records what it does, where it keeps bytes and records, and how the bytes move. Logs are operational lines on stdout and stderr (ADR-0018) plus db-core log tables (ADR-0023, replacing the JSON-lines files of ADR-0018). The statistics page is read-only and bound to loopback (ADR-0022). Blobs live in a quarantine bucket and a released bucket (ADR-0021, ADR-0012), described by signed CycloneDX sidecars. Snapshots carry the withdrawn set to downstreams (ADR-0013). The HTTP and TLS code is in-tree (ADR-0001, ADR-0007), and so are the small parsers it needs. Two ADRs describe things not built yet: the derived query index (ADR-0019) and issuing certificates in code (ADR-0020); they are marked `(planned)`. Parsing of `server.toml` keys belongs to spec 004 (policy and configuration), not to this spec. Each requirement links its code in `**Implementation:**` and each scenario its tests in `**Tests:**` (ADR-0024, `make assurance`).

### Requirement 1: Operational log lines and the request id [MUST]

Every layer SHALL write operational events as logfmt, one line per event: `ts=<RFC 3339 time> level=<info|warn|error> layer=<1|2|3|server> event=<name>`, then `req=<id>` when a request is in scope, then `key=value` fields. A value that is empty or holds whitespace, a quote, `=` or a control character SHALL be quoted, and a newline in a value SHALL be escaped so that a value cannot forge a second line. `info` and `warn` go to stdout, `error` to stderr, and a failed write SHALL be ignored. Layer 3 SHALL mint a request id of 16 hex characters and send it in the `Sluis-Request-Id` header; layers 2 and 1 SHALL adopt a received id only when it is 1 to 64 characters of letters, digits, `-` or `_`, and mint their own otherwise. The id is scoped to the thread serving the request.

**Implementation:** `crates/sluis-core/src/oplog.rs::format_line`, `crates/sluis-core/src/oplog.rs::emit`, `crates/sluis-core/src/oplog.rs::new_request_id`, `crates/sluis-core/src/oplog.rs::valid_id`, `crates/sluis-core/src/oplog.rs::scoped`

#### Scenario: a line is complete and cannot be forged

- GIVEN an event with a request in scope, and a field whose value contains a newline
- WHEN the line is formatted
- THEN it holds the time, level, layer, event, request id and fields on one line, and the newline is escaped

**Tests:** `tests/unit/oplog.rs::a_line_has_time_level_layer_event_id_and_fields`, `tests/unit/oplog.rs::a_line_without_a_request_has_no_id_and_an_empty_value_is_quoted`, `tests/unit/oplog.rs::a_newline_in_a_value_cannot_forge_a_second_line`

#### Scenario: one id runs through all three layers

- GIVEN `sluis dev` with a request that passes layer 3, layer 2 and layer 1
- WHEN the logs of the three layers are read
- THEN the same request id is on the lines of every layer, and a foreign id is kept only when it is safe

**Tests:** `tests/integration/dev.rs::one_request_id_runs_through_all_three_layers`, `tests/unit/oplog.rs::ids_are_fresh_and_a_foreign_one_is_kept_only_when_safe`, `tests/unit/oplog.rs::the_id_is_scoped_to_the_closure`

### Requirement 2: Log tables [MUST]

Each log (`decisions`, `downloads` on the gate, `upstream` and `served` on layers 1 and 3) SHALL be a db-core tiered column table with the columns `at` (nanoseconds, the sort key), `event`, `request_id`, `purl` and `fields` (the whole event as JSON), stored as Zstd Parquet with a write-ahead log, under the user's state directory in `log/`, user-only. The `decisions` and `downloads` logs SHALL be durable on every append; `upstream` and `served` SHALL sync in batches of one second. One process holds a table; a second process SHALL append to `<name>.spool` and the holder SHALL drain it on its next maintenance, so nothing is lost to the lock and an interrupted drain is finished by the next one. Maintenance SHALL run every minute, compact hourly, and drop days older than `log-retention-days` (30 by default). A table MAY keep its files in an object store given as `log-store`; its write-ahead log stays local. A failure to log SHALL be reported as an operational event (`log_maintenance_failed`, `log_sync_failed`) and SHALL never fail a request. The gate SHALL log each artifact download (status 200) in `downloads` with who got it, by identity (ADR-0036): `identity-kind` and, for a machine, the client certificate's SHA-256 fingerprint, its CA's fingerprint and its enrolment ID; for a signed-in human the Okta `sub` and a session ID; else anonymous. No row of any table SHALL hold a client address; `name` and `cert-serial` are for display only. The enrolment ID SHALL stay the same across renewals and be new when a revoked name enrols again, the old record kept. Rows written before this rule SHALL NOT be rewritten.

**Implementation:** `crates/sluis-core/src/logs.rs::open_in`, `crates/sluis-core/src/logs.rs::open_clocked`, `crates/sluis-core/src/logs.rs::append_at`, `crates/sluis-core/src/logs.rs::maintain`, `crates/sluis-core/src/logs.rs::spawn_maintenance`, `crates/sluis-core/src/logs.rs::drain_spool`, `crates/sluis-core/src/logs.rs::read`, `crates/sluis-core/src/logs.rs::sub_location`, `crates/sluis-core/src/servedlog.rs::record_download`, `crates/sluis-core/src/identity.rs::fields`, `crates/sluis-core/src/http/tls.rs::client_cert`, `crates/sluis-core/src/enroll.rs::enrolment_of`, `crates/sluis-core/src/enroll.rs::claim`, `crates/sluis-core/src/objstore.rs::open`, `src/cli/layers.rs::open_log`

#### Scenario: concurrent writers lose nothing

- GIVEN several threads appending to one table
- WHEN the table is read back
- THEN every event is there whole, and an event comes back as it was logged with its columns queryable

**Tests:** `tests/unit/logs.rs::concurrent_writers_lose_and_garble_nothing`, `tests/unit/logs.rs::an_event_comes_back_exactly_as_logged_and_its_columns_are_queryable`, `tests/unit/logs.rs::a_reopened_table_keeps_what_was_logged_and_another_process_reads_it`

#### Scenario: a second writer spools and the holder drains

- GIVEN a process holds a table and a second one appends to it
- WHEN the holder runs its maintenance
- THEN the spooled events are in the table exactly once, even with a drain cut short or writers racing the drain

**Tests:** `tests/unit/logs.rs::a_second_writer_spools_and_the_holder_drains_it_once`, `tests/unit/logs.rs::a_drain_cut_short_is_finished_by_the_next_one`, `tests/unit/logs.rs::many_spooling_writers_lose_nothing_to_a_concurrent_drain`

#### Scenario: maintenance applies retention and the store location

- GIVEN a table with events older than its retention, and another table whose files live in a store location
- WHEN maintenance runs
- THEN Parquet is written and the old days are dropped, and the store location holds the files while the write-ahead log stays local

**Tests:** `tests/unit/logs.rs::maintenance_writes_parquet_and_drops_days_past_retention`, `tests/unit/logs.rs::a_table_in_a_store_keeps_its_files_there_and_its_wal_here`, `tests/unit/logs.rs::a_bad_store_location_is_an_error`, `tests/unit/logs.rs::the_log_directory_is_user_only`

#### Scenario: the gate names who downloaded

- GIVEN a proxy fetching artifacts from the gate
- WHEN the downloads are logged
- THEN each `downloads` event holds the purl, the certificate's and its CA's fingerprints, the name and the artifact's sluis SHA-256, and no table on either side holds the client's address

**Tests:** `tests/integration/record.rs::the_gate_logs_each_download_without_the_callers_address`, `tests/integration/mtls.rs::a_proxy_resolves_through_a_server_over_mtls`

#### Scenario: every kind of caller is named the same way

- GIVEN a machine, a human, a local user and an anonymous caller
- WHEN their identity is logged
- THEN each row has the same columns, the kind, and only the fields of its kind, and never a `peer` or `who`; a human's session is named by a hash, never the token

**Tests:** `tests/unit/request_identity.rs::every_kind_writes_the_same_columns_and_no_address`, `tests/unit/request_identity.rs::a_session_id_names_the_session_and_not_the_token`, `tests/unit/admin_screen.rs::a_signed_in_admin_adds_an_exclusion_and_it_is_recorded_with_who_and_the_hashes`

#### Scenario: a machine is named as its enrolment record holds it

- GIVEN an enrolled client presenting its certificate over mTLS
- WHEN a request is logged
- THEN it carries the certificate's fingerprint, its CA's fingerprint and the enrolment ID, the same values the enrolment record holds; a certificate not on record has no enrolment

**Tests:** `tests/unit/request_identity.rs::a_machine_is_named_by_fingerprint_issuer_and_enrolment_as_its_record_holds`, `tests/unit/request_identity.rs::a_certificate_not_on_record_is_a_machine_without_an_enrolment`

#### Scenario: a serial reused under another CA is another certificate

- GIVEN two CAs of the same name issuing certificates of the same name and key
- WHEN the certificates are named
- THEN their fingerprints differ, each is tied to the CA whose key signed it, and a record holding a serial from one CA does not take the other's

**Tests:** `tests/unit/request_identity.rs::a_serial_reused_under_another_ca_is_another_certificate`

#### Scenario: an enrolment outlives its renewals and is retired on re-enrolment

- GIVEN a client renewing several times, then revoked and enrolled again, and a record from before the enrolment ID
- WHEN its enrolment is read
- THEN renewals keep the ID, re-enrolment makes a new one and keeps the old record retired, and the old record gets a stable derived ID matched by serial

**Tests:** `tests/unit/request_identity.rs::renewal_keeps_the_enrolment_and_enrolling_again_retires_it`, `tests/unit/request_identity.rs::a_record_from_before_the_enrolment_id_gets_a_stable_one`

### Requirement 3: Statistics page [MUST]

The server and `sluis dev` SHALL serve a read-only statistics page on a loopback address (`--web`; 127.0.0.1:7274 for the server and 127.0.0.1:7275 for `sluis dev`) and SHALL refuse any other address. The page takes no token and no login: it answers `GET` and `HEAD` for `/` (HTML) and `/stats.json`, answers `405` with `Allow: GET, HEAD` to other methods and `404` to other paths, and shows counts only: packages by state and ecosystem (each package once, under its worst state), the advisories, the snapshot time and policy digest, the registries cut, and, over the last 24 hours, the artifacts served and the refusals. Every response SHALL carry a content security policy that allows only the page's own stylesheet, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. The figures SHALL be read again at most every 30 seconds. A figure the mode cannot know SHALL be left out rather than shown as zero. The page is not for remote use; a deployment that wants it remote puts a reverse proxy in front of it.

**Implementation:** `crates/sluis-core/src/web.rs::handle`, `crates/sluis-core/src/web.rs::collect`, `crates/sluis-core/src/web.rs::count_events`, `crates/sluis-core/src/web.rs::to_html`, `crates/sluis-core/src/web.rs::to_json`, `src/cli/layers.rs::parse_web`, `src/cli/layers.rs::spawn_web`

#### Scenario: the server serves its numbers read-only

- GIVEN a running server
- WHEN a client requests the page and its JSON, and then tries another method
- THEN both are served with the security headers, and the other method is refused

**Tests:** `tests/integration/web.rs::the_server_serves_its_numbers_read_only`, `tests/integration/web.rs::dev_serves_the_page_without_a_token`

#### Scenario: a non-loopback address is refused

- GIVEN `--web 0.0.0.0:7274`
- WHEN the command starts
- THEN it fails and names loopback

**Tests:** `tests/integration/web.rs::a_non_loopback_web_address_is_refused`

#### Scenario: counts cover the last day only

- GIVEN served and refusal events inside and outside the last 24 hours
- WHEN the figures are collected
- THEN only the recent events are counted, and a figure the mode lacks is left out

**Tests:** `crates/sluis-core/src/web.rs::counts_served_and_refusals`, `crates/sluis-core/src/web.rs::window_keeps_only_the_last_day`, `crates/sluis-core/src/web.rs::a_figure_the_mode_lacks_is_left_out`

### Requirement 4: Blob storage in two buckets [MUST]

Bytes SHALL be stored by their SHA-256 digest, in a local directory or an S3 bucket reached through `objstore` (`blob-store` is the quarantine, `released-blob-store` the released bucket; with only `blob-store` or neither, one store holds both). In a bucket the key SHALL be `<registry>/sha256/<aa>/<digest>`. `objstore` SHALL speak S3 over sluis's own TLS client, refuse plain `http://` except to localhost, 127.0.0.1 and ::1, and `sluis server check` SHALL probe each store by listing, writing and deleting a marker object. Every read SHALL re-hash the bytes against the digest and delete a blob that does not match. A release SHALL go in this order: copy the blob to the released bucket, read it back and re-hash it (deleting the copy on mismatch), write the signed sidecar (the commit point), and then delete the quarantine copy. The server SHALL recover at start: a quarantine copy whose record is released is deleted, and a released-bucket object that no record claims is swept. A crash at any step SHALL leave the artifact either still quarantined and releasable by retry, or released. Layer 3's local cache SHALL be content-addressed in the same way: it re-hashes on read, writes through a temporary file and a rename, keeps files user-only, and never serves a half-written entry. The two buckets are meant to be written with different credentials (ADR-0021), but today both are opened with the same environment credentials and `Mirror::blob` can read the quarantine; the split is not enforced by the code (planned).

**Implementation:** `crates/sluis-core/src/objstore.rs::open`, `crates/sluis-core/src/objstore.rs::refuse_plaintext`, `crates/sluis-core/src/objstore.rs::probe`, `crates/sluis-core/src/mirror.rs::with_released`, `crates/sluis-core/src/mirror.rs::blob`, `crates/sluis-core/src/mirror.rs::get`, `crates/sluis-core/src/mirror.rs::copy_to_released`, `crates/sluis-core/src/mirror.rs::drop_quarantined`, `crates/sluis-core/src/mirror.rs::sweep_released`, `crates/sluis-core/src/book.rs::recover`, `crates/sluis-core/src/store.rs::put`, `crates/sluis-core/src/store.rs::get`, `src/cli/layers.rs::open_book`

#### Scenario: a blob is stored under its digest and an altered one is refused

- GIVEN a blob stored in a bucket
- WHEN the object is altered in the bucket and read
- THEN the read is refused and the object is removed

**Tests:** `tests/unit/s3_blobs.rs::a_blob_goes_to_the_bucket_under_its_digest_and_reads_back`, `tests/unit/s3_blobs.rs::an_object_altered_in_the_bucket_is_refused_and_removed`, `tests/unit/s3_blobs.rs::discard_removes_the_object`

#### Scenario: a release moves the blob and survives a crash at each step

- GIVEN a quarantined artifact and two buckets
- WHEN it is released, with a crash after the copy, after the sidecar or after the delete
- THEN a crash before the sidecar leaves it quarantined and a retry releases it, a crash after the sidecar leaves a quarantine copy that recovery deletes, and a crash after the delete is a finished release

**Tests:** `tests/unit/s3_blobs.rs::a_release_moves_the_blob_to_the_released_bucket`, `tests/unit/s3_blobs.rs::a_crash_after_the_copy_or_the_rehash_leaves_it_quarantined_and_the_retry_releases`, `tests/unit/s3_blobs.rs::a_crash_after_the_sidecar_leaves_a_quarantine_copy_that_recovery_deletes`, `tests/unit/s3_blobs.rs::a_crash_after_the_delete_is_a_finished_release`

#### Scenario: a tampered quarantine copy is never released

- GIVEN a quarantine copy that no longer matches its digest
- WHEN a release is attempted
- THEN it is refused

**Tests:** `tests/unit/s3_blobs.rs::a_release_from_a_tampered_quarantine_copy_is_refused`

#### Scenario: plain HTTP is for loopback only and the check probes the store

- GIVEN a store location given as an `http://` endpoint
- WHEN it is opened or probed
- THEN a non-loopback host is refused, and a probe lists, writes and cleans up

**Tests:** `tests/unit/s3_blobs.rs::plain_http_is_for_loopback_only`, `tests/unit/s3_blobs.rs::probe_lists_writes_and_cleans_up`, `tests/unit/identity.rs::the_log_store_speaks_s3_over_sluis_tls`

#### Scenario: the local cache verifies what it serves

- GIVEN layer 3's store holding an artifact
- WHEN a write is cut short, or the stored bytes are altered
- THEN nothing half-written is servable, and a read of altered bytes finds nothing

**Tests:** `tests/unit/store.rs::a_stored_artifact_reads_back_verified`, `tests/unit/store.rs::verified_bytes_are_stored_only_under_the_hash_they_match`, `tests/unit/store.rs::a_crash_mid_write_leaves_nothing_servable`, `tests/unit/store.rs::files_and_directories_are_user_only`

### Requirement 5: Signed sidecars and the book [MUST]

The state of every artifact SHALL be a CycloneDX 1.6 document (the sidecar) with sluis properties under the `sluis:` namespace, signed with the server's Ed25519 key over the document without its signature, and written next to the blob at `store/sha256/<aa>/<digest>.cdx.json`; a refused artifact's record is `store/quarantine/<sha256 of its url>.cdx.json`. The serial number SHALL stay the same across revisions. The server key (`server.key`, PKCS#8, and `server.pub`) SHALL be created once and kept user-only. The book is the in-memory index built from the sidecars at start; it is not a separate store of truth. Sidecars SHALL be written by write-to-temporary, fsync, rename and fsync of the directory, so a crash leaves the old whole sidecar. A sidecar that is unsigned, badly signed or malformed SHALL be an `integrity-incident`, SHALL keep its artifact held, and SHALL never be served. Two sidecars for one artifact keep the later revision. Changes to one artifact take turns, a release SHALL never overwrite a recall or block that landed meanwhile, a block SHALL be lifted only through the exception path, and a release by hand SHALL need the kept bytes. Every state change SHALL append a `state` event (purl, from, to, reason, revision, sluis-sha256) to `decisions`; incidents and policy reloads are logged there too. Another process SHALL notice a change through the `store/changed` marker. Key rotation is not built.

**Implementation:** `crates/sluis-core/src/record.rs::to_signed_json`, `crates/sluis-core/src/record.rs::from_signed_json`, `crates/sluis-core/src/keys.rs::load_or_create`, `crates/sluis-core/src/keys.rs::sign`, `crates/sluis-core/src/keys.rs::verify`, `crates/sluis-core/src/book.rs::write_as`, `crates/sluis-core/src/book.rs::log_change`, `crates/sluis-core/src/book.rs::note_incident`, `crates/sluis-core/src/book.rs::notice_outside_changes`, `crates/sluis-core/src/book.rs::refresh`, `crates/sluis-core/src/fsutil.rs::write_atomic`

#### Scenario: a released artifact has a signed sidecar next to its blob

- GIVEN a released artifact
- WHEN its sidecar is read
- THEN it reads back identical, is CycloneDX with sluis properties, and any change to it breaks its signature

**Tests:** `tests/unit/book.rs::a_released_artifact_has_a_signed_sidecar_next_to_its_blob`, `tests/unit/record.rs::a_signed_record_reads_back_identical`, `tests/unit/record.rs::the_document_is_cyclonedx_with_sluis_properties`, `tests/unit/record.rs::any_change_to_a_signed_record_breaks_its_signature`, `tests/unit/record.rs::the_server_key_is_created_once_and_kept_user_only`

#### Scenario: a state change is signed anew and logged

- GIVEN a released artifact
- WHEN its state changes
- THEN the sidecar is rewritten with a new revision and signature, and a `state` event is logged

**Tests:** `tests/unit/book.rs::a_state_change_rewrites_the_sidecar_with_a_new_signature_and_logs_it`, `tests/integration/record.rs::a_state_change_rewrites_the_sidecar_and_logs_it`, `tests/integration/record.rs::sidecar_for_every_stored_artifact`

#### Scenario: a tampered sidecar is an incident and the artifact stays held

- GIVEN a sidecar that was altered or is unsigned
- WHEN the server starts
- THEN an incident is recorded, the artifact stays held and is not served

**Tests:** `tests/unit/book.rs::a_tampered_sidecar_is_an_incident_and_its_artifact_stays_held`, `tests/unit/book.rs::an_unsigned_or_junk_sidecar_is_an_incident_too`, `tests/integration/record.rs::a_tampered_sidecar_is_not_served`, `tests/integration/record.rs::an_unsigned_sidecar_at_startup_is_an_incident_and_the_artifact_stays_held`

#### Scenario: a restart rebuilds the same index, and a crash leaves a whole sidecar

- GIVEN a server with released artifacts
- WHEN it restarts, or its writer is killed mid-write
- THEN the same released set and ETags are rebuilt, and the sidecar is whole

**Tests:** `tests/integration/record.rs::a_restart_rebuilds_the_same_released_set_and_etags`, `tests/unit/book.rs::a_write_that_didnt_finish_leaves_the_old_sidecar_and_is_cleaned_up`, `tests/unit/crash.rs::killing_the_writer_mid_write_leaves_a_whole_sidecar`

#### Scenario: a release never overwrites a recall

- GIVEN a release racing a recall of the same artifact
- WHEN both are written
- THEN the recall stands, and a block lifts only through the exception path

**Tests:** `tests/unit/book.rs::a_release_never_overwrites_a_recall_that_landed_meanwhile`, `tests/unit/book.rs::concurrent_changes_to_one_artifact_take_turns`, `tests/unit/book.rs::a_block_is_permanent_except_through_the_exception_path`

### Requirement 6: Signed snapshots [MUST]

The gate SHALL publish a snapshot at `/-/sluis/snapshot` (and its public key at `/-/sluis/key`): format 1, signed with the server key, holding a sequence number, the issue time, the digest of the policy in force (`sha256:<hex>`) and the withdrawn set (recalled and blocked artifacts, with purl, sha256, state, reason and since, sorted by purl). It does not hold the facts or the full release state. The sequence SHALL change only when the withdrawn set or the policy digest changes. The ETag SHALL be `"sluis-snapshot-<sequence>"` and a matching `If-None-Match` SHALL get `304`. A follower SHALL trust the key on first use and refuse a different one, refuse a snapshot with an invalid signature, refuse an older sequence than it holds, and, when the snapshot is older than 600 seconds by default, serve only what it has cached and checked. A follower SHALL delete a withdrawn artifact from its store and take a released one again.

**Implementation:** `crates/sluis-core/src/snapshot.rs::policy_digest`, `crates/sluis-core/src/snapshot.rs::to_signed_json`, `crates/sluis-core/src/snapshot.rs::from_signed_json`, `crates/sluis-core/src/snapshot.rs::current`, `crates/sluis-core/src/snapshot.rs::pin`, `crates/sluis-core/src/snapshot.rs::accept`, `crates/sluis-core/src/snapshot.rs::stale`, `crates/sluis-core/src/gate.rs::snapshot`

#### Scenario: a follower takes newer, refuses older and forged ones

- GIVEN a follower with a snapshot and a pinned key
- WHEN it is offered a forged snapshot, an older one, or one signed with another key
- THEN each is refused and the follower keeps what it holds

**Tests:** `tests/unit/snapshot.rs::a_signed_snapshot_reads_back_and_a_forged_one_does_not`, `tests/unit/snapshot.rs::a_follower_takes_newer_refuses_older_and_pins_the_key`, `tests/integration/snapshot.rs::bad_signature_rejected`, `tests/integration/snapshot.rs::rollback_rejected`, `tests/integration/snapshot.rs::a_pinned_key_is_not_replaced`

#### Scenario: an unchanged snapshot is 304 and a new sequence needs a change

- GIVEN a gate that has issued a snapshot
- WHEN the snapshot is requested again with its ETag, or the withdrawn set changes
- THEN the first is `304`, and only a change issues a new sequence

**Tests:** `tests/integration/snapshot.rs::unchanged_is_304`, `tests/unit/snapshot.rs::a_new_sequence_only_when_what_it_holds_changes`

#### Scenario: a stale snapshot fails closed

- GIVEN a follower that cannot reach the gate
- WHEN the snapshot is older than the maximum age
- THEN only cached artifacts are served, and they are checked again on reconnect

**Tests:** `tests/unit/snapshot.rs::a_follower_goes_stale_after_the_maximum_age`, `tests/integration/snapshot.rs::stale_fails_closed`, `tests/integration/snapshot.rs::what_was_served_offline_is_checked_again_on_reconnect`

#### Scenario: a recall reaches a proxy that has the artifact

- GIVEN a proxy with an artifact cached
- WHEN the artifact is recalled and later released
- THEN the proxy deletes its bytes, and takes the artifact again after the release

**Tests:** `tests/integration/snapshot.rs::a_recall_deletes_the_proxys_bytes_and_a_release_brings_them_back`, `tests/unit/snapshot.rs::a_withdrawn_artifact_is_deleted_from_the_proxys_store`, `tests/unit/snapshot.rs::a_blocked_artifact_is_deleted_too`

### Requirement 7: HTTP limits, smuggling and timeouts [MUST]

The in-tree HTTP/1.1 server and client SHALL bound everything they read. On the data plane a request head SHALL be at most 16 KiB with at most 100 headers, a body at most 256 MiB, with 5 seconds to connect, 10 seconds per read or write, 120 seconds in total and 256 connections; the control plane SHALL take bodies up to 16 MiB with 5 and 30 seconds and 8 connections. Only HTTP/1.0 and 1.1 SHALL be accepted. A request or response with both `Content-Length` and `Transfer-Encoding`, or with differing `Content-Length` values, SHALL be refused as smuggling. A head that is too large or has too many headers SHALL get `431`, any other malformed head `400`; a body with no length on a write SHALL get `411`, one over the limit `413`, and a request body in chunked encoding `501`. A chunked response body SHALL be decoded with a size line and trailer line of at most 2 KiB, at most 100 trailers, and the body bounded by the limit; a bad size, a short chunk or a missing CRLF SHALL be an error. A peer that sends its bytes slowly SHALL be cut off at the overall deadline, and an unanswerable connection over the limit SHALL be answered `503` (or closed on TLS listeners). A server answers `Connection: close` with a `Content-Length` always. Each layer in front of another SHALL wait five seconds longer than the one behind it, so a stalled registry's refusal from layer 1 reaches the client.

**Implementation:** `crates/sluis-core/src/http/limits.rs::standard`, `crates/sluis-core/src/http/limits.rs::control`, `crates/sluis-core/src/http/limits.rs::in_front`, `crates/sluis-core/src/http/request.rs::parse_request_head`, `crates/sluis-core/src/http/request.rs::read_request_head`, `crates/sluis-core/src/http/request.rs::read_request_body`, `crates/sluis-core/src/http/response.rs::read_response`, `crates/sluis-core/src/http/response.rs::read_response_reusable`, `crates/sluis-core/src/http/response.rs::write_response`, `crates/sluis-core/src/http/chunked.rs::decode_chunked`, `crates/sluis-core/src/http/server.rs::serve`, `crates/sluis-core/src/http/server.rs::linger`

#### Scenario: malformed and oversized heads are refused

- GIVEN a request head that is malformed, has too many headers or is over the limit
- WHEN the server reads it
- THEN a malformed head gets `400` and an oversized one `431`

**Tests:** `tests/unit/http.rs::rejects_malformed_request_heads`, `tests/unit/http.rs::limits_the_number_of_headers`, `tests/unit/http.rs::request_head_reading_is_bounded`, `tests/unit/http.rs::server_refuses_malformed_and_oversized_heads`

#### Scenario: smuggling is refused on both sides

- GIVEN a request or response with `Content-Length` and `Transfer-Encoding`, or two different lengths
- WHEN it is parsed
- THEN it is refused, while a repeated equal length is accepted

**Tests:** `tests/unit/http.rs::rejects_response_smuggling`

#### Scenario: chunked bodies are decoded within limits

- GIVEN chunked bodies that are whole, truncated, oversized or framed badly
- WHEN they are decoded
- THEN the whole one decodes and each of the others is an error

**Tests:** `tests/unit/http.rs::decodes_chunked_bodies`, `tests/unit/http.rs::rejects_bad_and_oversized_chunks`, `tests/unit/http.rs::rejects_an_overlong_chunk_size_line_and_too_many_trailers`, `tests/unit/http.rs::chunked_decoding_rejects_truncated_and_oversized_framing`, `tests/unit/http.rs::response_bodies_are_bounded`

#### Scenario: timeouts and the layer margin

- GIVEN an upstream that stalls, or a peer that trickles bytes
- WHEN the request is made
- THEN it fails within the timeouts with an explaining refusal, and each layer in front waits longer than the one behind it

**Tests:** `tests/unit/http.rs::a_stalled_upstream_fails_within_the_timeout`, `tests/unit/http.rs::a_peer_that_trickles_bytes_hits_the_overall_deadline`, `tests/unit/http.rs::each_layer_in_front_waits_longer_than_the_one_behind`, `tests/integration/adversarial.rs::a_stalled_upstream_fails_within_the_timeouts_with_an_explaining_refusal`

#### Scenario: a flood does not starve the control plane

- GIVEN a flood of connections to the data plane
- WHEN a control call is made
- THEN the control plane still answers, and an oversized control body gets `413`

**Tests:** `tests/integration/listeners.rs::flood_does_not_starve`, `tests/integration/listeners.rs::data_plane_flood_does_not_starve_control`, `tests/integration/listeners.rs::control_plane_takes_machine_calls_only`

### Requirement 8: TLS with client certificates [MUST]

The server's TLS listener SHALL require a client certificate signed by the configured client CA, and SHALL load a certificate revocation list, so that revocation is never off; `TlsServer::load` SHALL fail when a file is missing or unusable, and the server SHALL not start (and `sluis server check` SHALL fail naming the file). A server that is not on loopback SHALL need TLS. A client SHALL be named by its certificate (ADR-0036): the SHA-256 fingerprint of its DER, the fingerprint of the CA certificate whose subject is its issuer and whose key verifies its signature, its enrolment, and for display its subject common name, read by a minimal DER reader that trusts nothing else; without a certificate it is anonymous, never its address. The four files SHALL be checked for change (modification time and size) and a changed set that loads SHALL take effect without a restart; a set that does not load SHALL leave the configuration in force, be reported as `tls-change-refused`, and be reported again each minute until the files change. A successful reload SHALL be reported as `tls-reloaded`. A refused handshake SHALL be reported as `tls-refused`, a security event, with its reason (no certificate, revoked, unknown CA, expired, timeout, closed during the handshake), the peer address, and the presented certificate's fingerprints and enrolment when there was one, once per peer address per minute with a count of the reports left out, tracking at most 4096 peers. The whole handshake SHALL be bounded by a deadline. Certificates, CA and CRL are made by hand today (`docs/mtls.md`); issuing them in code is a separate requirement.

**Implementation:** `crates/sluis-core/src/http/tls.rs::load`, `crates/sluis-core/src/http/tls.rs::refresh`, `crates/sluis-core/src/http/tls.rs::refused`, `crates/sluis-core/src/http/tls.rs::accept`, `crates/sluis-core/src/http/tls.rs::why_refused`, `crates/sluis-core/src/http/tls.rs::subject_common_name`, `crates/sluis-core/src/http/server.rs::serve_tls`, `src/cli/layers.rs::note_tls`, `src/cli/layers.rs::serve_server_listener`

#### Scenario: a client of the CA is answered, others are refused

- GIVEN a server with a CA and a CRL
- WHEN clients connect with a good certificate, no certificate, a revoked one or one from another CA
- THEN only the good one is answered, and a request carries its certificate's name, never its address

**Tests:** `tests/unit/identity.rs::a_client_of_the_ca_is_answered`, `tests/unit/identity.rs::a_request_carries_its_certificate_name_never_its_address`, `tests/unit/control.rs::peers_are_named_by_certificate_never_by_address`, `tests/unit/identity.rs::no_client_cert_refused`, `tests/unit/identity.rs::a_revoked_certificate_is_refused`, `tests/unit/identity.rs::a_certificate_from_another_ca_is_refused`, `tests/integration/mtls.rs::a_revoked_proxy_gets_nothing`

#### Scenario: the common name is read from DER and nothing else is trusted

- GIVEN certificates and junk bytes
- WHEN the subject is read
- THEN the common name is returned for a well-formed certificate, and nothing for the rest

**Tests:** `tests/unit/identity.rs::the_common_name_is_read_from_der_and_nothing_else_is_trusted`

#### Scenario: a new CRL takes effect and a broken one is reported until fixed

- GIVEN a running server
- WHEN the CRL changes to a good file, or to one that does not load
- THEN the good one takes effect without a restart, and the broken one leaves the old in force and is reported again until it is fixed

**Tests:** `tests/unit/identity.rs::a_new_crl_takes_effect_without_a_restart`, `tests/unit/identity.rs::a_refused_crl_is_reported_again_until_it_is_fixed`

#### Scenario: refusals are reported with a reason, once per interval

- GIVEN a peer whose handshake is refused, or a flood of refusals from one peer
- WHEN the refusals are reported
- THEN the reason is named, and one peer is reported once per interval, and a trickled handshake is cut off in time

**Tests:** `tests/unit/identity.rs::a_refused_handshake_is_reported_with_its_reason`, `tests/unit/identity.rs::a_flood_of_refusals_from_one_peer_is_reported_once_per_interval`, `tests/unit/identity.rs::a_trickled_handshake_is_cut_off_in_time`

#### Scenario: a revoked certificate is reported by fingerprint and the record keeps the revocation

- GIVEN an enrolled client that was revoked
- WHEN it connects
- THEN the handshake is refused and reported with `reason=revoked`, the certificate's and its CA's fingerprints, its enrolment and the peer address on the security stream, and the client's record holds when it was revoked

**Tests:** `tests/unit/request_identity.rs::a_revoked_certificate_is_logged_with_its_fingerprint_and_the_record_keeps_the_revocation`, `tests/integration/mtls.rs::a_revoked_proxy_gets_nothing`

#### Scenario: a broken configuration stops the server

- GIVEN a TLS configuration whose CRL is missing
- WHEN the server starts or is checked
- THEN it fails naming the file, and a server off loopback without TLS is refused

**Tests:** `tests/integration/mtls.rs::a_broken_tls_configuration_stops_the_server_and_fails_the_check`, `tests/unit/identity.rs::a_server_without_its_files_does_not_start`, `tests/integration/mtls.rs::off_loopback_needs_mtls`

### Requirement 9: In-tree parsers and helpers [MUST]

The small parsers sluis needs SHALL be in-tree, never panic on hostile input and return an error instead (ADR-0001). `json` SHALL parse a document to a value, refuse invalid UTF-8, trailing data and nesting deeper than 64, and write compact deterministic JSON in which numbers JSON cannot write become `null`. `toml` SHALL read only the subset sluis's own files use (top-level keys, `[[name]]` and `[name]` tables, strings, integers and dates) and report any other input with its line. `inflate` SHALL decode DEFLATE and gzip into at most the size asked for, so a bomb is an error, and gzip SHALL check its trailer. `zip` SHALL read the central directory (zip64 included) and stored or deflated entries, check each against its CRC-32 and declared size, and refuse an entry over 64 MiB. `time` SHALL parse and format RFC 3339 timestamps. `fsutil` SHALL write files atomically and user-only. `clock` is the only source of the time of day.

**Implementation:** `crates/sluis-core/src/json.rs::parse`, `crates/sluis-core/src/json.rs::quote`, `crates/sluis-core/src/toml.rs::read`, `crates/sluis-core/src/inflate.rs::inflate`, `crates/sluis-core/src/inflate.rs::gunzip`, `crates/sluis-core/src/inflate.rs::crc32`, `crates/sluis-core/src/zip.rs`, `crates/sluis-core/src/time.rs::parse_rfc3339`, `crates/sluis-core/src/time.rs::format_rfc3339`, `crates/sluis-core/src/fsutil.rs::write_atomic`, `crates/sluis-core/src/fsutil.rs::create_private_dir`, `crates/sluis-core/src/clock.rs::now_unix`

#### Scenario: hostile JSON is an error

- GIVEN malformed JSON, invalid UTF-8 or deep nesting
- WHEN it is parsed
- THEN the matching error is returned and nothing panics

**Tests:** `tests/unit/json.rs::refuses_malformed_documents_with_the_matching_error`, `tests/unit/json.rs::refuses_bad_utf8_and_deep_nesting`, `tests/unit/json.rs::a_value_serializes_to_compact_deterministic_json`, `tests/unit/json.rs::numbers_that_json_cannot_write_become_null`

#### Scenario: a bomb and a hostile archive are errors

- GIVEN a gzip bomb, a corrupt DEFLATE stream, a hostile zip or an entry with a wrong CRC
- WHEN each is read with a size limit
- THEN each is an error and none is a crash

**Tests:** `tests/unit/inflate.rs::output_is_capped`, `tests/unit/inflate.rs::a_gzip_bomb_is_too_large_not_a_crash`, `tests/unit/inflate.rs::hostile_streams_are_errors_not_panics`, `tests/unit/zip.rs::hostile_archives_are_errors_not_panics`, `tests/unit/zip.rs::a_corrupted_entry_fails_its_crc`

#### Scenario: archives and times read as the registries write them

- GIVEN a deflated and a zip64 archive, and timestamps in the forms registries use
- WHEN they are read
- THEN the entries and the times come back right

**Tests:** `tests/unit/zip.rs::a_deflated_archive_lists_and_reads_its_entries`, `tests/unit/zip.rs::a_zip64_directory_is_read`, `tests/unit/time.rs::timestamps_as_registries_write_them`, `tests/unit/time.rs::seconds_format_as_rfc3339_and_parse_back`

### Requirement 10: Derived query index [SHOULD]

The server MAY keep a db-core row index over the sidecars, rebuilt from them and never a second source of truth, so that audit and review queries do not scan the sidecars (ADR-0019, Proposed). Today the book is an in-memory map built from the sidecars at start.

**Implementation:** (planned)

### Requirement 11: Certificates issued in code [SHOULD]

sluis SHALL issue and revoke client certificates, and write the CA's CRL, in-tree, without `openssl` (ADR-0020). Today the CA, the server certificate, client certificates and the CRL are made by hand following `docs/mtls.md`, and sluis only loads them.

**Implementation:** (planned)

### Requirement 12: Backup and restore [SHOULD]

sluis SHALL back up and restore its state (the sidecars, the keys, the log tables and the snapshots) with one command, with a restore that checks every sidecar's signature (spec 002, Requirement 19). Today an operator copies the state directory by hand; the logs are db-core tables, not JSON-lines files.

**Implementation:** (planned)

### Requirement 13: Log classes and shipping [MUST]

Each operational line SHALL belong to one class: `security` when it carries `class=security` (a sign-in, an admin change, an enrollment), `app` otherwise. The security class SHALL be the only one sent to MDR. Every host SHALL ship both classes from the journal to the Grafana store, one store per class and per cloud, with the labels `service_name=sluis`, `component`, `log_class`, `deployment_environment` and `cloud_provider`, and `request_id` as structured metadata. The shipped stores SHALL keep `app` for 90 days and `security` for 180 days hot, with MDR keeping `security` for a year. The log tables SHALL NOT be shipped (ADR-0023, ADR-0035). Today the class marker exists in code; the shipping, the labels and the MDR connection do not (planned).

**Implementation:** `crates/sluis-core/src/oplog.rs::emit_security` (planned: the collector and its labels)

#### Scenario: a security line is marked and kept apart from the app class

- GIVEN a sign-in and an operational `fetch` line on the same host
- WHEN the lines are read
- THEN the sign-in carries `class=security` and the fetch does not; the shipping of the two classes is planned

**Tests:** (planned)
