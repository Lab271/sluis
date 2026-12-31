//! The artifact record (E3-S6): the CycloneDX sidecar, its signature, and
//! what a tampered, unsigned or foreign document does.

use crate::tmp::TempDir;
use sluis_core::hash::Sha256;
use sluis_core::json::{self, Value};
use sluis_core::keys::ServerKey;
use sluis_core::model::NativeHash;
use sluis_core::record::{
    BY_POLICY, ReadError, Record, State, artifact_url, package_url, parse_package_url,
};
use sluis_core::registry::Registry;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

pub fn key(dir: &TempDir) -> ServerKey {
    ok(ServerKey::load_or_create(&dir.path().join("keys")))
}

pub fn sample() -> Record {
    Record {
        registry: Registry::Cargo,
        package: "cfg-if".to_string(),
        version: "1.0.0".to_string(),
        file: None,
        sluis_sha256: Some(Sha256::of(b"the crate")),
        native: NativeHash::Cargo(Sha256::of(b"the crate")),
        upstream_url: "https://static.crates.io/crates/cfg-if/cfg-if-1.0.0.crate".to_string(),
        first_seen: 1_700_000_000,
        published_at: Some(1_600_000_000),
        licence: Some("MIT OR Apache-2.0".to_string()),
        yanked: None,
        install_code: None,
        advisories: Vec::new(),
        informational: Default::default(),
        state: State::Released,
        reason: "integrity checked".to_string(),
        state_at: 1_700_000_100,
        revision: 1,
    }
}

#[test]
fn a_signed_record_reads_back_identical() {
    let dir = TempDir::new("record");
    let key = key(&dir);
    let record = sample();
    let text = record.to_signed_json(&key);
    assert_eq!(
        Record::from_signed_json(&text, key.public_hex()),
        Ok(record)
    );
}

#[test]
fn the_document_is_cyclonedx_with_sluis_properties() {
    let dir = TempDir::new("record-shape");
    let key = key(&dir);
    let text = sample().to_signed_json(&key);
    let doc = ok(json::parse(text.as_bytes()));
    assert_eq!(
        doc.get("bomFormat").and_then(Value::as_str),
        Some("CycloneDX")
    );
    assert_eq!(doc.get("specVersion").and_then(Value::as_str), Some("1.6"));
    let serial = doc
        .get("serialNumber")
        .and_then(Value::as_str)
        .unwrap_or("");
    let uuid = serial.strip_prefix("urn:uuid:").unwrap_or("");
    let parts: Vec<&str> = uuid.split('-').collect();
    assert_eq!(
        parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
        [8, 4, 4, 4, 12],
        "{serial}"
    );
    assert!(
        parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
    );
    assert!(parts.get(2).is_some_and(|p| p.starts_with('4')));
    assert!(
        parts
            .get(3)
            .is_some_and(|p| p.starts_with(['8', '9', 'a', 'b']))
    );
    let Some(Value::Array(components)) = doc.get("components") else {
        unreachable!("no components");
    };
    let Some(component) = components.first() else {
        unreachable!("no component");
    };
    assert_eq!(
        component.get("purl").and_then(Value::as_str),
        Some("pkg:cargo/cfg-if@1.0.0")
    );
    assert_eq!(
        component.get("type").and_then(Value::as_str),
        Some("library")
    );
    let names: Vec<&str> = match component.get("properties") {
        Some(Value::Array(p)) => p
            .iter()
            .filter_map(|p| p.get("name").and_then(Value::as_str))
            .collect(),
        _ => Vec::new(),
    };
    assert!(names.iter().all(|n| n.starts_with("sluis:")), "{names:?}");
    for wanted in [
        "sluis:state",
        "sluis:native-hash",
        "sluis:first-seen",
        "sluis:state-time",
        "sluis:revision",
    ] {
        assert!(names.contains(&wanted), "{wanted} in {names:?}");
    }
    let signature = doc.get("signature");
    assert_eq!(
        signature
            .and_then(|s| s.get("algorithm"))
            .and_then(Value::as_str),
        Some("Ed25519")
    );
    assert_eq!(
        signature
            .and_then(|s| s.get("keyId"))
            .and_then(Value::as_str),
        Some(key.key_id().as_str())
    );
}

#[test]
fn the_serial_number_is_stable_across_revisions() {
    let dir = TempDir::new("record-serial");
    let key = key(&dir);
    let first = sample().to_signed_json(&key);
    let second = Record {
        revision: 2,
        state: State::Recalled,
        ..sample()
    }
    .to_signed_json(&key);
    let serial = |text: &str| {
        let doc = ok(json::parse(text.as_bytes()));
        doc.get("serialNumber")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    assert_eq!(serial(&first), serial(&second));
    assert_ne!(first, second);
}

#[test]
fn any_change_to_a_signed_record_breaks_its_signature() {
    let dir = TempDir::new("record-tamper");
    let key = key(&dir);
    let text = sample().to_signed_json(&key);
    for (from, to) in [
        ("\"released\"", "\"recalled\""),
        ("integrity checked", "nothing to see"),
        ("cfg-if", "cfg-iff"),
        ("1.0.0", "1.0.1"),
    ] {
        let tampered = text.replacen(from, to, 1);
        assert_ne!(tampered, text, "{from}");
        assert_eq!(
            Record::from_signed_json(&tampered, key.public_hex()),
            Err(ReadError::BadSignature),
            "{from} -> {to}"
        );
    }
}

#[test]
fn unsigned_foreign_and_malformed_documents_are_not_trusted() {
    let dir = TempDir::new("record-foreign");
    let key = key(&dir);
    let text = sample().to_signed_json(&key);

    let unsigned = text
        .get(..text.rfind(",\"signature\"").unwrap_or(0))
        .unwrap_or("");
    assert_eq!(
        Record::from_signed_json(&format!("{unsigned}}}"), key.public_hex()),
        Err(ReadError::Unsigned)
    );

    let other = TempDir::new("record-other-key");
    let other_key = ServerKey::load_or_create(&other.path().join("keys")).ok();
    let other_key = other_key.unwrap_or_else(|| unreachable!("no key"));
    assert_ne!(other_key.public_hex(), key.public_hex());
    assert_eq!(
        Record::from_signed_json(&text, other_key.public_hex()),
        Err(ReadError::BadSignature)
    );

    assert!(matches!(
        Record::from_signed_json("not json", key.public_hex()),
        Err(ReadError::Unsigned | ReadError::Malformed(_))
    ));
    // Untrusted text can still name an artifact, to hold it.
    assert_eq!(Record::from_unverified_json(&text), Ok(sample()));
}

#[test]
fn a_record_without_bytes_or_facts_round_trips() {
    let dir = TempDir::new("record-bare");
    let key = key(&dir);
    let bare = Record {
        registry: Registry::Npm,
        package: "@scope/name".to_string(),
        version: "2.0.0".to_string(),
        sluis_sha256: None,
        native: NativeHash::Npm(sluis_core::hash::Sha512::of(b"x")),
        published_at: None,
        licence: None,
        yanked: None,
        install_code: None,
        advisories: Vec::new(),
        informational: Default::default(),
        state: State::Quarantined,
        ..sample()
    };
    let text = bare.to_signed_json(&key);
    assert!(text.contains("pkg:npm/%40scope/name@2.0.0"));
    assert_eq!(Record::from_signed_json(&text, key.public_hex()), Ok(bare));
    assert_eq!(
        package_url(Registry::Npm, "left-pad", "1.3.0"),
        "pkg:npm/left-pad@1.3.0"
    );
}

#[test]
fn the_server_key_is_created_once_and_kept_user_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("record-keyfile");
    let first = key(&dir);
    let second = key(&dir);
    assert_eq!(first.public_hex(), second.public_hex());
    let signature = first.sign(b"message");
    assert!(ServerKey::verify(
        second.public_hex(),
        b"message",
        &signature
    ));
    assert!(!ServerKey::verify(
        second.public_hex(),
        b"other",
        &signature
    ));
    assert!(!ServerKey::verify("zz", b"message", &signature));
    assert!(!ServerKey::verify(second.public_hex(), b"message", "abcd"));
    let mode = |name: &str| {
        ok(std::fs::metadata(dir.path().join("keys").join(name)))
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(mode("server.key"), 0o600);
    let public = ok(std::fs::read_to_string(dir.path().join("keys/server.pub")));
    assert_eq!(public.trim(), first.public_hex());
    assert!(
        !format!("{first:?}").contains(&first.sign(b"")),
        "Debug never shows key material"
    );
}

#[test]
fn advisories_are_cyclonedx_vulnerabilities_and_read_back() {
    let dir = TempDir::new("record-vulns");
    let key = key(&dir);
    let record = Record {
        advisories: vec![
            "GHSA-ms00-high0-0001".to_string(),
            "MAL-2026-0100".to_string(),
        ],
        ..sample()
    };
    let text = record.to_signed_json(&key);
    let doc = ok(json::parse(text.as_bytes()));
    let Some(Value::Array(vulns)) = doc.get("vulnerabilities") else {
        unreachable!("no vulnerabilities in {text}")
    };
    let ids: Vec<&str> = vulns
        .iter()
        .filter_map(|v| v.get("id").and_then(Value::as_str))
        .collect();
    assert_eq!(ids, ["GHSA-ms00-high0-0001", "MAL-2026-0100"]);
    let source = vulns
        .first()
        .and_then(|v| v.get("source"))
        .and_then(|s| s.get("name"))
        .and_then(Value::as_str);
    assert_eq!(source, Some("OSV"));
    assert_eq!(
        Record::from_signed_json(&text, key.public_hex()),
        Ok(record)
    );
    // None found: no empty `vulnerabilities` member.
    assert!(!sample().to_signed_json(&key).contains("vulnerabilities"));
}

#[test]
fn an_informational_kind_is_kept_beside_its_advisory() {
    let dir = TempDir::new("record-informational");
    let key = key(&dir);
    let record = Record {
        advisories: vec!["GHSA-1".to_string(), "RUSTSEC-2024-0436".to_string()],
        informational: [("RUSTSEC-2024-0436".to_string(), "unmaintained".to_string())].into(),
        ..sample()
    };
    let text = record.to_signed_json(&key);
    assert!(text.contains("unmaintained"));
    // Signed with the rest: it reads back, and the vulnerability without a kind has none.
    assert_eq!(
        Record::from_signed_json(&text, key.public_hex()),
        Ok(record)
    );
    // A record written before the kind existed reads back with none.
    let old = Record {
        advisories: vec!["GHSA-1".to_string()],
        ..sample()
    };
    let read = Record::from_signed_json(&old.to_signed_json(&key), key.public_hex());
    assert_eq!(read.map(|r| r.informational.len()), Ok(0));
}

#[test]
fn one_artifact_of_several_per_version_carries_its_file_name() {
    let dir = TempDir::new("record-file");
    let key = key(&dir);
    let file = "iniconfig-2.3.0-py3-none-any.whl";
    let record = Record {
        file: Some(file.to_string()),
        ..sample()
    };
    assert_eq!(
        record.purl(),
        "pkg:cargo/cfg-if@1.0.0?file_name=iniconfig-2.3.0-py3-none-any.whl"
    );
    let text = record.to_signed_json(&key);
    assert!(text.contains("\"sluis:file\""), "{text}");
    assert_eq!(
        Record::from_signed_json(&text, key.public_hex()),
        Ok(record)
    );
    // A record of the only artifact of its version is written as before.
    let plain = sample().to_signed_json(&key);
    assert!(!plain.contains("sluis:file") && !plain.contains("file_name"));
}

#[test]
fn a_file_name_qualifier_survives_a_purl_round_trip() {
    let purl = artifact_url(
        Registry::Cargo,
        "x",
        "1.0+local",
        Some("x-1.0+local.tar.gz"),
    );
    assert_eq!(purl, "pkg:cargo/x@1.0+local?file_name=x-1.0%2Blocal.tar.gz");
    assert_eq!(
        parse_package_url(&purl),
        Some((
            Registry::Cargo,
            "x".to_string(),
            "1.0+local".to_string(),
            Some("x-1.0+local.tar.gz".to_string())
        ))
    );
    assert_eq!(
        parse_package_url(&package_url(Registry::Npm, "@a/b", "1.0.0")),
        Some((Registry::Npm, "@a/b".to_string(), "1.0.0".to_string(), None))
    );
    for bad in [
        "pkg:cargo/x@1?other=y",
        "pkg:cargo/x@1?file_name=",
        "pkg:cargo/x@1?file_name=%G1",
    ] {
        assert_eq!(parse_package_url(bad), None, "{bad}");
    }
}

#[test]
fn a_yanked_reason_is_a_sidecar_property_and_reads_back() {
    let dir = TempDir::new("record-yanked");
    let key = key(&dir);
    let record = Record {
        yanked: Some("broken build".to_string()),
        ..sample()
    };
    let text = record.to_signed_json(&key);
    assert!(text.contains("\"sluis:yanked\""), "{text}");
    assert_eq!(
        Record::from_signed_json(&text, key.public_hex()),
        Ok(record)
    );
    assert!(!sample().to_signed_json(&key).contains("sluis:yanked"));
}

/// The server counts the artifacts the policy withholds by the rule that
/// holds each, read back off the record's reason; a release, an
/// administrator's block and a hold naming no rule are told apart.
#[test]
fn withheld_artifacts_are_counted_by_the_rule_that_holds_them() {
    use sluis_core::web::withheld_by_rule;
    let record = |state: State, reason: String| Record {
        state,
        reason,
        ..sample()
    };
    let by_policy = |reason: &str| record(State::Quarantined, format!("{BY_POLICY}{reason}"));
    let records = vec![
        by_policy("OSV advisory GHSA-1 (high): a summary"),
        by_policy("OSV advisory GHSA-1 (high): a summary"),
        by_policy(
            "published 2026-12-01T00:00:00Z, younger than the 3-day delay; it is released from 2026-12-04T00:00:00Z",
        ),
        record(
            State::Recalled,
            format!("{BY_POLICY}on the exclusion list since 2026-08-15: typosquat"),
        ),
        record(State::Blocked, "admin: malware found by hand".to_string()),
        record(
            State::Released,
            "integrity checked against the hash the registry publishes".to_string(),
        ),
        by_policy("quarantined by PyPI"),
    ];
    let counted = withheld_by_rule(&records);
    assert_eq!(counted.get("advisory"), Some(&2));
    assert_eq!(counted.get("delay"), Some(&1));
    assert_eq!(counted.get("excluded"), Some(&1));
    assert_eq!(counted.get("other"), Some(&1));
    assert_eq!(counted.len(), 4);
    assert!(withheld_by_rule(&[]).is_empty());
}
