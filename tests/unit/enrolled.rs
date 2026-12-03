//! The client's side of enrollment (#139): requests, answers, and the record.

use sluis_core::enrolled::{Enrolled, parse_issued, redemption_body, refusal, renewal_body};
use sluis_core::json::{self, Value};

const ANSWER: &str =
    r#"{"name":"bob","certificate":"C","chain":"I","snapshot-key":"ab","expires":1234}"#;

#[test]
fn requests_are_json_objects_carrying_the_secret_and_the_request() {
    let redeem = json::parse(redemption_body("s3", "CSR\nPEM").as_bytes());
    let redeem = redeem.ok();
    assert_eq!(
        redeem.as_ref().and_then(|v| v.get("secret")?.as_str()),
        Some("s3")
    );
    assert_eq!(
        redeem.as_ref().and_then(|v| v.get("csr")?.as_str()),
        Some("CSR\nPEM")
    );
    let renew = json::parse(renewal_body("CSR").as_bytes()).ok();
    assert_eq!(
        renew.as_ref().and_then(|v| v.get("csr")?.as_str()),
        Some("CSR")
    );
    assert!(renew.is_some_and(|v| v.get("secret").is_none()));
}

#[test]
fn an_answer_with_every_part_is_issued() {
    let issued = parse_issued(ANSWER.as_bytes());
    let issued = issued.as_ref().ok();
    assert_eq!(issued.map(|i| i.name.as_str()), Some("bob"));
    assert_eq!(issued.map(|i| i.chain.as_str()), Some("I"));
    assert_eq!(issued.map(|i| i.snapshot_key.as_str()), Some("ab"));
    assert_eq!(issued.map(|i| i.expires), Some(1234));
}

#[test]
fn an_answer_missing_a_part_or_not_json_is_refused() {
    for key in ["name", "certificate", "chain", "snapshot-key", "expires"] {
        let mut value = json::parse(ANSWER.as_bytes()).ok();
        if let Some(Value::Object(fields)) = value.as_mut() {
            fields.retain(|(k, _)| k != key);
        }
        let body = value.map(|v| v.to_json()).unwrap_or_default();
        assert!(parse_issued(body.as_bytes()).is_err(), "without {key}");
    }
    assert!(parse_issued(b"nope").is_err());
}

#[test]
fn a_refusal_gives_the_servers_reason_or_a_default() {
    assert_eq!(refusal(br#"{"error":"used"}"#), "used");
    assert_eq!(refusal(b"<html>"), "the server refused");
    assert_eq!(refusal(br#"{"other":1}"#), "the server refused");
}

#[test]
fn the_record_round_trips_and_renews_half_way() {
    let record = Enrolled {
        control: "https://h:1".to_string(),
        name: "bob".to_string(),
        issued: 1000,
        expires: 3000,
        attempt: 0,
        failure: String::new(),
    };
    assert_eq!(
        Enrolled::from_json(record.to_json().as_bytes()),
        Some(record.clone())
    );
    assert_eq!(record.renew_at(), 2000);
    assert!(Enrolled::from_json(b"{}").is_none());
}

#[test]
fn a_record_remembers_a_failed_renewal_and_old_records_still_load() {
    let failed = Enrolled {
        control: "https://h:1".to_string(),
        name: "bob".to_string(),
        issued: 1000,
        expires: 3000,
        attempt: 2500,
        failure: "cannot reach".to_string(),
    };
    assert_eq!(
        Enrolled::from_json(failed.to_json().as_bytes()),
        Some(failed)
    );
    let old = br#"{"control":"c","name":"n","issued":1,"expires":2}"#;
    let old = Enrolled::from_json(old);
    assert_eq!(old.as_ref().map(|r| r.attempt), Some(0));
    assert_eq!(old.map(|r| r.failure), Some(String::new()));
}

#[test]
fn the_warning_starts_when_a_quarter_of_the_life_remains() {
    let record = Enrolled {
        control: "c".to_string(),
        name: "n".to_string(),
        issued: 0,
        expires: 400,
        attempt: 0,
        failure: String::new(),
    };
    assert!(!record.near_expiry(300));
    assert!(record.near_expiry(301));
    assert!(record.near_expiry(500));
}

#[test]
fn status_lines_show_expiry_renewal_and_the_warning() {
    let mut record = Enrolled {
        control: "https://h:1".to_string(),
        name: "bob".to_string(),
        issued: 0,
        expires: 4000,
        attempt: 0,
        failure: String::new(),
    };
    let lines = record.describe(100);
    assert!(lines.iter().any(|l| l.contains("expires 1970-01-01")));
    assert!(lines.iter().any(|l| l == "last renewal: none yet"));
    assert!(!lines.iter().any(|l| l.starts_with("WARNING")));
    record.attempt = 3500;
    record.failure = "refused".to_string();
    let lines = record.describe(3500);
    assert!(
        lines
            .iter()
            .any(|l| l.contains("failed at") && l.ends_with("refused"))
    );
    assert!(lines.iter().any(|l| l.starts_with("WARNING")));
}
