//! Enrollment state (#139): invitations that are single use, short lived and
//! never stored in the clear, and clients enrolled once per name.

use crate::tmp::TempDir;
use sluis_core::enroll::{
    DEFAULT_TTL_SECONDS, Enrollments, Held, INVITE_PREFIX, Invitation, InviteState,
    MAX_TTL_SECONDS, Refused, valid_name,
};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

const NOW: i64 = 1_800_000_000;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("unexpected error: {e:?}"),
    }
}

fn held(serial: &str, expires: i64) -> Held {
    Held {
        serial: serial.to_string(),
        expires,
        ..Held::default()
    }
}

fn store(dir: &TempDir) -> Enrollments {
    ok(Enrollments::open(&dir.path().join("enroll")))
}

fn mint(store: &Enrollments, name: &str) -> String {
    ok(store.mint(name, "admin", (NOW, DEFAULT_TTL_SECONDS), false))
}

/// Redeem and claim, as the server does.
fn enroll(store: &Enrollments, secret: &str, now: i64) -> Result<String, String> {
    let redeemed = store.redeem(secret, now).map_err(|e| e.to_string())?;
    store.claim(&redeemed, now)?;
    Ok(redeemed.name)
}

fn files_under(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in ok(std::fs::read_dir(dir)).filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

#[test]
fn an_invitation_is_a_256_bit_secret_for_a_name() {
    let dir = TempDir::new("enroll-mint");
    let store = store(&dir);
    let one = mint(&store, "build-agent-7");
    let two = mint(&store, "build-agent-8");
    assert_eq!(one.len(), 64);
    assert!(one.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(one, two);
    let redeemed = ok(store.redeem(&one, NOW + 60));
    assert_eq!(redeemed.name, "build-agent-7");
    assert_eq!(redeemed.minter, "admin");
    assert!(!redeemed.reenroll);
    assert_eq!(redeemed.id.len(), 16);
}

#[test]
fn the_secret_is_never_stored_and_the_files_are_user_only() {
    let dir = TempDir::new("enroll-store");
    let store = store(&dir);
    let secret = mint(&store, "alice");
    ok(enroll(&store, &secret, NOW));
    let files = files_under(dir.path());
    assert!(!files.is_empty());
    for file in files {
        let text = String::from_utf8_lossy(&ok(std::fs::read(&file))).to_string();
        assert!(!text.contains(&secret), "{file:?} holds the secret");
        assert!(
            !file.to_string_lossy().contains(&secret),
            "{file:?} is named by the secret"
        );
        let mode = ok(std::fs::metadata(&file)).permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "{file:?} is {mode:o}");
    }
}

#[test]
fn an_invitation_works_once() {
    let dir = TempDir::new("enroll-once");
    let store = store(&dir);
    let secret = mint(&store, "alice");
    assert_eq!(ok(enroll(&store, &secret, NOW + 1)), "alice");
    assert_eq!(store.redeem(&secret, NOW + 2), Err(Refused));
}

#[test]
fn of_many_racing_redemptions_exactly_one_wins() {
    let dir = TempDir::new("enroll-race");
    let store = Arc::new(store(&dir));
    let secret = mint(&store, "alice");
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let (store, secret) = (Arc::clone(&store), secret.clone());
            std::thread::spawn(move || store.redeem(&secret, NOW + 1).is_ok())
        })
        .collect();
    let wins = handles
        .into_iter()
        .map(|h| ok(h.join().map_err(|_| "panic")))
        .filter(|won| *won)
        .count();
    assert_eq!(wins, 1);
}

#[test]
fn an_invitation_lives_six_hours_by_default_and_not_past_its_expiry() {
    let dir = TempDir::new("enroll-ttl");
    let store = store(&dir);
    assert_eq!(DEFAULT_TTL_SECONDS, 6 * 3600);
    let last = mint(&store, "last-second");
    let late = mint(&store, "too-late");
    assert!(store.redeem(&last, NOW + DEFAULT_TTL_SECONDS - 1).is_ok());
    assert_eq!(store.redeem(&late, NOW + DEFAULT_TTL_SECONDS), Err(Refused));
}

#[test]
fn an_expired_invitation_is_consumed_and_cannot_be_retried() {
    let dir = TempDir::new("enroll-expired");
    let store = store(&dir);
    let secret = mint(&store, "alice");
    assert_eq!(
        store.redeem(&secret, NOW + DEFAULT_TTL_SECONDS + 1),
        Err(Refused)
    );
    // Not even with the clock back: it's gone.
    assert_eq!(store.redeem(&secret, NOW + 1), Err(Refused));
}

#[test]
fn the_lifetime_is_bounded() {
    let dir = TempDir::new("enroll-bounds");
    let store = store(&dir);
    for ttl in [0, -1, MAX_TTL_SECONDS + 1] {
        assert!(
            store.mint("alice", "admin", (NOW, ttl), false).is_err(),
            "{ttl}"
        );
    }
    assert!(store.mint("alice", "admin", (NOW, 1), false).is_ok());
    assert!(
        store
            .mint("bob", "admin", (NOW, MAX_TTL_SECONDS), false)
            .is_ok()
    );
}

#[test]
fn every_failure_to_redeem_is_the_same() {
    let dir = TempDir::new("enroll-uniform");
    let store = store(&dir);
    let used = mint(&store, "used");
    let expired = mint(&store, "expired");
    ok(store.redeem(&used, NOW + 1));
    let failures = [
        store.redeem(&used, NOW + 2),
        store.redeem(&expired, NOW + DEFAULT_TTL_SECONDS + 1),
        store.redeem(&"ab".repeat(32), NOW),
        store.redeem("", NOW),
        store.redeem("not hex", NOW),
        store.redeem(&"ab".repeat(31), NOW),
        store.redeem("../../etc/passwd", NOW),
    ];
    for failure in failures {
        assert_eq!(failure, Err(Refused));
        assert_eq!(
            failure.map_err(|e| e.to_string()),
            Err("this invitation is not valid".to_string())
        );
    }
}

#[test]
fn client_names_are_safe_to_use_as_file_names_and_common_names() {
    for good in [
        "a",
        "build-agent-7",
        "alice.laptop_2",
        "0day",
        &"a".repeat(64),
    ] {
        assert!(valid_name(good), "{good:?}");
    }
    for bad in [
        "",
        ".",
        "..",
        "../x",
        "a/b",
        "-a",
        ".a",
        "_a",
        "Alice",
        "a b",
        "a\n",
        "é",
        "a:b",
        &"a".repeat(65),
    ] {
        assert!(!valid_name(bad), "{bad:?}");
    }
    let dir = TempDir::new("enroll-names");
    let store = store(&dir);
    assert!(store.mint("../x", "admin", (NOW, 60), false).is_err());
    assert!(store.client("../x").is_none());
}

#[test]
fn a_name_has_one_unexpired_invitation_and_one_live_enrollment() {
    let dir = TempDir::new("enroll-unique");
    let store = store(&dir);
    let first = mint(&store, "alice");
    assert!(store.mint("alice", "admin", (NOW, 60), false).is_err());
    // Once it has expired, a new one may be minted.
    assert!(
        store
            .mint("alice", "admin", (NOW + DEFAULT_TTL_SECONDS + 1, 60), false)
            .is_ok()
    );
    ok(enroll(&store, &first, NOW + 1));
    assert!(store.mint("alice", "admin", (NOW + 2, 60), false).is_err());
    assert!(store.mint("alice", "admin", (NOW + 2, 60), true).is_err());
}

#[test]
fn the_name_is_taken_once_even_by_two_invitations() {
    let dir = TempDir::new("enroll-claim");
    let store = store(&dir);
    // Two invitations for one name can exist only by minting after expiry.
    let early = ok(store.mint("alice", "admin", (NOW, 60), false));
    let later = ok(store.mint("alice", "admin", (NOW + 120, 600), false));
    let a = ok(store.redeem(&later, NOW + 130));
    ok(store.claim(&a, NOW + 130));
    // The earlier one is expired and refused anyway; claiming it by hand
    // would collide.
    assert_eq!(store.redeem(&early, NOW + 130), Err(Refused));
    assert!(store.claim(&a, NOW + 131).is_err());
}

#[test]
fn a_revoked_name_enrolls_again_only_on_purpose() {
    let dir = TempDir::new("enroll-reenroll");
    let store = store(&dir);
    ok(enroll(&store, &mint(&store, "alice"), NOW));
    ok(store.issued("alice", held(&"ab".repeat(16), NOW + 7 * 86_400), NOW));
    assert_eq!(ok(store.revoke("alice", NOW + 10)), 1);
    assert!(!ok(store.client("alice").ok_or("none")).live);
    // Without the flag, no invitation; with it, one that re-enrolls.
    assert!(store.mint("alice", "admin", (NOW + 20, 60), false).is_err());
    let again = ok(store.mint("alice", "admin", (NOW + 20, 600), true));
    let redeemed = ok(store.redeem(&again, NOW + 30));
    assert!(redeemed.reenroll);
    ok(store.claim(&redeemed, NOW + 30));
    let client = ok(store.client("alice").ok_or("none"));
    assert!(client.live && client.certificates.is_empty());
    // The old certificate stays revoked.
    let revoked = store.revoked(NOW + 40);
    assert_eq!(revoked.len(), 1);
    assert_eq!(
        revoked.first().map(|r| r.serial.as_str()),
        Some("ab".repeat(16).as_str())
    );
}

#[test]
fn an_invitation_without_the_flag_cannot_take_a_revoked_name() {
    let dir = TempDir::new("enroll-noflag");
    let store = store(&dir);
    let secret = mint(&store, "alice");
    // A second invitation exists before the first one enrolled.
    let other = ok(store.mint(
        "alice",
        "admin",
        (NOW + DEFAULT_TTL_SECONDS + 1, 600),
        false,
    ));
    ok(enroll(&store, &secret, NOW + 1));
    ok(store.revoke("alice", NOW + 2));
    let redeemed = ok(store.redeem(&other, NOW + DEFAULT_TTL_SECONDS + 2));
    assert!(
        store
            .claim(&redeemed, NOW + DEFAULT_TTL_SECONDS + 2)
            .is_err()
    );
}

#[test]
fn revoking_names_every_certificate_and_stops_renewal() {
    let dir = TempDir::new("enroll-revoke");
    let store = store(&dir);
    ok(enroll(&store, &mint(&store, "alice"), NOW));
    let (first, second) = ("0a".repeat(16), "0b".repeat(16));
    ok(store.issued("alice", held(&first, NOW + 7 * 86_400), NOW));
    ok(store.issued("alice", held(&second, NOW + 10 * 86_400), NOW + 1));
    assert!(store.revoked(NOW + 2).is_empty());
    assert_eq!(ok(store.revoke("alice", NOW + 3)), 2);
    let serials: Vec<String> = store
        .revoked(NOW + 4)
        .into_iter()
        .map(|r| r.serial)
        .collect();
    assert_eq!(serials, vec![first, second]);
    // A renewal now is refused, and its certificate is revoked too.
    let third = "0c".repeat(16);
    assert!(
        store
            .issued("alice", held(&third, NOW + 20 * 86_400), NOW + 5)
            .is_err()
    );
    assert_eq!(store.revoked(NOW + 6).len(), 3);
    assert!(store.revoke("nobody", NOW).is_err());
}

#[test]
fn a_revoked_serial_is_forgotten_a_day_after_the_certificate_expires() {
    let dir = TempDir::new("enroll-prune");
    let store = store(&dir);
    ok(enroll(&store, &mint(&store, "alice"), NOW));
    ok(store.issued("alice", held(&"0a".repeat(16), NOW + 1000), NOW));
    ok(store.revoke("alice", NOW + 1));
    assert_eq!(store.revoked(NOW + 1000 + 3600).len(), 1);
    assert!(store.revoked(NOW + 1000 + 86_400 + 1).is_empty());
}

#[test]
fn only_hex_serials_are_recorded() {
    let dir = TempDir::new("enroll-serial");
    let store = store(&dir);
    ok(enroll(&store, &mint(&store, "alice"), NOW));
    for bad in ["", "zz", "../x", &"ab".repeat(21)] {
        assert!(
            store.issued("alice", held(bad, NOW + 100), NOW).is_err(),
            "{bad:?}"
        );
    }
    assert!(
        store
            .issued("ghost", held(&"ab".repeat(8), NOW + 100), NOW)
            .is_err()
    );
}

#[test]
fn an_invitation_string_round_trips_and_nothing_else_parses() {
    let invitation = Invitation {
        url: "https://sluis.example.org:7273".to_string(),
        fingerprint: "ab".repeat(32),
        secret: "cd".repeat(32),
    };
    let text = invitation.render();
    assert_eq!(
        text,
        format!(
            "{INVITE_PREFIX}https://sluis.example.org:7273#{}:{}",
            "ab".repeat(32),
            "cd".repeat(32)
        )
    );
    assert_eq!(Invitation::parse(&text), Some(invitation.clone()));
    assert_eq!(Invitation::parse(&format!("  {text}\n")), Some(invitation));
    let fp = "ab".repeat(32);
    let secret = "cd".repeat(32);
    for bad in [
        String::new(),
        "sluis-invite:".to_string(),
        format!("https://x#{fp}:{secret}"),
        format!("{INVITE_PREFIX}ftp://x#{fp}:{secret}"),
        format!("{INVITE_PREFIX}https://x {fp}:{secret}"),
        format!("{INVITE_PREFIX}https://x#{fp}{secret}"),
        format!("{INVITE_PREFIX}https://x#{}:{secret}", "ab".repeat(31)),
        format!("{INVITE_PREFIX}https://x#{fp}:{}", "cd".repeat(33)),
        format!("{INVITE_PREFIX}https://x#{fp}:{}", "zz".repeat(32)),
        format!("{INVITE_PREFIX}https://x y#{fp}:{secret}"),
        format!("{INVITE_PREFIX}https://x\u{7}#{fp}:{secret}"),
        format!("{INVITE_PREFIX}https://{}#{fp}:{secret}", "a".repeat(600)),
    ] {
        assert_eq!(Invitation::parse(&bad), None, "{bad:?}");
    }
}

/// #305: the list shows pending, used and expired invitations, never a secret.
#[test]
fn invitations_list_their_state_and_never_the_secret() {
    let dir = TempDir::new("enroll-list");
    let store = store(&dir);
    let used = mint(&store, "used-one");
    let pending = mint(&store, "pending-one");
    ok(store.mint("short-lived", "admin", (NOW, 60), false));
    assert_eq!(enroll(&store, &used, NOW), Ok("used-one".to_string()));
    let rows = store.invitations(NOW + 120);
    let state = |name: &str| rows.iter().find(|r| r.name == name).map(|r| r.state);
    assert_eq!(state("used-one"), Some(InviteState::Used));
    assert_eq!(state("pending-one"), Some(InviteState::Pending));
    assert_eq!(state("short-lived"), Some(InviteState::Expired));
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.id.len() == 16 && r.minter == "admin"));
    let shown = format!("{rows:?}");
    assert!(!shown.contains(&pending) && !shown.contains(&used));
}

#[test]
fn a_withdrawn_invitation_can_no_longer_be_redeemed() {
    let dir = TempDir::new("enroll-withdraw");
    let store = store(&dir);
    let secret = mint(&store, "pending-one");
    let used = mint(&store, "used-one");
    assert!(enroll(&store, &used, NOW).is_ok());
    let rows = store.invitations(NOW);
    let id = |name: &str| {
        ok(rows.iter().find(|r| r.name == name).ok_or("no row"))
            .id
            .clone()
    };
    assert_eq!(
        store.revoke_invite(&id("pending-one")),
        Ok("pending-one".to_string())
    );
    assert_eq!(store.redeem(&secret, NOW), Err(Refused));
    assert!(store.revoke_invite(&id("pending-one")).is_err());
    assert!(
        ok(store.revoke_invite(&id("used-one")).err().ok_or("revoked")).contains("already used")
    );
    assert!(store.revoke_invite("nothex").is_err());
    // A name whose invitation was withdrawn can be invited again.
    assert!(store.mint("pending-one", "admin", (NOW, 60), false).is_ok());
}

/// #304: clients with expiry, last issue and who enrolled them.
#[test]
fn clients_list_with_expiry_renewal_and_minter() {
    let dir = TempDir::new("enroll-clients");
    let store = store(&dir);
    let secret = ok(store.mint("alpha", "ilja", (NOW, DEFAULT_TTL_SECONDS), false));
    assert!(enroll(&store, &secret, NOW).is_ok());
    ok(store.issued("alpha", held("0a", NOW + 1000), NOW + 10));
    ok(store.issued("alpha", held("0b", NOW + 2000), NOW + 500));
    let other = mint(&store, "beta");
    assert!(enroll(&store, &other, NOW).is_ok());
    ok(store.revoke("beta", NOW + 5));
    let rows = store.clients();
    let names: Vec<&str> = rows.iter().map(|r| r.client.name.as_str()).collect();
    assert_eq!(names, ["alpha", "beta"]);
    let (alpha, beta) = match rows.as_slice() {
        [a, b] => (a, b),
        other => unreachable!("two clients expected: {other:?}"),
    };
    assert_eq!(alpha.minter.as_deref(), Some("ilja"));
    assert_eq!(
        (
            alpha.client.enrolled,
            alpha.client.renewed,
            alpha.client.expires()
        ),
        (NOW, NOW + 500, NOW + 2000)
    );
    assert!(alpha.client.live && !beta.client.live);
}
