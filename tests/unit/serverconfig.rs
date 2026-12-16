//! `server.toml`: every key optional, anything unknown an error with its line.

use sluis_core::http::tls::ServerFiles;
use sluis_core::serverconfig::ServerConfig;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

#[test]
fn no_file_means_the_defaults_and_keys_override_them() {
    let defaults = ServerConfig::default();
    assert_eq!(ServerConfig::parse(""), Ok(defaults.clone()));
    assert_eq!(
        (defaults.metadata_ttl_secs, defaults.log_retention_days),
        (30, 30)
    );
    let text = "verify-interval-secs = 60\nverify-rate-bytes-per-sec = 1000\nlog-retention-days = 7 # a week\nmetadata-ttl-secs = 0\nosv-refresh-secs = 0\n";
    assert_eq!(
        ServerConfig::parse(text),
        Ok(ServerConfig {
            verify_interval_secs: 60,
            verify_rate_bytes_per_sec: 1000,
            log_retention_days: 7,
            log_store: None,
            blob_store: None,
            released_blob_store: None,
            clamd: None,
            git_origin: None,
            metadata_ttl_secs: 0,
            osv_refresh_secs: 0,
            web_trusted_proxy: None,
            tls: None,
            enroll: None,
            sso: None,
        })
    );
}

#[test]
fn tls_takes_four_paths_together_relative_to_the_file() {
    let text = "tls-cert = \"tls/server.pem\"\ntls-key = \"tls/server.key\"\nclient-ca = \"/etc/sluis/ca.pem\"\nclient-crl = \"tls/ca.crl\"\n";
    let config = ServerConfig::parse(text).map(|c| c.relative_to(Path::new("/srv/sluis")));
    assert_eq!(
        config.map(|c| c.tls),
        Ok(Some(ServerFiles {
            cert: PathBuf::from("/srv/sluis/tls/server.pem"),
            key: PathBuf::from("/srv/sluis/tls/server.key"),
            client_ca: PathBuf::from("/etc/sluis/ca.pem"),
            client_crl: PathBuf::from("/srv/sluis/tls/ca.crl"),
        }))
    );
    let Err(partial) = ServerConfig::parse("tls-cert = \"a\"\nclient-ca = \"b\"\n") else {
        unreachable!("half a TLS configuration should be refused");
    };
    assert!(
        partial.ends_with("missing tls-key, client-crl"),
        "{partial}"
    );
    let Err(number) = ServerConfig::parse("client-crl = 1\n") else {
        unreachable!("a number is not a path");
    };
    assert!(number.contains("line 1"), "{number}");
}

#[test]
fn a_log_store_is_s3_as_given_or_a_directory_relative_to_the_file() {
    let at = |text: &str| {
        ServerConfig::parse(text)
            .map(|c| c.relative_to(Path::new("/srv/sluis")))
            .map(|c| c.log_store)
    };
    assert_eq!(at(""), Ok(None));
    assert_eq!(
        at("log-store = \"s3://sluis/logs?region=eu-west-1\"\n"),
        Ok(Some("s3://sluis/logs?region=eu-west-1".to_string()))
    );
    assert_eq!(
        at("log-store = \"archive\"\n"),
        Ok(Some("/srv/sluis/archive".to_string()))
    );
    assert_eq!(
        at("log-store = \"/var/sluis\"\n"),
        Ok(Some("/var/sluis".to_string()))
    );
    let Err(number) = ServerConfig::parse("log-store = 3\n") else {
        unreachable!("a number is not a location");
    };
    assert!(number.contains("line 1"), "{number}");
}

#[test]
fn a_bad_file_is_an_error_naming_the_line() {
    for (text, line) in [
        ("nonsense = 1\n", "line 1"),
        ("metadata-ttl-secs = \"30\"\n", "line 1"),
        ("\nverify-rate-bytes-per-sec = 0\n", "line 2"),
        ("log-retention-days = -1\n", "line 1"),
        ("[[section]]\n", "line 1"),
        ("verify-interval-secs 60\n", "line 1"),
    ] {
        let Err(message) = ServerConfig::parse(text) else {
            unreachable!("{text:?} should be refused");
        };
        assert!(message.contains(line), "{text:?}: {message}");
    }
}

#[test]
fn a_blob_store_is_an_s3_location_and_nothing_else() {
    assert_eq!(
        ServerConfig::parse("blob-store = \"s3://sluis/blobs?region=eu-central-1\"\n")
            .map(|c| c.blob_store),
        Ok(Some("s3://sluis/blobs?region=eu-central-1".to_string()))
    );
    for text in ["blob-store = \"/var/blobs\"\n", "blob-store = 3\n"] {
        assert!(ServerConfig::parse(text).is_err(), "{text}");
    }
}

#[test]
fn a_released_blob_store_needs_the_quarantine_one() {
    let both = "blob-store = \"s3://q\"\nreleased-blob-store = \"s3://r\"\n";
    assert_eq!(
        ServerConfig::parse(both).map(|c| c.released_blob_store),
        Ok(Some("s3://r".to_string()))
    );
    assert!(ServerConfig::parse("released-blob-store = \"s3://r\"\n").is_err());
}

#[test]
fn enrollment_takes_both_files_and_the_tls_keys() {
    let tls = "tls-cert = \"s.pem\"\ntls-key = \"s.key\"\nclient-ca = \"ca.pem\"\nclient-crl = \"ca.crl\"\n";
    let both = format!("{tls}enroll-ca = \"e.pem\"\nenroll-ca-key = \"e.key\"\n");
    let Ok(config) = ServerConfig::parse(&both) else {
        unreachable!("parses");
    };
    let relative = config.relative_to(Path::new("/etc/sluis"));
    let Some(files) = relative.enroll else {
        unreachable!("enroll is set");
    };
    assert_eq!(files.ca, PathBuf::from("/etc/sluis/e.pem"));
    assert_eq!(files.key, PathBuf::from("/etc/sluis/e.key"));
    assert_eq!(ServerConfig::parse(tls).map(|c| c.enroll), Ok(None));
    for half in ["enroll-ca = \"e.pem\"\n", "enroll-ca-key = \"e.key\"\n"] {
        let Err(why) = ServerConfig::parse(&format!("{tls}{half}")) else {
            unreachable!("half of a pair is refused");
        };
        assert!(why.contains("go together"), "{why}");
    }
    let Err(why) = ServerConfig::parse("enroll-ca = \"e.pem\"\nenroll-ca-key = \"e.key\"\n") else {
        unreachable!("enrollment without TLS is refused");
    };
    assert!(why.contains("need the TLS keys"), "{why}");
    let Err(why) = ServerConfig::parse(&format!("{tls}enroll-ca = 1\nenroll-ca-key = \"k\"\n"))
    else {
        unreachable!("a number is not a path");
    };
    assert!(why.contains("takes a path"), "{why}");
}

#[test]
fn clamd_takes_a_host_and_port() {
    assert_eq!(
        ServerConfig::parse("clamd = \"127.0.0.1:3310\"\n").map(|c| c.clamd),
        Ok(Some("127.0.0.1:3310".to_string()))
    );
    assert_eq!(ServerConfig::parse("").map(|c| c.clamd), Ok(None));
    for bad in [
        "clamd = \"127.0.0.1\"\n",
        "clamd = \"host:port\"\n",
        "clamd = \":3310\"\n",
        "clamd = 3310\n",
    ] {
        let Err(why) = ServerConfig::parse(bad) else {
            unreachable!("{bad} is refused");
        };
        assert!(why.contains("clamd takes a \"host:port\""), "{why}");
    }
}

#[test]
fn git_origin_takes_a_location_and_nothing_else() {
    let config = ServerConfig::parse("git-origin = \"/srv/mirror\"\n");
    assert_eq!(
        config.map(|c| c.git_origin),
        Ok(Some("/srv/mirror".to_string()))
    );
    assert!(ServerConfig::parse("git-origin = 5\n").is_err());
}

/// #451: the balancer's network is read from `web-trusted-proxy`, and a
/// value that is no network is refused with its line.
#[test]
fn the_web_trusted_proxy_is_a_network() {
    let net = ServerConfig::parse("web-trusted-proxy = \"10.0.0.0/24\"\n")
        .ok()
        .and_then(|config| config.web_trusted_proxy);
    assert!(
        net.is_some_and(|n| n.contains(Ipv4Addr::new(10, 0, 0, 7).into())
            && !n.contains(Ipv4Addr::new(10, 0, 1, 7).into()))
    );
    assert!(
        ServerConfig::parse("web-trusted-proxy = \"ten\"\n")
            .is_err_and(|err| err.contains("line 1"))
    );
}
