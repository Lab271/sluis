//! The mirror's blobs in an S3 bucket (#145), against an in-memory bucket
//! behind db-core's `Transport`: path-style, no signature checks, the subset
//! `S3Store` uses in `CommitMode::SingleWriter` (after FRANK's fake).

use crate::tmp::TempDir;
use db_core::storage::ingest::Store;
use db_core::storage::ingest::store::s3::{
    CommitMode, Credentials, HttpRequest, HttpResponse, S3Config, S3Store, Transport,
};
use sluis_core::hash::Sha256;
use sluis_core::mirror::{Entry, Kind, Mirror};
use sluis_core::registry::Registry;
use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => unreachable!("{e:?}"),
    }
}

#[derive(Default)]
struct FakeS3 {
    objects: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl FakeS3 {
    fn objects(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        match self.objects.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn store(self: &Arc<FakeS3>) -> Store {
        let creds = Credentials {
            access_key: "AKTEST".into(),
            secret_key: "secret".into(),
            session_token: None,
        };
        let mut cfg = S3Config::new("http://fake-s3:3900", "garage", "bkt", creds);
        cfg.commit = CommitMode::SingleWriter;
        let transport: Arc<dyn Transport> = self.clone();
        Store::S3(ok(S3Store::with_transport(cfg, transport)))
    }
}

fn answer(status: u16, body: Vec<u8>) -> HttpResponse {
    // db-core wants an ETag on object answers; the content's length stands in.
    let etag = format!("\"{}\"", body.len());
    HttpResponse {
        status,
        headers: vec![("etag".to_string(), etag)],
        body,
    }
}

fn param(query: &str, name: &str) -> String {
    query
        .split('&')
        .find_map(|kv| kv.split_once('=').filter(|(k, _)| *k == name))
        .map(|(_, v)| v.replace("%2F", "/"))
        .unwrap_or_default()
}

impl Transport for FakeS3 {
    fn send(&self, req: &HttpRequest) -> io::Result<HttpResponse> {
        let (path, query) = req.target.split_once('?').unwrap_or((&req.target, ""));
        let key = path.strip_prefix("/bkt/").unwrap_or_default().to_string();
        let mut objects = self.objects();
        Ok(match (req.method.as_str(), key.is_empty()) {
            ("GET", true) => {
                let prefix = param(query, "prefix");
                let keys: String = objects
                    .keys()
                    .filter(|k| k.starts_with(&prefix))
                    .map(|k| format!("<Contents><Key>{k}</Key></Contents>"))
                    .collect();
                let body = format!(
                    "<ListBucketResult><IsTruncated>false</IsTruncated>{keys}</ListBucketResult>"
                );
                answer(200, body.into_bytes())
            }
            ("GET", false) => match objects.get(&key) {
                Some(bytes) => answer(200, bytes.clone()),
                None => answer(404, b"<Error><Code>NoSuchKey</Code></Error>".to_vec()),
            },
            ("HEAD", _) => answer(
                if objects.contains_key(&key) { 200 } else { 404 },
                Vec::new(),
            ),
            ("PUT", _) => {
                objects.insert(key, req.body.clone());
                answer(200, Vec::new())
            }
            ("DELETE", _) => {
                objects.remove(&key);
                answer(204, Vec::new())
            }
            (other, _) => answer(501, format!("{other} not faked").into_bytes()),
        })
    }
}

fn entry(body: &[u8]) -> Entry {
    Entry {
        body: body.to_vec(),
        content_type: None,
        etag: None,
        last_modified: None,
        upstream_url: None,
        removed_upstream: None,
    }
}

fn key_of(digest: &Sha256) -> String {
    let hex = digest.hex();
    format!("cargo/sha256/{}/{hex}", hex.get(..2).unwrap_or_default())
}

const PATH: &str = "cfg-if/cfg-if-1.0.0.crate";

fn mirror(dir: &TempDir, bucket: &Arc<FakeS3>) -> Mirror {
    ok(Mirror::open_with(dir.path().to_path_buf(), bucket.store()))
}

#[test]
fn a_blob_goes_to_the_bucket_under_its_digest_and_reads_back() {
    let dir = TempDir::new("s3-roundtrip");
    let bucket = Arc::new(FakeS3::default());
    let mirror = mirror(&dir, &bucket);
    let digest = ok(mirror.put(
        Kind::Artifact,
        Registry::Cargo,
        PATH,
        &entry(b"crate bytes"),
    ));
    assert_eq!(
        bucket.objects().get(&key_of(&digest)).map(Vec::as_slice),
        Some(&b"crate bytes"[..])
    );
    let got = ok(mirror.get(Kind::Artifact, Registry::Cargo, PATH));
    assert_eq!(got.map(|e| e.body), Some(b"crate bytes".to_vec()));
    assert_eq!(
        ok(mirror.blob(Registry::Cargo, &digest)),
        Some(b"crate bytes".to_vec())
    );
}

#[test]
fn an_object_altered_in_the_bucket_is_refused_and_removed() {
    let dir = TempDir::new("s3-altered");
    let bucket = Arc::new(FakeS3::default());
    let mirror = mirror(&dir, &bucket);
    let digest = ok(mirror.put(
        Kind::Artifact,
        Registry::Cargo,
        PATH,
        &entry(b"crate bytes"),
    ));
    bucket
        .objects()
        .insert(key_of(&digest), b"tampered bytes".to_vec());
    assert_eq!(ok(mirror.get(Kind::Artifact, Registry::Cargo, PATH)), None);
    assert!(!bucket.objects().contains_key(&key_of(&digest)));
}

#[test]
fn discard_removes_the_object() {
    let dir = TempDir::new("s3-discard");
    let bucket = Arc::new(FakeS3::default());
    let mirror = mirror(&dir, &bucket);
    let digest = ok(mirror.put(
        Kind::Artifact,
        Registry::Cargo,
        PATH,
        &entry(b"crate bytes"),
    ));
    ok(mirror.discard(Registry::Cargo, &digest));
    assert!(bucket.objects().is_empty());
    assert_eq!(ok(mirror.blob(Registry::Cargo, &digest)), None);
}
