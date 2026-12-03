//! Renewing an enrolled client certificate (#139, #338): ask the control
//! plane for a new one over the one in force, and say when to look again.
//! The clock is a parameter, so a test can stand in for the days that pass.

use crate::control::RENEW_PATH;
use crate::enrolled::{Enrolled, Issued, parse_issued, refusal, renewal_body};
use crate::http::client::post_via;
use crate::http::limits::Limits;
use crate::http::tls::TlsClient;
use crate::upstream::Origin;
use crate::x509::new_request;

/// How long to wait before looking again after a failed renewal.
pub const RETRY_SECONDS: u64 = 600;

/// The longest to sleep between looks, so a changed clock or record is
/// noticed.
pub const LOOK_SECONDS: u64 = 3600;

/// What one look at a certificate came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Look {
    /// Not due yet: look again in this many seconds.
    Waiting(u64),
    /// Renewed: the new certificate sets the next time.
    Renewed,
    /// The server or the network said no: try again later.
    Failed(String),
}

/// How long to sleep until `due`: at most an hour.
#[mvl::total]
pub fn until(due: i64, now: i64) -> u64 {
    u64::try_from(due.saturating_sub(now))
        .unwrap_or(RETRY_SECONDS)
        .min(LOOK_SECONDS)
}

/// The headers every control-plane request carries.
#[mvl::total]
pub fn headers() -> Vec<(String, String)> {
    vec![
        (
            crate::protocol::PROTOCOL_HEADER.to_string(),
            crate::protocol::PROTOCOL_VERSION.to_string(),
        ),
        ("Content-Type".to_string(), "application/json".to_string()),
    ]
}

/// Ask the server to renew: a new key, and the certificate it issued over the
/// one `tls` presents.
#[mvl::partial]
#[mvl::effect(Net)]
pub fn request(tls: &TlsClient, control: &str) -> Result<(String, Issued), String> {
    let origin = Origin::parse(control)?;
    let (key, csr) = new_request("sluis client")?;
    let response = post_via(
        Some(tls),
        &origin.host,
        origin.port,
        RENEW_PATH,
        &headers(),
        renewal_body(&csr).as_bytes(),
        &Limits::standard(),
    )
    .map_err(|e| format!("cannot reach {control}: {e:?}"))?;
    if response.status != 200 {
        return Err(format!("{} ({})", refusal(&response.body), response.status));
    }
    Ok((key, parse_issued(&response.body)?))
}

/// Renew now, keeping the new key and certificate in `tls` only: it presents
/// them from its next connection, and nothing is written anywhere. Returns
/// the record of the new certificate.
#[mvl::partial]
#[mvl::effect(Net)]
pub fn renew_in_memory(
    tls: &TlsClient,
    root: &str,
    record: &Enrolled,
    clock: fn() -> i64,
) -> Result<Enrolled, String> {
    let (key, issued) = request(tls, &record.control)?;
    let fresh = TlsClient::with_pem(
        root,
        &format!("{}{}", issued.certificate, issued.chain),
        &key,
    )?;
    tls.replace(&fresh);
    Ok(Enrolled {
        issued: clock(),
        expires: issued.expires,
        ..record.clone()
    })
}

/// One look at a certificate held in memory: renew it when half its life is
/// gone by `clock`, else say how long to wait. `record` follows the
/// certificate.
#[mvl::partial]
#[mvl::effect(Net)]
pub fn look(tls: &TlsClient, root: &str, record: &mut Enrolled, clock: fn() -> i64) -> Look {
    let now = clock();
    let due = record.renew_at();
    if now < due {
        return Look::Waiting(until(due, now));
    }
    match renew_in_memory(tls, root, record, clock) {
        Ok(next) => {
            *record = next;
            Look::Renewed
        }
        Err(why) => Look::Failed(why),
    }
}
