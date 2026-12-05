//! `GET /help` (#372): how to enroll a machine and how to clean up. The
//! short form of `docs/enrollment.md`. Unlike every other page it needs no
//! sign-in: a machine that was just handed an invitation has no session and
//! no certificate yet, and the page holds no secret, no name and no state
//! of the server beyond whether it enrolls at all.

use super::admin::html;
use crate::http::response::Response;

const ENROLL: &str = "<h2 id=\"enroll\">Enroll this machine</h2>\
<p>You need an invitation from whoever runs this server. It is single-use and valid for 6 hours. \
Then, on the machine:</p>\
<pre>sluis login --code 'sluis-invite:...'    # or --code - (stdin), or $SLUIS_INVITE\n\
sluis status                             # certificate expiry, last renewal\n\
sluis setup                              # point cargo, npm, uv, pip and go at the proxy</pre>\
<p>Prefer <code>--code -</code> or <code>$SLUIS_INVITE</code> to the token on the command line, where <code>ps</code> shows it. \
<code>sluis login</code> checks the server's CA against the fingerprint in the invitation before it sends the secret. \
The certificate lasts 7 days and <code>sluis proxy</code> renews it half way through.</p>\
<p>A proxy can enroll itself in one step: <code>sluis proxy --server URL --enroll-token -</code> (or <code>env</code>). \
This stores the same credentials as <code>sluis login</code>, so <code>sluis logout</code> cleans them up. \
With <code>--no-cache</code> the credentials stay in memory and nothing is written to disk, so there is nothing to clean up.</p>";

const MINT: &str = "<h2 id=\"invite\">Hand out an invitation (administrators)</h2>\
<pre>sluis admin enroll --for build-agent-7 --url https://sluis.example.org:7273\n\
# sluis-invite:https://sluis.example.org:7273#&lt;fingerprint&gt;:&lt;secret&gt;</pre>\
<p>Or use the Invitations form in the admin area. The secret is shown once; if it is lost, withdraw the invitation and mint another. \
<code>--ttl</code> sets the validity, at most 24 hours.</p>";

const SERVER_CLEANUP: &str = "<h2 id=\"cleanup-server\">Clean up on the server (administrators)</h2>\
<pre>sluis admin enroll --list                  # invitations, never the secret\n\
sluis admin enroll --withdraw ID           # an unused invitation no longer redeems\n\
sluis admin clients                        # enrolled clients and their certificates\n\
sluis admin revoke NAME                    # shuts the client out at its next connection\n\
sluis admin enroll --for NAME --reenroll   # a revoked name enrolls again, on purpose</pre>\
<p>The admin area does the same: Withdraw on Invitations, Revoke on Clients. \
Revoking is what ends a machine's access; a client that is only deleted from its own disk keeps a valid certificate until it expires.</p>";

const MACHINE_CLEANUP: &str = "<h2 id=\"cleanup-machine\">Clean up on the machine</h2>\
<p>Ask for it to be revoked first, then:</p>\
<pre>sluis setup --undo                     # restore the package managers' own configuration\n\
brew services stop sluis               # or stop the proxy you started by hand\n\
sluis-menubar uninstall                # macOS menu bar plugin; SwiftBar itself stays\n\
sluis logout                           # delete the key, certificate, CA, snapshot key and record</pre>\
<p><code>sluis logout</code> removes <code>client.key</code>, <code>client.pem</code>, <code>server-ca.pem</code> and <code>enrolled.json</code> \
from <code>~/.local/share/sluis</code> and <code>server.pub</code> from <code>~/.local/state/sluis</code> \
(both follow <code>$XDG_DATA_HOME</code> and <code>$XDG_STATE_HOME</code>). It refuses while a proxy listens on port 7271 (<code>--port N</code>) \
and does not tell the server: only the revoke ends the certificate.</p>";

const TROUBLE: &str = "<h2 id=\"trouble\">When it goes wrong</h2>\
<ul>\
<li><b>The invitation is refused.</b> It is expired, used, withdrawn or mistyped; the server answers the same for all four on purpose. Ask for a new one.</li>\
<li><b>Too many tries.</b> Ten attempts per address per 15 minutes. Wait, then use a fresh invitation.</li>\
<li><b><code>was revoked: enroll it again only on purpose</code>.</b> The name was revoked; an administrator enrolls it with <code>--reenroll</code>, or you pick another name.</li>\
<li><b><code>is already enrolled</code>.</b> The name is live or has an unexpired invitation: revoke or withdraw it, or pick another name.</li>\
<li><b>Fingerprint mismatch.</b> The server's CA is not the one the invitation names. Do not continue; ask whoever sent it.</li>\
<li><b><code>certificate expired</code> in <code>sluis status</code>.</b> The proxy was off for longer than the certificate lasts. Revoke the name, then enroll again.</li>\
</ul>\
<p class=\"asof\">The full guide is <code>docs/enrollment.md</code>; the CA layout is in <code>docs/mtls.md</code>.</p>";

/// What this server says about enrolling: on, off, or (on a listener that
/// has no admin area) nothing.
#[mvl::total]
fn state(enrolls: Option<bool>) -> &'static str {
    match enrolls {
        Some(true) => "<p><b>This server enrolls machines.</b></p>",
        Some(false) => {
            "<p><b>This server has enrollment off</b>: it has no enrollment CA and cannot hand out invitations. \
An administrator turns it on with <code>sluis server init-enroll</code> (see <code>docs/mtls.md</code>).</p>"
        }
        None => "",
    }
}

/// The help page. `enrolls` is whether this server has enrollment on, when
/// the listener knows.
#[mvl::total]
pub fn response(enrolls: Option<bool>) -> Response {
    let body = [
        "<h1>help: enrolling a machine</h1>",
        state(enrolls),
        ENROLL,
        MINT,
        SERVER_CLEANUP,
        MACHINE_CLEANUP,
        TROUBLE,
    ]
    .concat();
    html(200, "sluis: help", &body)
}
