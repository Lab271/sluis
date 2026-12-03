//! `GET /admin/help` (#330): the long form of the rules page's (i) panels,
//! how a change reaches the server, and for each section a worked example and
//! what goes wrong. Static text, served by [`super::admin::answer`] so it
//! sits behind the same sign-in as every other admin page. The explanations
//! are the very constants the (i) panels show, so the two cannot drift; the
//! file layout is `docs/policy.md`'s.

use super::admin::{
    EXCLUSIONS_HELP, INTERNAL_HELP, KEYS_HELP, KILL_HELP, NAMES_HELP, SOURCES_HELP, html,
};
use crate::http::response::Response;

/// One help section: the panel's explanation, a worked example and the
/// failures to expect. All three are static HTML written here.
#[mvl::total]
fn topic(id: &str, title: &str, what: &str, example: &str, failures: &str) -> String {
    format!(
        "<h2 id=\"{id}\">{title}</h2><p>{what}</p>\
<h3>Worked example</h3>{example}<h3>When it goes wrong</h3><p>{failures}</p>\
<p class=\"asof\"><a href=\"/admin#{id}\">back to the rules</a></p>"
    )
}

const PROVISIONING: &str = "<h2 id=\"provisioning\">How a change reaches the server</h2>\
<p>Every rule on the rules page lives in one file, <code>sluis-policy.toml</code>, which is kept in git. \
The server reads it from <code>--policy &lt;path&gt;</code>, or from <code>$XDG_CONFIG_HOME/sluis/sluis-policy.toml</code>. \
There are three ways to change it:</p>\
<ul>\
<li><b>In git (the source of truth).</b> Edit the file, run <code>sluis server check --policy sluis-policy.toml</code> \
(exit 0 valid, 1 invalid, naming the file and line), commit and deploy the file. Run the check in the repository's CI.</li>\
<li><b>On the server:</b> <code>sluis admin exclude</code>, <code>allow-name</code>, <code>allow-source</code> and their <code>un…</code> twins edit the file as text and keep your comments.</li>\
<li><b>From this page:</b> the forms edit the same file in place with the same code, record who did it and why in the <code>decisions</code> log first, \
and refuse (409) when the file changed since the page was loaded. The file is then ahead of git: <b>commit it</b>.</li>\
</ul>\
<p>The running server reads the file again at the next request. <code>sluis server reload</code> does it at once and prints the diff, \
or the line a broken file fails at; a file that does not parse is refused and the policy in force stays. \
Keys and tables that do not exist are errors, so a typo never silently disables a rule.</p>\
<p><b>Rolling back:</b> <code>git revert</code> the commit and deploy, or edit the file back and run <code>sluis server reload</code>. \
A cut, an exclusion or an allowance made from this page is undone with its remove or Lift button. \
A block an administrator made with <code>sluis server block</code> is not in this file and stays until it is released.</p>";

/// The help page.
#[mvl::total]
pub fn help_response() -> Response {
    let body = [
        "<h1>admin help</h1><p class=\"asof\"><a href=\"/admin\">admin</a> · \
<a href=\"/admin/explain\">explain a version</a> · which checks exist: ADR-0026</p>".to_string(),
        PROVISIONING.to_string(),
        topic(
            "keys",
            "Keys",
            KEYS_HELP,
            "<pre>delay_days = 7\ncve_threshold = \"high\"\non_yanked = \"fail\"\n\n[security_fixes]\ndelay_hours = 24</pre>",
            "A value out of range (<code>delay_days</code> is 0 to 3650) or an unknown key stops the file from parsing. \
At start the server refuses to run; later the policy in force stays and the change is refused.",
        ),
        topic(
            "exclusions",
            "Exclusions",
            EXCLUSIONS_HELP,
            "<pre>[[exclude]]\nregistry = \"npm\"\nname = \"left-pad\"\nversions = \"&gt;=1.3.0 &lt;1.4.0\"\nreason = \"malicious release\"\ndate = 2026-09-30</pre>\
<p>Or <code>sluis admin exclude npm left-pad --versions \"&gt;=1.3.0 &lt;1.4.0\" --reason \"malicious release\"</code>.</p>",
            "A range the registry's syntax cannot read is refused (cargo ranges are comma-separated, npm ones space-separated with <code>||</code>). \
The same package and range twice is refused. Removing needs the range exactly as it was excluded.",
        ),
        topic(
            "allowed-names",
            "Allowed names",
            NAMES_HELP,
            "<pre>[[allow_name]]\nregistry = \"npm\"\nname = \"crossenv\"\nreason = \"our own fork\"</pre>",
            "Names shorter than six characters, names that differ in digits only and names in the popular package's own npm scope are never look-alikes, so they need no entry. \
Allowing a name does not lift an exclusion or an advisory.",
        ),
        topic(
            "allowed-sources",
            "Allowed sources",
            SOURCES_HELP,
            "<pre>[[allow_source]]\nname = \"tool\"\nsource = \"git+https://example.com/tool#abc\"\nreason = \"pinned and reviewed\"</pre>",
            "The source must match the lockfile's record exactly; a moved commit is another source. \
The repository's own workspace packages need no entry, a path that leaves the lockfile's directory does (source <code>path</code> for cargo).",
        ),
        topic(
            "internal",
            "Internal registries",
            INTERNAL_HELP,
            "<pre>[[internal]]\nregistry = \"npm\"\nnamespace = \"@acme\"\norigin = \"https://npm.internal.example\"\njurisdiction = \"NL\"</pre>",
            "The origin is <code>https://host[:port]</code> without a path. A name in the namespace is refused from any other origin, \
and when the internal registry is down the name does not fall back to the public one. This table is edited in git only.",
        ),
        topic(
            "kill-switch",
            "Kill switch",
            KILL_HELP,
            "<pre>[[cut]]\nregistry = \"pypi\"\nreason = \"incident 2026-10\"</pre>\
<p>Or use the form on the rules page; it writes the same table. <code>sluis server reload</code> shows the diff, \
and removing the table (or the Lift button) ends the cut.</p>",
            "A cut names exactly one of <code>registry</code>, <code>host</code> or <code>jurisdiction</code>. The same cut twice is refused. \
Cutting a registry does not touch your internal registries. Anything the mirror has not kept is refused until the cut is lifted, \
so builds that need a new version fail with a message naming the cut and its reason. Any signed-in admin can cut; there are no roles yet.",
        ),
    ]
    .concat();
    html(200, "admin help", &body)
}
