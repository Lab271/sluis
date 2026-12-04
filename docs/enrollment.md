# Enrolling a machine, and cleaning up

A machine joins sluis with a one-time invitation and leaves by being revoked.
The server also serves this guide, short, at `/help` with no sign-in: a machine
that has just been handed an invitation has no certificate and no session yet.
Background and the CA layout are in [mtls.md](mtls.md).

## Enroll

**Once, on the server** (turns enrollment on; skip if `/admin/invitations` already works):

```sh
sluis server init-enroll --root-ca ca.pem --root-key ca.key --dir ./tls
# add the two lines it prints (enroll-ca, enroll-ca-key) to server.toml, restart
```

**Per machine, on the server.** Mint an invitation with the Invitations form
in the admin area, or:

```sh
sluis admin enroll --for build-agent-7 --url https://sluis.example.org:7273
# sluis-invite:https://sluis.example.org:7273#<fingerprint>:<secret>
```

It is single-use and valid for 6 hours (`--ttl`, at most 24h). The secret is
shown once; if it is lost, withdraw it and mint another.

**On the machine:**

```sh
sluis login --code 'sluis-invite:...'    # or --code - (stdin), or $SLUIS_INVITE
sluis status                             # certificate expiry, last renewal
sluis setup                              # point cargo, npm, uv, pip and go at the proxy
```

Prefer `--code -` or `$SLUIS_INVITE` to the token on the command line, where
`ps` shows it. `sluis login` checks the server's CA against the fingerprint in
the invitation before it sends the secret.

A proxy can enroll itself in one step: `sluis proxy --server URL --enroll-token -`
(or `env`). With `--no-cache` the key and certificate stay in memory and nothing
is written, so there is nothing to clean up on that machine.

The certificate lasts 7 days and `sluis proxy` renews it half way through.

## Clean up on the server

```sh
sluis admin enroll --list              # invitations: pending, used, expired (never the secret)
sluis admin enroll --withdraw ID       # an unused invitation no longer redeems
sluis admin clients                    # enrolled clients, expiry, last issue, who enrolled them
sluis admin revoke NAME                # shuts the client out at its next connection
sluis admin enroll --for NAME --reenroll   # a revoked name enrolls again, only on purpose
```

The admin area does the same: Invitations has Withdraw, Clients has Revoke.
Revoking is what ends a machine's access. A client that is only deleted from
its own disk still holds a valid certificate until it expires.

## Clean up on the machine

Revoke it on the server first, then:

```sh
sluis setup --undo                     # restore the package managers' own configuration
brew services stop sluis               # or stop the proxy you started by hand
sluis-menubar uninstall                # macOS menu bar plugin; SwiftBar itself stays
sluis logout                           # delete the key, certificate, CA, snapshot key and record
```

`sluis logout` removes `client.key`, `client.pem`, `server-ca.pem` and
`enrolled.json` from `~/.local/share/sluis` and `server.pub` from
`~/.local/state/sluis` (both follow `$XDG_DATA_HOME` and `$XDG_STATE_HOME`). It
refuses while a proxy listens on port 7271 (`--port N` if yours is elsewhere),
and it does not tell the server: only the revoke above ends the certificate.
`~/.local/state/sluis/log` holds the machine's own logs; keep or remove it as
you like.

## When it goes wrong

| You see | Why | Do |
|---|---|---|
| The invitation is refused | Expired, already used, withdrawn or mistyped; the server answers the same for all four on purpose. | Mint a new one. |
| Too many tries | Ten attempts per address per 15 minutes. | Wait, then use a fresh invitation. |
| `was revoked: enroll it again only on purpose` | The name was revoked. | `--reenroll`, or pick another name. |
| `is already enrolled` | The name is live, or has an unexpired invitation. | Revoke or withdraw it, or pick another name. |
| Fingerprint mismatch | The server's CA is not the one the invitation names. | Do not continue; ask whoever sent the invitation. |
| `certificate expired` in `sluis status` | The proxy was off for more than the certificate's life. | Revoke, then enroll again. |
