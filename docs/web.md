# The statistics page

A read-only page of aggregate numbers, so a first deployment has something to
look at and a health check. It shows artifacts by state and ecosystem,
artifacts served and refused in the last 24 hours, advisories per ecosystem,
the policy digest, the last snapshot time and what the kill switch cuts. It
never shows package names, users or IPs. A figure a mode cannot know is left
out, not shown as zero. The numbers are cached for 30 seconds.

`GET /` is HTML, `GET /stats.json` the same numbers as JSON. Any other method
is refused. The page is a placeholder until Okta sign-in (E9).

| Command | Flag | Default | Access |
|---|---|---|---|
| `sluis server` | `--web ADDR` | `127.0.0.1:7274` | none: restrict it at the network (below) |
| `sluis dev` | `--web ADDR` | `127.0.0.1:7275` | the per-user token: `http://127.0.0.1:7275/<token>/` or an `Authorization` header |

`ADDR` must be loopback; anything else is refused at startup (ADR-0022).
sluis never binds ports 80 or 443.

## Caddy in front of `sluis server`

Caddy takes 80 (redirect and ACME HTTP-01) and 443 (Let's Encrypt), and
proxies to the loopback listener:

```
sluis.example.com {
    reverse_proxy 127.0.0.1:7274
}
```

Until Okta exists, let only the administrator's address reach port 443 in the
security group. Ports 7272 (data plane, mTLS) and 7273 (control plane) are
sluis's own; see [mtls.md](mtls.md).
