# Development and technical reference

[Back to the README](../README.md).

Built against [SDK v0.40.0](https://github.com/Silo-Server/silo-plugin-sdk/releases/tag/v0.40.0),
NetBird v0.86.1 (`client/embed`), and lego v5.9.0. It implements Silo's
`network_access_provider.v1` capability, and `auth_provider.v1` in `network`
mode for sign-in with NetBird identity. See Silo's
`docs/architecture/network-access.md` and `docs/architecture/server-discovery.md`.

The plugin follows the design of the
[Tailscale plugin](https://github.com/Silo-Community/silo-plugin-tailscale):
the same lifecycle, saved intent, proxy contract, discovery redirect, and
sign-in rules, adapted to NetBird.

## Build and verify

Requires Go 1.27.5 or later, Python 3.9 or later, and Make. CI uses Go 1.27.5
and Python 3.13. Run from this repository:

```sh
make check
make audit
make build
make dist VERSION=0.1.9
```

`plugin` is the local executable. `dist/` contains Linux amd64, Linux arm64,
and macOS arm64 archives. Each ZIP archive contains `plugin`, a manifest
carrying the executable's SHA-256 checksum, the plugin's license, and
`THIRD_PARTY_NOTICES.txt` with the license of every linked module. Packaging
verifies binary architecture, archive permissions, manifests, and checksums
before replacing `dist/`, and refuses a build that links NetBird's AGPL
server code or the test harness.

Binaries omit checkout paths and Git metadata. ZIP entries have fixed
timestamps, order, and permissions, so builds with the same source and
toolchain produce identical archives. CI builds twice and compares checksums.

`make audit` runs pinned govulncheck at symbol level on the plugin binary
(not on the test harness). Findings that only a NetBird release can fix are
listed in `scripts/known_vulnerabilities.json` with the reason; any other
finding fails, and so does a listed one that is no longer found. `go.mod`
raises `github.com/gopacket/gopacket`, `github.com/cilium/ebpf`, and
`github.com/pion/dtls/v3` above NetBird's versions for security fixes; the
end-to-end tests run with them. `make test-short` runs only the unit tests.

FreeBSD is not a target. NetBird's client imports
`golang.zx2c4.com/wireguard/wgctrl`, whose FreeBSD backend needs cgo, and Silo
plugins are built with `CGO_ENABLED=0`. The plugin never uses kernel WireGuard,
but the package must compile.

`go.mod` carries two `replace` directives that NetBird's own `go.mod`
requires (`github.com/cloudflare/circl` and `github.com/mailru/easyjson`).
Both point at published modules, which Silo's release workflow accepts. Keep
them in step with NetBird's `go.mod` when updating NetBird.

## Architecture

| File | Role |
| --- | --- |
| `main.go` | Serves the capabilities; replaces the provider on every `Configure`; keeps the host environment and upstream logs out. |
| `internal/netbird/config.go` | Parses and validates settings. Incomplete settings configure; `Problem()` reports them on connect. |
| `internal/netbird/provider.go` | Connect, Disconnect, status, saved intent, and the run loop. |
| `internal/netbird/node.go` | The embedded NetBird client in netstack mode. |
| `internal/netbird/enroll.go` | Saved identity, setup key, or device login link (OAuth 2.0 device flow). |
| `internal/netbird/network.go` | Joins the network, serves plain HTTP or HTTPS and discovery on the overlay, watches the node. |
| `internal/netbird/certs.go` | Optional HTTPS: manual certificates and ACME (DNS-01) issuance and renewal with lego. |
| `internal/netbird/proxy.go` | Reverse proxy to Silo's loopback listeners with the ingress headers. |
| `internal/netbird/identity.go`, `directory.go` | Sign-in with NetBird identity through the NetBird REST API. |
| `internal/netbird/checks.go` | **Check connection** in Silo's plugin settings. |
| `internal/nbtest` | Test-only NetBird control plane and test CA. |

### Node

Each host (the API host and every proxy) runs its own NetBird peer with
`client/embed` in netstack mode: WireGuard and the TCP/IP stack run in user
space inside the plugin process. The peer creates no network interface and
changes no routes, DNS settings, or firewall rules. Client routes, LAN access,
IPv6, and SSH are off; the peer only accepts connections to its own NetBird
address. The device name is the **Hostname** setting on the API host and
`<hostname>-proxy-<node id>` on proxies. NetBird appends `-1`, `-2`, … when a
name is taken; the status reports the DNS name NetBird assigned.

### Enrollment

1. A saved WireGuard key logs in as the existing peer.
2. If NetBird refuses it (peer deleted, or login expired), or there is none,
   a setup key enrolls a new peer. The plugin first confirms a refusal with
   management directly: a reverse proxy that answers 403 while NetBird is
   updated looks the same to the embedded client, but is retried instead.
3. Without a setup key, the plugin asks the management server for its device
   authorization flow and reports the login link as `awaiting_authorization`.
   The link expires after the identity provider's lifetime; Connect requests a
   new one.

The new key is saved to instance state before the peer starts, so a crash
cannot leave a registered peer whose key is lost. While an older identity is
saved, the new key is stored beside it as pending and replaces it only once the
new peer runs, so a rejected setup key never costs the old identity. A rejected setup key or a
declined login is a terminal error; network and management outages are
retried with backoff up to five minutes, and the status says when.

A peer enrolled through the login link is subject to NetBird's login
expiration. When the management server reports that the login is needed, the
plugin closes its listeners and enrolls again, which shows a new link. Setup
key peers do not expire.

### Certificate modes

The **Certificate** setting selects how the plugin serves Silo's listeners on
the peer's NetBird address. Proxies expose only their API listener. Every
listener must open before the status becomes `connected`.

- **None (default).** Plain HTTP over NetBird. API 80, Jellyfin 8096,
  Audiobookshelf 13378 by default, honoring host-provided ports. The reported
  origin is `http://<NetBird address>`. WireGuard already encrypts traffic
  between peers, so no domain, DNS provider, or certificate is needed. Silo's
  native apps are not verified against a plain HTTP origin; some mobile apps
  may require HTTPS.
- **HTTPS (`acme` or `manual`).** Every listener is served over TLS: API 443,
  Jellyfin 8096, Audiobookshelf 13378 by default, honoring host-provided
  ports. The reported origin is the HTTPS API origin on the peer's NetBird DNS
  name.

NetBird issues no certificates, so the HTTPS modes need a name a public CA can
validate: the peer's NetBird DNS name under the account's own custom DNS
domain.

- **ACME.** lego obtains an ECDSA P-256 certificate over DNS-01 with the
  configured provider. The account key, its registration, and the certificate
  are saved per host in instance state. A certificate is renewed when a third
  of its lifetime is left; a failed renewal keeps the valid certificate and
  retries hourly, backing off to twelve hours. A rename issues a certificate
  for the new name with the same account. Every provider setting is passed
  explicitly, so no `LEGO_*` or provider environment variable on the host
  changes the result; `main` also removes them.
- **Manual.** The pasted chain must match its key and cover the node's name;
  a certificate that expires within 14 days logs a warning, and an expired one
  is an error.

In the HTTPS modes the node joins NetBird before the certificate is ready.
While it is missing, the status reads "Joined NetBird; HTTPS is not ready"
with the reason, and issuance is retried with backoff up to 30 minutes. Errors
from lego and DNS providers are mapped to fixed messages, so no token or
upstream text reaches Silo. In plain HTTP mode no certificate is involved.

### Discovery

With **Discovery** on (the default), Silo apps probe `http://silo/`; NetBird
DNS completes the short name with the account's domain.

- **Plain HTTP mode.** The API listener is already on port 80, so it answers
  the probe itself. No redirect exists.
- **HTTPS modes.** The API host also listens on plain HTTP port 80 of its
  NetBird address and answers `GET` and `HEAD` with a `307` redirect to its
  HTTPS API origin, keeping path and query. The redirect never proxies to
  Silo, refuses other methods, builds its target from the node's own origin,
  and is skipped when a Silo listener uses port 80. A node that cannot open
  port 80 still connects and retries every 30 seconds.

### Proxy

Requests keep their Host header, which must name this node: its NetBird
address, its full NetBird DNS name, or that name's first label. Any other
name gets `421 Misdirected Request`. Without this check, a page whose domain a
DNS rebinding attack points at the node would share an origin with Silo in a
NetBird user's browser, and its requests would carry that user's device
identity into network sign-in; plain HTTP has no certificate to stop it.

The proxy replaces forwarding metadata with
`X-Forwarded-Proto` (`http` in plain HTTP mode, `https` in the HTTPS modes),
`X-Forwarded-For: <peer address>`, and the host's
`X-Silo-Ingress-Token`. It adds `X-Silo-Ingress-Peer` only when the source is
a NetBird peer and the request carries no relay headers (`Forwarded`,
`X-Forwarded-*`, `Via`, `Netbird-*`, `X-Netbird-*`). Ranges, streaming, and
WebSocket upgrades use Go's reverse proxy without a write timeout.

### Sign-in

`AuthenticatePeer` maps the peer address Silo passes to a NetBird peer through
a cached (15 s) snapshot of the account from the REST API: peers, users,
routes, and network routers. The subject is `<API host>|<user ID>`, so the same
user on another NetBird server is a different identity. Email is passed
without `email_verified`. Refusals and roles are described in the README.
`CheckAccount` re-checks the user and whether they still have a device that
may sign in. API outages answer `UNAVAILABLE`, which Silo treats as "keep the
session", never as a sign-in.

The plugin never links NetBird's management code; it uses
`shared/management/client/rest` and the public API types.

## Security and state

- The WireGuard private key, ACME account and certificate, and the saved
  connection intent live in Silo's encrypted per-installation, per-host
  instance state. NetBird runs without a config or state file; the plugin
  writes no files. A test runs the built binary and checks its home, temp, and
  working directories stay empty.
- Setup key, DNS API token, TSIG secret, TLS private key, and NetBird API token
  are `writeOnly` secrets in the manifest.
- `NB_*`, `NETBIRD_*`, and `LEGO_*` variables are removed at start, so the
  host's environment cannot redirect enrollment or certificate issuance.
  NetBird's and lego's logs are discarded; provider logs carry fixed messages.
- On macOS, NetBird's embedded client applies a NetBird MDM profile installed
  on the machine (`/Library/Managed Preferences/io.netbird.client.plist`), as
  the NetBird app would. Such a profile, pushed by an organization's device
  management, can override the management URL and other settings. Linux has
  no such channel.
- NetBird's SSH server, remote jobs, and server routes stay off; the peer
  accepts connections only to the plugin's own listeners.
- The ingress token stays in memory. Proxy targets must be loopback addresses.
- Status errors are fixed texts. Login links appear only in
  `awaiting_authorization`.

## Licensing

The plugin is MIT. NetBird's repository is BSD-3-Clause except `management/`,
`signal/`, `relay/`, `combined/`, and `proxy/`, which are AGPL-3.0. The plugin
binary links only BSD-licensed NetBird packages. `TestPluginLinksNoAGPLPackages`
and `scripts/dist.py` both refuse a build that links an AGPL package.

The tests start NetBird's management and signal servers in process through
`internal/nbtest`, which links AGPL code. That code is used only by tests and
is never part of a release.

`internal/nbtest/store.sql` and parts of `internal/nbtest/controlplane.go` come
from NetBird's BSD-3-Clause client tests; their license is in
`internal/nbtest/LICENSE.netbird`.

The shared release workflow publishes bare binaries, so the `licenses` job in
`release.yml` runs `make notices` and attaches `THIRD_PARTY_NOTICES.txt`: the
plugin's license and that of every module linked on any platform.

## Validation scope

`make check` runs, with the race detector:

- Unit tests for configuration, lifecycle, saved intent, enrollment (setup
  key, saved identity, refused identity, device flow with a fake identity
  provider, rejected keys, retries), certificate sources, proxy headers,
  discovery, sign-in decisions, and the REST directory against a fake API.
- A NetBird network in process (`internal/nbtest`): management and signal
  servers, the plugin's peer, and a second peer acting as a phone. The phone
  fetches Silo over the overlay; the test checks headers, relays, discovery,
  and a restart with the saved identity and no setup key.
- ACME against Pebble, Let's Encrypt's test CA, in process, with an RFC 2136
  name server that requires TSIG: registration, DNS-01 validation, issuance,
  record cleanup, reuse after restart, rename, and a refused update.
- The built binary under go-plugin with a fake Silo host: configure, connect,
  a request from a peer, restart without setup key, disconnect, no files written,
  and no `NB_*` variable honored.

Not covered by automated tests:

- NetBird Cloud and a real self-hosted NetBird with an identity provider; the
  device login link against a real identity provider; login expiration.
- Let's Encrypt itself and the Cloudflare, Hetzner, and deSEC APIs.
- A real Silo server and its apps: sign-in, playback, seeking, WebSockets,
  Jellyfin and Audiobookshelf clients, proxy nodes, discovery from the apps,
  and whether Silo's native apps accept a plain HTTP origin.
- NetBird relayed connections (only direct connections run in the tests).

## Releases

Releases run only from a pushed tag. Bump `version` in `manifest.json` and the
`VERSION` default in the Makefile, merge that to `main`, then tag the merged
commit `vX.Y.Z` and push the tag. `.github/workflows/release.yml` calls Silo's
shared `plugin-release.yml`, which checks the tag against `manifest.json` and
`main`, builds `plugin-<os>-<arch>` for the platforms in the manifest, signs
them with a GitHub artifact attestation, and publishes them with
`checksums.txt` and `plugin.sigstore.json`.

The `notes` job then replaces the release text with the commit subjects since
the previous tag, grouped by Conventional Commit type (`feat`, `fix`, `deps`,
`docs`, everything else under Other) by `scripts/release_notes.py`, with a
comparison link. Write commit subjects for that reader. The `notify-catalog`
job asks the [Panda260 plugin catalog](https://github.com/Panda260/silo-plugins)
to list the release at once when the `CATALOG_DISPATCH_TOKEN` secret is set;
otherwise the catalog finds it within the hour.

After a stable release (no `-suffix`), the workflow's `index` job downloads the
newest stable release, checks the binaries against `checksums.txt` and the
signature, and commits `repository.json` to `main` with
`scripts/repo_index.py`, rebasing and retrying if `main` moved meanwhile.
Silo servers that added the repository's raw URL read that file to install the
plugin and offer updates. Indexing the newest release rather than the tag
that started the run means queued runs cannot leave an older version listed,
and the script never replaces a newer version with an older one. Silo fetches
the raw URL without credentials, so the repository must be public.

When a commit on `main` changes the NetBird version in `go.mod`, usually a
merged Dependabot pull request, `.github/workflows/auto-release.yml` runs
`make check` on that commit and, only if it passes, raises the
patch version with `scripts/bump_version.py`, commits it, and pushes the tag,
so the new NetBird client reaches Silo servers as a plugin update. It pushes
with the write deploy key in the `RELEASE_DEPLOY_KEY` secret, because pushes
made with `GITHUB_TOKEN` start no workflows; without the secret it only logs
the release it would make. `scripts/bump_version.py [X.Y.Z]` also does a manual
bump.

To verify a download:

```sh
gh attestation verify plugin-linux-amd64 \
  --bundle plugin.sigstore.json \
  --repo <owner>/silo-plugin-netbird \
  --cert-identity https://github.com/Silo-Server/.github/.github/workflows/plugin-release.yml@refs/heads/main \
  --source-ref refs/tags/vX.Y.Z \
  --deny-self-hosted-runners
```

For the plugin catalog, the repository must live in the `Silo-Community`
organization and meet its approval policy; the module path and manifest links
then move there.
