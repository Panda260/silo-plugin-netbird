# NetBird for Silo

Access Silo through your NetBird network, without exposing it to the internet. The plugin runs its own NetBird peer inside the Silo process: no NetBird daemon on the server, no port forwarding, and no changes to the server's routes, DNS, or firewall.

Works with NetBird Cloud and self-hosted NetBird. By default Silo is served over plain HTTP on the peer's NetBird address, so you need no domain, DNS provider, or certificate. HTTPS is optional.

## How it works

The plugin joins your NetBird network as a peer named after the **Hostname** setting and serves Silo's listeners only on that peer's NetBird address. Phones, TVs, and computers running the NetBird app reach Silo at `http://<NetBird address>`, for example `http://100.92.0.10`. Nothing is opened on the server's LAN or public addresses.

Traffic between NetBird peers is already encrypted by WireGuard, so plain HTTP over NetBird is not readable on the network. In this default mode (**Certificate** set to **None**), the API listener is on port 80, Jellyfin stays on 8096, and Audiobookshelf on 13378, all plain HTTP (for example `http://100.92.0.10:8096`). **Discovery** is the API itself on port 80, so Silo apps find the server by its short hostname without a redirect.

If you want HTTPS, for example because an app refuses plain HTTP, see [Optional: HTTPS](#optional-https). NetBird issues no certificates, so the plugin brings its own: from Let's Encrypt over a DNS challenge, or one you paste in. It then serves `https://<hostname>.<your NetBird DNS domain>`.

Every device that should reach Silo needs the NetBird app and must be allowed to reach the Silo peer by your NetBird access policies. The plugin cannot install or configure NetBird on other devices.

Not verified: whether Silo's own native apps accept a plain HTTP origin. Some mobile apps require HTTPS. Browsers, Jellyfin clients, and Audiobookshelf clients normally work over HTTP. If an app refuses the server, switch to HTTPS.

## Requirements

- A Silo server with network-access plugin support.
- A NetBird account, on NetBird Cloud or self-hosted.
- An access policy that lets your devices reach the Silo peer on TCP 80, and on the ports of Silo's compatibility listeners if they are on (8096 and 13378 by default). NetBird's default policy allows all traffic between peers.
- Only for [optional HTTPS](#optional-https): a **custom DNS domain** for your peers that you own, and, for automatic certificates, a DNS provider that supports it.

## Install

1. In Silo's admin area, open **Plugins**, select **Add** under **Repositories**, give it a name such as **Panda260**, and enter the URL of the [Panda260 plugin catalog](https://github.com/Panda260/silo-plugins), which lists this plugin with the others by the same author:

   ```text
   https://raw.githubusercontent.com/Panda260/silo-plugins/main/manifest.json
   ```

   To add only this plugin, use its own index instead:

   ```text
   https://raw.githubusercontent.com/Panda260/silo-plugin-netbird/main/repository.json
   ```

2. Install **NetBird** from that repository. Silo downloads the binary for its platform, checks its checksum, and offers new releases as updates. Silo's **Check Plugin Updates** task looks for them every 24 hours; set the plugin's update policy to install them automatically.

Available for Linux amd64, Linux arm64, and macOS arm64. The plugin is not in Silo's approved community catalog yet.

To install manually instead, download `plugin-<os>-<arch>` from a [release](https://github.com/Panda260/silo-plugin-netbird/releases) and [verify its signature](docs/DEVELOPMENT.md#releases), or [build the plugin](docs/DEVELOPMENT.md#build-and-verify) and extract the ZIP, then upload the `plugin` executable in Silo's plugin settings. A manual upload is not linked to the repository and does not update itself.

## Setup

1. Create a **reusable setup key** in the NetBird dashboard (recommended). Peers enrolled with a setup key never need to log in again. Optionally give the key an auto-assigned group, such as `silo`, to target the Silo peer in access policies.
2. Install the plugin from its repository (see [Install](#install)).
3. Enable the plugin and fill in:
   - **Management URL**: keep `https://api.netbird.io:443` for NetBird Cloud; enter your management address for self-hosted NetBird.
   - **Hostname** and **Setup key**.
   - Leave **Certificate** on its default, **None (plain HTTP over NetBird)**. The **HTTPS (optional)** section is collapsed by default.
4. Select **Check connection** to check the management server, the settings, and the NetBird API token.
5. Save, then select **Connect** in **Settings > Network Access**. Without a setup key, the status shows a NetBird login link: open it and approve the device. NetBird Cloud and self-hosted setups with an identity provider that supports the device flow offer this; others need a setup key.
6. Open the reported URL (`http://<NetBird address>`) from a device running NetBird. With **Discovery** on, Silo apps on your NetBird network also find the server by its short hostname. NetBird appends a number when the name is taken, for example by an old peer after a reinstall: check the hostname in the reported status and remove stale peers in the dashboard.

A peer that logged in with the link, rather than a setup key, is subject to NetBird's login expiration. When the login expires, the status shows a new login link.

### Optional: HTTPS

Use HTTPS if an app refuses a plain HTTP origin, or if you want a trusted name instead of an IP address. It needs:

- A **custom DNS domain** for your peers that you own, set in the NetBird dashboard settings, for example `nb.example.com`. The default `netbird.cloud` (or `netbird.selfhosted`) domain cannot get a public certificate. The name only needs to exist in NetBird's DNS; you publish no address records for it.
- For automatic certificates, the DNS provider that hosts the domain must be Cloudflare, Hetzner, deSEC, or a server that accepts RFC 2136 dynamic updates (BIND, PowerDNS, Knot, Technitium, and others).
- An access policy that lets your devices reach the Silo peer on TCP 443, on TCP 80 if **Discovery** is on (port 80 then redirects to the HTTPS origin), and on the ports of Silo's compatibility listeners if they are on (8096 and 13378 by default).

To set it up:

1. Set your own DNS domain in the NetBird dashboard settings.
2. In the plugin settings, open **HTTPS (optional)** and set **Certificate**: choose **Obtain automatically**, then the DNS provider and its API token. Or choose **Use my certificate** and paste a certificate and key for `<hostname>.<your domain>` or `*.<your domain>`.
3. Save and connect. The API listener moves to port 443, Jellyfin and Audiobookshelf are served over TLS too, and the reported URL is `https://<hostname>.<your domain>`.

The first certificate takes up to a few minutes while the DNS record propagates. The status reads "Joined NetBird; HTTPS is not ready" until it is issued, and names the problem if issuance fails. Certificates renew on their own when a third of their lifetime is left; a failed renewal keeps the current certificate and retries.

## Sign in with NetBird

People whose device reaches Silo over NetBird can sign in as the device's owner, with no password: a TV with NetBird gets a "Continue as" button. To turn it on:

1. In the NetBird dashboard, create a service user and a personal access token for it. The token must be able to read peers, users, routes, and networks.
2. Enter the token as **NetBird API token** in the plugin's **Sign in with NetBird** section.
3. Turn on **Settings > Sign-in > Network sign-in** in Silo (Silo with network identity sign-in support is required).

- **Who can sign in.** By default, every device a person owns. Set **Sign-in group** to allow only devices in that NetBird group. Devices without an owner, such as peers enrolled with a setup key, never sign in this way. Neither do devices that await approval, devices whose login expired, blocked users, users pending approval, and service users.
- **Roles.** With **Admin group** set, people with a device in that group sign in as Silo admins and everyone else as regular users. Anyone who can put a device into the admin group, for example by enrolling it with a setup key that assigns the group, can make themselves a Silo admin. Without an admin group, roles are left to Silo. When an account also signs in through Silo's main sign-in provider (OIDC or LDAP), that provider sets its role instead.
- **Removal.** Someone whose user is blocked or deleted in NetBird, or who loses access to the Silo peer, can no longer sign in, and Silo signs their sessions out at its next access re-check.
- **Shared devices.** Everyone using a device signs in as its owner, with that person's role. Enroll shared TVs as someone without admin rights; Silo profiles keep the household's watching apart.
- **Relays.** A device that forwards other people's traffic to Silo under its own NetBird address (a reverse proxy, a NAT or Docker host) would make everyone behind it look like its owner. Requests that carry forwarding headers (`X-Forwarded-For`, `Forwarded`, `Via`, and NetBird's own) get no "Continue as" button. A plain TCP forwarder shows none of these: keep such devices out of the sign-in group.
- **Routing peers.** NetBird masquerades routed traffic by default, so traffic from a whole network arrives under the routing peer's address. Devices that route a network or act as a network router therefore cannot sign in. Set **Routing peers** to **Can sign in** only if your routers never masquerade traffic toward Silo. Exit nodes are not affected.

## Limitations

- FreeBSD is not supported: NetBird's client needs cgo on FreeBSD, and Silo plugins are built without it.
- The plugin does not set up NetBird on Silo's clients. Each device needs the NetBird app, signed in to your NetBird network.
- Plain HTTP, the default, is untested with Silo's native apps, and some mobile apps require HTTPS. Switch to [HTTPS](#optional-https) if an app refuses the server.
- In a browser, plain HTTP is not a secure context. Silo's web app then falls back from its WebCodecs player to transcoding more often, and features that need a secure context, such as ebook annotations, can fail. Use [HTTPS](#optional-https) for the web app.
- Silo apps that find the server by its short name save `http://<hostname>` in plain HTTP mode; that name resolves only through NetBird's DNS.
- The NetBird peer runs in user space. It does not route other networks or act as an exit node, and it does not change the server's DNS.

[Developer documentation](docs/DEVELOPMENT.md)

## Maintenance

This is a community plugin maintained by [Panda260](https://github.com/Panda260). Use [GitHub Issues](https://github.com/Panda260/silo-plugin-netbird/issues) for support and bug reports. Security reports should follow [`SECURITY.md`](SECURITY.md).

## Credits

- [silo-plugin-tailscale](https://github.com/Silo-Community/silo-plugin-tailscale) by Silo-Community (MIT): this plugin is based on its design and parts of its code.
- [NetBird](https://github.com/netbirdio/netbird) by NetBird GmbH and contributors: the embedded client (BSD-3-Clause).

## License

Licensed under the [MIT License](LICENSE). `THIRD_PARTY_NOTICES.txt` holds the licenses of all linked dependencies, including NetBird's BSD-3-Clause client. It is attached to each release after v0.1.8 and included in the archives built with `make dist`.

NetBird is a trademark of its owner. This plugin is not affiliated with or endorsed by NetBird GmbH or by the Silo project.
