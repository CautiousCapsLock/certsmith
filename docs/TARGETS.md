# Windows servers, Linux servers and more appliances as targets: plan

Draft, 2026-11-19. A proposal, not a description of what exists. Nothing here is built yet.

## 1. Short answer

CertSmith grows three new families of target, in this order of priority:

1. **Windows and Linux servers**, for their basic functions: on Windows the IIS sites, the other HTTPS listeners and
   Remote Desktop; on Linux the web servers (nginx, Apache) and a custom option for anything that reads certificate
   files.
2. **Other Fortinet products**, which reuse what the FortiGate target already does.
3. **Network appliances**, lower priority: Aruba Instant clusters, Ruckus wireless controllers, SonicWall firewalls
   and Aruba ClearPass.

Each follows the same two steps as the FortiGate target today: install the certificate, then **select it for use**.
The user sees what on the device holds a certificate (a site, a listener, a service), ticks the ones to switch, and
CertSmith switches them, checks what is served, and undoes the change if the check fails.

**How CertSmith talks to a device**, in order of preference:

1. the device's **documented HTTPS API** (all appliances, where one exists);
2. **SSH** (an open standard), for servers and for appliances without a usable API.

Nothing proprietary: no WinRM (Microsoft's remote-management protocol; Windows Server 2019 and later include OpenSSH),
no vendor SDKs, no agent on the servers in the first phases.

Most of the work is shared groundwork rather than individual targets: an SSH connection recorded in the same call log
as HTTPS, SSH host-key pinning, a generated key pair per target, one "where is this certificate used" panel for every
target, a step runner with undo, and certificate checks that understand RDP and mail protocols.

Servers are reached **without giving CertSmith a free shell**: it runs a small fixed helper (a script on Linux, a
PowerShell script on Windows) whose actions are fixed, and on Linux the services it may touch are listed on the host
itself. A compromised CertSmith could replace certificates on services the admin approved, and nothing more.

## 2. What exists today (the part we build on)

- `plugin.Target`: `Descriptor`, `Test`, `Deploy`; optional `Discoverer`, `Prober` (`internal/plugin/plugin.go`).
- Forms are drawn from descriptors; secret fields are sealed with AES-GCM (`internal/secret`), round-trip as
  `********`, and plaintext never returns to the browser.
- Every HTTPS call goes through `httpClient`, which records it in the target's call log; `trace_test.go` checks that
  each call sent is documented in `Calls` and each documented call is sent.
- TLS trust: `pin_sha256` plus `_trusted_sha256` (the certificate CertSmith last deployed), with a "trust this
  certificate?" dialog.
- FortiGate: a static capability table produces the "Use this certificate for" tick boxes; disruptive capabilities
  run last; each change is pushed on a stack and undone in reverse on failure; only prefixed, unreferenced
  certificates are pruned. ZTNA adds `Discover`, and the chosen entries are stored in a hidden field.
- Engine: deploy with a fixed 5-minute timeout, then a TLS probe of `verify` plus `DefaultProbes`.

Gaps for the new targets: the call log is HTTP-shaped (no exit code); trust is TLS-only; plugins cannot keep state
between runs (previous bindings) or generated material (a key pair); Discover is FortiGate-only in the UI; rollback is
per-plugin; probes are raw TLS only; the deploy timeout is fixed.

## 3. Shared groundwork (phase 0)

### 3.1 Transports: `internal/transport`

| Transport | Used by | Notes |
|---|---|---|
| HTTPS | appliances | today's `httpClient`, moved unchanged |
| SSH | Linux, Windows, appliances without a usable API | `golang.org/x/crypto/ssh`, already a dependency. Commands are fixed templates with validated arguments, never assembled from free text. Files and secrets travel on **stdin**, never in arguments (they would show in process lists and Windows' process-creation log) |

No SFTP: writing through the helper on stdin needs no extra dependency, works under sudo, and avoids a staging
directory (and its symlink races).

The call log gains `Proto` (`https`, `ssh`) and `Exit`. An SSH call is logged as its template name (for example
`helper install nginx`), never its stdin. `CallDoc` gains `Proto`, and the documented-calls test covers SSH too.

### 3.2 Identity pinning

A general `IdentityError{Kind: tls|ssh, Fingerprint, …}` replaces the TLS-only trust error. For SSH the host-key
callback captures the offered key in the error, so there is no second connection. The key is pinned in a hidden
`host_key` field (`SHA256:…`); a changed key is a hard failure, never a silent re-trust. The dialog shows the
fingerprint and the command to check it on the host (`ssh-keygen -lf <host key>.pub`, the same on Windows).
Pasting a `known_hosts` line instead of trusting on first use is also accepted.

### 3.3 Generated credentials

`POST /api/targets/keygen` makes an Ed25519 key pair and returns the public `authorized_keys` line and the private key
already sealed, so it never reaches the browser in clear. Two new field types: `generated` (generate/regenerate
button) and `copy` (read-only, with a copy button). The suggested line is
`restrict,from="<CertSmith address>",command="<helper>" ssh-ed25519 … certsmith@<host>`. Password login stays as a
fallback for appliances that only offer it.

### 3.4 Bindings: one model for "select it for use"

```go
type Inventorier interface { Inventory(ctx, cfg) (*Inventory, error) }   // read-only
type Inventory struct { Facts map[string]string; Bindings []Binding; Notes []string }
type Binding struct {
    ID, Group, Label, Where string  // "iis:Default Web Site:443:www.example.com"
    Current    *CertRef             // what it serves now: subject, names, expiry, fingerprint
    Probe      string               // "443", "rdp:3389", "smtp+starttls:25"
    Disruptive bool                 // restarts a service or drops sessions; runs last, needs opt-in
}
```

The ticked bindings are stored as `id;expected-current` lines in one hidden `bindings` field (generalising today's
`ztna` field). A binding that has vanished since it was chosen is refused, not guessed. `Probe` feeds `DefaultProbes`
automatically. One generic panel in the UI replaces the ZTNA-specific one: rows grouped by service, the current
certificate, a warning when the new certificate does not cover the name, and a "disruptive" badge. FortiGate moves to
it later; its static tick boxes keep working meanwhile. Appliances with a fixed set of usages (management, portal,
RADIUS) can keep static tick boxes and fill `Current` from Discover.

### 3.5 Steps, state and rollback

```go
type Step struct { Name string; Changes, Disruptive bool; Apply, Undo, Verify func(ctx) error }
type Stepper interface { Steps(ctx, cfg, b) ([]Step, error) }
```

`plugin.RunSteps` applies steps in order (disruptive ones last), verifies each, and undoes completed steps in reverse
on failure. That is FortiGate's rollback, made generic. It also gives a **Preview deployment** button (list the steps,
change nothing). A new `Target.State` map, written by plugins and not part of the configuration (so it never disarms
a target), keeps the previous thumbprints and paths: that enables **Revert to previous** after the fact, and safe
pruning (remove an old certificate only if CertSmith installed it *and* nothing still uses it). `Descriptor` gains
`DeployTimeout` for targets that restart slow services.

### 3.6 Probes

`ProbeAddr` gains schemes: `rdp` (the RDP negotiation that comes before TLS), `smtp+starttls`, `imap+starttls`,
`ldap+starttls`. Periodic checks stay probes, not remote logins, so they do not fill the hosts' authentication logs.

### 3.7 Certificate formats

PFX already exists (go-pkcs12; use the 3DES profile for Windows Server 2016, AES for 2019 and later). Add an encrypted
PKCS#8 key for devices that only accept an encrypted key. Key type becomes a per-target preference with a warning:
several appliances and some Windows services are RSA-only.

### 3.8 Commands policy

`CERTSMITH_ALLOW_COMMANDS` keeps its meaning (local commands only). Built-in remote actions need no switch: they are
fixed and reviewed, the equivalent of a write-capable API token. A free-form remote command (the Linux "custom"
option's reload command) needs a new `CERTSMITH_ALLOW_REMOTE_COMMANDS`, documented in README, REFERENCE and SECURITY.

## 4. Linux servers

### 4.1 Connection and privilege

SSH as a dedicated `certsmith` user with the generated key. On the host, one root-owned helper,
`/usr/local/sbin/certsmith-install`, a short POSIX shell script that CertSmith ships (and shows with its SHA-256) and
the admin installs once. Its actions are fixed: `check`, `discover`, `install <recipe>`, `rollback <recipe>`. The
recipes it obeys (paths, owner, mode, test and reload commands) live on the host in `/etc/certsmith/recipes.d/`,
root-owned; CertSmith generates them for copy and paste. Two ways to authorise it:

```
# /etc/sudoers.d/certsmith  (check with visudo -cf)
Defaults:certsmith !requiretty, env_reset
certsmith ALL=(root) NOPASSWD: /usr/local/sbin/certsmith-install
```

or a forced command on a root key (`restrict,command="/usr/local/sbin/certsmith-install --ssh"`) for hosts without
sudo. Alpine uses `doas`. The help text warns against the common sudoers mistakes: wildcards (they match spaces),
`tee`/`cp`/`install` with free arguments, `systemctl *`, `nginx -c *`.

### 4.2 Deploy

1. Connect, check the pinned host key; `helper check <recipe>` (version, recipe present, paths writable).
2. `helper install <recipe>` with the bundle on stdin. For each file: back up to `<file>.certsmith-prev`, write a temp
   file **in the same directory**, set owner and mode, `restorecon` on SELinux hosts, rename into place.
3. Run the recipe's test (`nginx -t`); on failure restore and stop without reloading. Otherwise reload (not restart
   where the service allows it).
4. CertSmith probes each binding and compares the served leaf with the bundle; on a mismatch `helper rollback`.

Default to **overwriting the files the service already uses** rather than editing its configuration: no config
changes, no AppArmor surprises, and rollback is a file restore.

### 4.3 Services (recipes are data)

| Phase | Services |
|---|---|
| 1 | nginx, Apache httpd, Custom (file paths, format, owner and mode, test command, reload command) |
| Later, on request | HAProxy (combined PEM), Postfix, Dovecot, Cockpit, Webmin, Grafana, GitLab, Tomcat and Java keystores, PostgreSQL, MySQL |
| Detect and warn | Caddy, and anything with its own Let's Encrypt client switched on: it would overwrite our files |

A recipe is `{files: [{path, format, owner, mode}], test, reload, verify, distro overrides, discover}`, with formats
`cert`, `chain`, `fullchain`, `key`, `combined`, `pkcs12`. Adding a service is a table entry, not code.

### 4.4 Discover

Without privilege: running services, listening ports, readable configuration, and the **certificate** files it
references (never keys), so the panel can say "example.com is served with a certificate expiring 12 December". With
the helper: `nginx -T`, `apachectl -S`. Prefer these dump commands over parsing configuration by hand. The user ticks
what to adopt; CertSmith produces the recipe file and the sudoers line.

## 5. Windows servers

### 5.1 Connection

**OpenSSH**, the same transport as Linux: an optional Windows feature on Server 2019 and 2022, present but switched
off on 2025, and a separate (Microsoft-published) download on Server 2016. Pinned host keys and key authentication,
so no Windows password is stored. The key goes in `C:\ProgramData\ssh\administrators_authorized_keys`, with
`command=` pinning it to the CertSmith script.

CertSmith runs Windows PowerShell 5.1 (`powershell.exe -NoProfile -NonInteractive -EncodedCommand …`), which every
supported version has, with one fixed, versioned script: it reads a JSON request on stdin and answers in JSON, one
result per step, so a dropped connection never leaves an unknown half-done state. The call log records the script
name and version, never the request (it carries the PFX).

### 5.2 Install

Build the PFX in CertSmith (random one-time password, sent on stdin), import it into `LocalMachine\My` with a
non-exportable key, check the intermediates landed in `LocalMachine\CA`, set the friendly name
`CertSmith <name> <expiry>`, record the thumbprint in `Target.State`, and grant read on the private key to the service
account where needed (Remote Desktop runs as NETWORK SERVICE). An old certificate is removed only if CertSmith
installed it and nothing still uses it; the previous one stays for rollback.

### 5.3 Bindings

| Phase | Service | Discover | Switch | Disruptive | Probe |
|---|---|---|---|---|---|
| 1 | IIS sites (host-name and IP bindings) | `Get-WebBinding` | `AddSslCertificate` / `netsh http update sslcert` | no | 443 |
| 1 | Other HTTPS listeners (Windows Admin Center, WinRM's HTTPS listener, applications) | `netsh http show sslcert` | `netsh http update sslcert` (keeping the application id) | no | port |
| 1 | Remote Desktop | `Win32_TSGeneralSetting` | set `SSLCertificateSHA1Hash` | no (new sessions) | `rdp:3389` |
| 2 | RD Gateway / Web Access | `Get-RDCertificate` | `Set-RDCertificate` | Gateway restart | 443 |
| 2 | Active Directory LDAPS | NTDS store | NTDS service store, then a reload request | no | 636 |
| On request | Exchange, SQL Server, AD FS, SSTP VPN, WSUS | per service | per service | SQL and SSTP restart | per service |

### 5.4 Things that bite

- Server 2016 cannot read AES-encrypted PFX files: use 3DES there.
- Some services need the key in the legacy key store rather than the newer one (older Exchange, some SQL Server
  versions, some third-party applications): offer "legacy key storage" when those are added.
- ECDSA is safe for IIS and the HTTPS listeners; default Windows targets to RSA-2048 until the others are tested.
- Constrained Language Mode or application control can block the script: detect it in Test.
- Thumbprints copied from the certificate console carry an invisible character: CertSmith computes its own.

## 6. Appliances

Checked against current vendor documentation on 2026-11-19. "Confirmed" means a vendor document states it;
everything else needs a lab device. Aruba's documentation site refused automated reading, so the Aruba Instant
details come from search-index copies of its pages and must be re-read in a browser.

### 6.1 Other Fortinet products

| Product | Method | Upload | Select for use | Plan |
|---|---|---|---|---|
| FortiProxy | REST, FortiOS-style | as FortiGate (`vpn-certificate/local/import`, unconfirmed for FortiProxy) | `system global admin-server-cert` | phase 2; mostly the FortiGate code |
| FortiWeb | REST | `POST /api/v2.0/system/certificate.local.import_certificate` (multipart, PEM or PKCS#12) | server policies' `certificate`; admin GUI `system global HTTPS-certificate` (REST path unconfirmed) | phase 2 |
| FortiADC | REST | `POST /api/upload/certificate_local` (multipart, PEM or PKCS#12) | virtual servers; admin GUI unconfirmed | phase 2 |
| FortiMail | SSH CLI (no certificate resource in the public REST list) | `config system certificate local`, PEM pasted in | one certificate for GUI, webmail and mail protocols | phase 2, over SSH |
| FortiSIEM | SSH | files under `/etc/httpd/conf.d`, `ssl.conf`, restart httpd | web UI | phase 2, as a Linux recipe |
| FortiSwitch (standalone) | SSH CLI; the switch fetches the file by TFTP | `execute system certificate local import tftp …` | `system global admin-server-cert` | later; needs the fetch link (6.3) and TFTP is unencrypted |
| FortiAP | managed through the FortiGate | — | — | none needed |
| FortiAuthenticator, FortiNAC, FortiSandbox | no API for server certificates found | GUI only | GUI only | monitor only, until an API exists |

FortiMail and FortiProxy reference material sits behind Fortinet's developer-network login; checking it there may
turn FortiMail into an API target.

### 6.2 Network appliances

**Ruckus SmartZone** (SZ-100, SZ-300, virtual SmartZone; 6.x and 7.x). Documented REST API, confirmed in the 7.1
public API reference.
- Login `POST /wsg/api/public/v13_0/serviceTicket`, ticket valid 24 hours, sent as `?serviceTicket=`.
- Upload `POST /certstore/certificate` with JSON: `name` (2 to 32 characters), `data` (PEM), `intermediateData`,
  `privateKeyData`, `passphrase`.
- Select `PATCH /certstore/setting/serviceCertificates`, services `MANAGEMENT_WEB`, `AP_PORTAL`, `HOTSPOT`,
  `COMMUNICATOR`: static tick boxes. List with `GET /certstore/certificate` and `GET /certstore/setting`.
- Changing the management certificate reportedly restarts services, with the GUI down for 10 to 15 minutes (forum,
  not vendor): disruptive, run last, probe late. ECDSA from 5.2.2 (vendor staff on the forum).
- ZoneDirector (end of life) and Unleashed: no API; monitor only.

**SonicWall SonicOS 7.** Documented REST API (SonicWall's published OpenAPI schema).
- Auth: Basic or Digest; bearer token from 7.3.2. Full administrators only. Then `POST /api/sonicos/config-mode`.
- Upload `PUT /api/sonicos/import/certificates/cert-key-pair/name/<name>`, multipart PKCS#12 with its password in a
  form field (the request changed between 7.1 and 7.3, so detect the version first).
- Select: `PUT /api/sonicos/administration/global` (web management certificate) and
  `PUT /api/sonicos/ssl-vpn/server/base` (SSL VPN). List `GET /api/sonicos/reporting/certificates/imported`.
- Commit `POST /api/sonicos/config/pending`; uncommitted changes are lost when the session ends, so commit before the
  management-certificate step drops it.
- Recovery if the management certificate breaks access: `web-management certificate use-self-signed` at the CLI,
  documented for the help text.

**Aruba ClearPass Policy Manager** (6.11 and later). Documented REST API.
- OAuth2 client credentials: `POST /api/oauth`, client created under API Services.
- One call per server and service: `PUT /api/server-cert/name/<server uuid>/<service>`, services `HTTPS(RSA)`,
  `HTTPS(ECC)`, `RADIUS`, `RadSec`; servers from `GET /api/cluster/server`, so a cluster is a loop. List
  `GET /api/server-cert`.
- **ClearPass fetches the PKCS#12 itself** from `pkcs12_file_url`, and only from an HTTPS address whose certificate
  authority is in its Trust List (enabled, purpose "Others"). CertSmith therefore serves the file on a one-time link
  (6.3), and the setup steps tell the admin to trust the authority that issued CertSmith's own web certificate.
- Whether a RADIUS or HTTPS replacement restarts services is not documented: treat as disruptive until tested.

**Aruba Instant clusters** (Instant 8.x). No certificate REST API (the Instant REST API covers monitoring and some
configuration, not certificates), so **SSH to the cluster's conductor AP**.
- Upload: `crypto pki-import format <pem|pkcs12> cert-type ServerCert <url> certname <name> [psk <passphrase>]`,
  run on the conductor. **The AP fetches the file from a URL**; the only documented example is FTP. Whether it
  accepts HTTPS is the deciding question.
- Select: `wlan cert-assignment-profile` with `pki-cert-assign application <app> cert-type ServerCert certname <name>`;
  `ui` is the management GUI; the captive portal and RADIUS server names are unconfirmed. Check with
  `show cert assignment`.
- Propagation to member APs is implied, not confirmed. AOS-10 and Instant On are managed from Aruba Central, not the
  APs: out of scope.

### 6.3 One-time download link

ClearPass (certainly), Aruba Instant and FortiSwitch (probably) take a URL rather than a file. CertSmith serves
`https://<CertSmith>/fetch/<random token>` for the duration of one deployment: an encrypted PKCS#12 with a one-time
password that CertSmith passes to the device separately, valid for a few minutes, usable once, answered only to the
device's address, and recorded in the call log. Nothing else is reachable through it. If a device only accepts FTP or
TFTP, the file still travels encrypted (PKCS#12 with a passphrase), but CertSmith would have to run an FTP or TFTP
server: proposed only if a lab test shows HTTPS is refused, and then as an explicit switch.

### 6.4 Not planned

Palo Alto, F5, NetScaler, Sophos, OPNsense, Synology, vCenter, server management controllers and the like: offer
monitor only and the webhook. Each can be added later with the same groundwork.

## 7. Phases

| Phase | Groundwork | Targets |
|---|---|---|
| 0 | SSH transport, call log `Proto`/`Exit`, host-key pinning, key generation, bindings model and panel, step runner, `Target.State`, RDP probe, `DeployTimeout` | none (FortiGate keeps working unchanged) |
| 1 | Linux helper and recipe generator; Windows PowerShell script | **Windows**: IIS, HTTPS listeners, Remote Desktop. **Linux**: nginx, Apache, Custom. With Discover for all of them |
| 2 | — | **Other Fortinet products**: FortiProxy, FortiWeb, FortiADC (API); FortiMail, FortiSIEM (SSH). Windows RD Gateway and LDAPS |
| 3 | one-time download link (6.3) | **Network appliances**: Ruckus SmartZone and SonicWall (API, simplest), ClearPass (API plus download link), Aruba Instant (SSH plus download link, after a lab test) |
| Later | — | further Linux and Windows services, on request |

Each phase ends in a release with the usual gate, documentation and release notes. FortiGate moves to the bindings
panel and step runner once both are proved by the new targets.

## 8. Risks

- **Reach.** CertSmith becomes a system with authority over many hosts. Mitigated by fixed helper actions, recipes
  defined on the host, `restrict,from=` on keys, no free-form remote commands unless switched on, and the call log.
- **Removing a certificate still in use** by something Discover cannot see: keep the previous one, only remove
  certificates CertSmith installed, after a grace period.
- **Disruptive services**: opt-in per binding, shown as disruptive, optionally in a maintenance window.
- **Discovery parsing** is fragile: prefer dump commands, present results as suggestions.
- **Command injection** through configured values: validated arguments and fixed templates only.
- **First connection to a host** is trust on first use: show the fingerprint and how to check it.
- **Two targets on one host** could restart the same service at once: one target per host with many bindings.
- **OpenSSH on Windows** is one more service for the admin to enable and patch; on Server 2016 it is a separate
  install.
- **Lab coverage.** Windows Server 2016, 2019, 2022 and 2025, Debian/Ubuntu and RHEL-family Linux, and each appliance
  need test devices; the fakes in tests cannot prove vendor behaviour.

## 9. Questions that change this

1. **Is installing the helper on each Linux host acceptable?** It is the safer design. The alternative (exact sudoers
   lines for writing the files and reloading the service) needs no helper but is easier to get wrong.
2. **Windows Server 2016**: are there many? They need OpenSSH installed by hand.
3. **One target per host with many bindings** (proposed), or one target per service?
4. **Key type**: issue a second RSA certificate for targets that need RSA, or leave the key type to the certificate?
5. **Which other Fortinet products are in use?** FortiProxy, FortiWeb and FortiADC have APIs; FortiMail and FortiSIEM
   need SSH; FortiAuthenticator, FortiNAC and FortiSandbox have no API and stay monitor only.
6. **Lab access**: an Aruba Instant cluster (does `crypto pki-import` accept an HTTPS address?), a SmartZone, a
   SonicWall on 7.1 and 7.3, and a ClearPass server. Each has behaviour the documentation leaves open.
