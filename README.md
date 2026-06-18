# ad-submit

A [certmonger](https://pagure.io/certmonger) submission helper that enrolls
certificates from **Active Directory Certificate Services (AD CS)** over the
native Windows **RPC/DCOM** protocol (MS-WCCE, `ICertRequestD`).

It honors the same certmonger "submit" helper contract as
[cepces](https://github.com/openSUSE/cepces), but where cepces uses the
SOAP-based WSTEP/XCEP web-services protocol, `ad-submit` speaks MS-WCCE directly
over DCOM. The MS-WCCE protocol code is vendored from
[Certipy](https://github.com/ly4k/Certipy) (see `adsubmit/adcs/wcce.py`), so the
only third-party runtime dependencies are `impacket` and `cryptography`.

## How it works

certmonger owns the keypair. It generates the private key and a PKCS#10 CSR,
hands the CSR to the helper via `CERTMONGER_CSR`, and expects only the issued
certificate (PEM) back on stdout. `ad-submit`:

1. takes certmonger's CSR as-is,
2. attaches the requested template as a `CertificateTemplate:<name>` attribute,
3. submits it to the CA via the `ICertRequestD::Request` DCOM call, and
4. prints the issued certificate (or, for a deferred request, a poll cookie).

The template comes from `CERTMONGER_CA_PROFILE` per request (e.g.
`getcert ... -T <template>`), falling back to the `--template` argument.

## Configuration

There is **no config file**. Like certmonger's own `scep-submit` and
`dogtag-submit` helpers, all connection settings are passed as command-line
arguments baked into the `getcert add-ca` helper line. certmonger persists that
command in `/var/lib/certmonger/cas/` and replays it on every invocation
(including unattended renewals), so the arguments *are* the durable config.

| Argument | Required | Meaning |
| --- | --- | --- |
| `--ca` | yes | CA name as shown by the CA (the "authority" common name, e.g. `KVCC Enterprise Issuing CA`) — the same value Certipy takes as `-ca` |
| `--target` | yes | FQDN of the CA host (drives the Kerberos SPN) |
| `--domain` | yes | AD domain / Kerberos realm |
| `--dc-ip` | no | Domain-controller IP, used as the Kerberos KDC host |
| `--target-ip` | no | Explicit CA IP, used if DNS can't resolve `--target` |
| `--username` | see note | The Kerberos principal. Optional when relying on a ccache; **required with `--keytab`** (names the keytab principal, e.g. `REALMLAB0$@KVCC.DOM`). |
| `--template` | no | Fallback template when `getcert -T` isn't given |
| `--poll-interval` | no | Seconds to wait before polling a pending request (default 60) |
| `--keytab` | see note | Keytab to authenticate from. **Required for unattended/root operation** (certmonger runs as root with no ccache). |

### Authentication: use a keytab for unattended operation

certmonger runs as **root**, with no Kerberos credential cache. So for the
auto-renew use case you must authenticate from a **keytab** — typically the
host's machine-account keytab (`/etc/krb5.keytab`, principal `HOST$@REALM`):

ad-submit reads the account's long-term key from the keytab and hands it to
impacket, which acquires its own TGT from the KDC on every run. No `kinit`, no
ccache to keep alive. Pass `--keytab` **and** `--username` (the keytab
principal) together.

A ccache (`KRB5CCNAME`) still works for interactive testing if you omit
`--keytab`, but it is not suitable for unattended renewals.

## Layout

```
ad_submit.py            # entry point: arg parsing + operation dispatch (the `ad-submit` command)
adsubmit/
  settings.py           # Settings dataclass (built from CLI args)
  certmonger/           # the certmonger contract
    result.py           #   exit codes (Result) + exceptions
    operations.py       #   operation handlers (SUBMIT, POLL, IDENTIFY, ...)
  adcs/                 # talking to AD CS over MS-WCCE/DCOM
    service.py          #   Service: submit/poll API
    wcce.py             #   MS-WCCE DCOM protocol (vendored from Certipy)
    attributes.py       #   CSR request attributes
```

## Requirements

- Python 3.12+
- [`impacket`](https://pypi.org/project/impacket/) (DCOM/RPC transport + Kerberos)
- [`cryptography`](https://pypi.org/project/cryptography/) (CSR/certificate handling)
- certmonger on the host
- **Kerberos**: for unattended operation, a keytab readable by root (e.g.
  `/etc/krb5.keytab`) — see *Authentication* above. A ccache works for
  interactive testing.

## Install

```sh
pip install .
```

This installs an `ad-submit` console script. certmonger discovers submission
helpers under its libexec directory, so link the script there:

```sh
sudo ln -s "$(command -v ad-submit)" /usr/libexec/certmonger/ad-submit
```

## Register with certmonger

Define the whole CA on the helper line — this is the durable configuration.

> **Quoting matters.** certmonger parses the helper string with its *own*
> tokenizer and stores it verbatim. Keep the helper command on **one line**, and
> quote the value containing a space (the CA name) with **single** quotes —
> nested double quotes (`"..."` inside the outer `'...'`) make certmonger fail
> with `Error parsing ...: Unmatched "`. Use double quotes on the *outer* `-e`
> argument so your shell passes the single quotes through to certmonger:

```sh
sudo getcert add-ca -c AD -e "/usr/lib/certmonger/ad-submit --ca 'KVCC Enterprise Issuing CA' --target Atlas.kvcc.dom --domain KVCC.DOM --username 'REALMLAB0$@KVCC.DOM' --keytab /etc/krb5.keytab"

getcert list-cas -c AD          # exercises IDENTIFY / GET-* operations
```

`--keytab` + `--username` are how the root-run helper authenticates unattended
(see *Authentication* above). This is the MS-WCCE/DCOM equivalent of the working
Certipy command:

```sh
certipy req -k -no-pass -username 'REALMLAB0$@KVCC.DOM' \
    -target Atlas.kvcc.dom -ca 'KVCC Enterprise Issuing CA' -template Machine
```

## Request a certificate

With `--keytab` configured on the CA (above), no `kinit` is needed — the helper
authenticates from the keytab on each run:

```sh
sudo getcert request -c AD -T Machine \
    -f /etc/ssl/certs/machine.pem \
    -k /etc/ssl/private/machine.key

getcert list                     # MONITORING == issued and tracked
```

If the template requires CA-manager approval, the request goes *pending*;
certmonger automatically polls until the certificate is issued.

## Operations and exit codes

Dispatched via `CERTMONGER_OPERATION`:

| Operation | Behaviour |
| --- | --- |
| `SUBMIT` | Submit `CERTMONGER_CSR` for `CERTMONGER_CA_PROFILE` (or the `--template` fallback). Prints PEM on issue; a poll cookie on pending. |
| `POLL` | Re-check a deferred request using the cookie (`request_id`) in `CERTMONGER_CA_COOKIE`. |
| `IDENTIFY` | Print `ad-submit <version>`. |
| `GET-NEW-REQUEST-REQUIREMENTS` / `GET-RENEW-REQUEST-REQUIREMENTS` | Print `CERTMONGER_CA_PROFILE`. |
| `GET-SUPPORTED-TEMPLATES` / `GET-DEFAULT-TEMPLATE` / `FETCH-ROOTS` | No output (not enumerated over DCOM in this version). |

Exit codes follow the certmonger convention: `0` issued, `2` rejected,
`4` underconfigured, `5` pending (wait + cookie), `6` unsupported operation.

Set `AD_SUBMIT_DEBUG=1` for verbose diagnostics on stderr. The helper can also
be run directly for testing: `CERTMONGER_OPERATION=IDENTIFY python ad_submit.py`.

## Limitations (this version)

- Kerberos authentication only (no username/password or NT-hash).
- Template and CA-root enumeration (`GET-SUPPORTED-TEMPLATES`, `FETCH-ROOTS`)
  are not implemented; supply the template per request with `-T`.
- Renewals are submitted as fresh requests with the same template (certmonger
  regenerates the CSR); MS-specific renewal (CMC) is not used.
