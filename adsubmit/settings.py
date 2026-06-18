"""Connection settings for the ad-submit certmonger helper.

certmonger does not tell a submission helper where its CA is or how to
authenticate -- it only supplies per-request data (the CSR, the template, the
cookie) via ``CERTMONGER_*`` environment variables.  Following the convention of
certmonger's own helpers (``scep-submit``, ``dogtag-submit``), all connection
settings are passed as command-line arguments baked into the helper invocation::

    getcert add-ca -c AD -e '/usr/libexec/certmonger/ad-submit \\
        --ca MARS-CA\\\\ca.mars.example.com \\
        --target ca.mars.example.com \\
        --domain MARS.EXAMPLE.COM \\
        --dc-ip 10.0.0.1'

certmonger persists that command line in ``/var/lib/certmonger/cas/`` and
replays it on every invocation (including unattended renewals), so the arguments
*are* the durable configuration -- no separate config file is involved.

Authentication is Kerberos-only: a valid TGT must be available in the credential
cache (``KRB5CCNAME``), or a ``keytab`` supplied so the krb5 libraries can
acquire one.
"""

from dataclasses import dataclass
from typing import Optional

DEFAULT_POLL_INTERVAL = 60


@dataclass
class Settings:
    """Connection settings, assembled from the helper command-line arguments."""

    #: CA name (the "authority" / common name as shown by the CA, e.g.
    #: "KVCC Enterprise Issuing CA"), sent verbatim as the MS-WCCE
    #: ``pwszAuthority``.  The CA *host* comes from ``target``, not from here.
    ca: str
    #: CA hostname; drives the Kerberos service principal / remote name.
    target: str
    #: Active Directory domain (realm), upper-cased.
    domain: str
    #: Optional explicit CA IP; ``target`` is used if omitted.
    target_ip: Optional[str] = None
    #: Optional domain-controller IP, also used as the KDC host.
    dc_ip: Optional[str] = None
    #: Optional username; defaults to the principal in the credential cache.
    username: Optional[str] = None
    #: Fallback template name when CERTMONGER_CA_PROFILE is not provided.
    template: Optional[str] = None
    #: Seconds certmonger should wait before polling a pending request.
    poll_interval: int = DEFAULT_POLL_INTERVAL
    #: Optional keytab path.  When set, the account key is read from it and
    #: passed to impacket so it can acquire its own TGT (see
    #: :meth:`adsubmit.adcs.service.Service._keytab_credentials`).  Requires
    #: ``username`` to name the keytab principal.
    keytab: Optional[str] = None

    def __post_init__(self) -> None:
        self.domain = self.domain.upper()
