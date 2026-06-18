"""Submit/poll certificate requests to AD CS over RPC/DCOM (MS-WCCE).

certmonger owns the keypair: it generates the private key and a PKCS#10 CSR,
hands the CSR to this helper via ``CERTMONGER_CSR``, and expects only the issued
certificate (PEM) back.  We therefore submit certmonger's CSR as-is over the
MS-WCCE ``ICertRequestD::Request`` DCOM call and return the issued certificate
(or a pending request id) -- we never generate keys or write a PFX.

The DCOM connection uses impacket directly with Kerberos authentication: a valid
TGT must be available in the credential cache (``KRB5CCNAME``), or a keytab
configured so impacket can acquire one.
"""

from dataclasses import dataclass
from typing import Optional

from impacket.dcerpc.v5.dcomrt import DCOMConnection
from impacket.dcerpc.v5.dtypes import NULL
from impacket.dcerpc.v5.nrpc import checkNullString
from impacket.dcerpc.v5.rpcrt import RPC_C_AUTHN_LEVEL_PKT_PRIVACY
from impacket.krb5.keytab import Enctype, Keytab

from adsubmit.adcs.attributes import create_csr_attributes
from adsubmit.adcs.pem import der_to_pem, pem_to_der
from adsubmit.adcs.wcce import (
    CERTTRANSBLOB,
    CLSID_ICertRequest,
    DISPOSITION_PENDING,
    DISPOSITION_SUCCESS,
    IID_ICertRequestD,
    CertServerRequestD,
    ICertRequestD,
)
from adsubmit.settings import Settings


@dataclass
class RequestResult:
    """Outcome of a request or poll against the CA.

    * ``token`` set                -> certificate issued (raw DER bytes).
    * ``request_id`` set, no token -> request is pending; poll later.
    * ``rejected`` True            -> the CA rejected the request.
    """

    token: Optional[bytes] = None
    request_id: Optional[int] = None
    rejected: bool = False
    message: Optional[str] = None

    @property
    def pending(self) -> bool:
        return self.token is None and not self.rejected and self.request_id is not None

    def pem(self) -> str:
        """The issued certificate as a PEM string."""
        assert self.token is not None
        return der_to_pem(self.token, "CERTIFICATE")


def _blob_bytes(blob) -> bytes:
    """Join a CERTTRANSBLOB ``pb`` field into a bytes object."""
    return b"".join(blob["pb"])


def _disposition_message(response) -> str:
    """Decode the (UTF-16LE) disposition message from a response, if any."""
    try:
        return (
            _blob_bytes(response["pctbDispositionMessage"])
            .decode("utf-16le", errors="replace")
            .strip()
        )
    except Exception:
        return ""


class Service:
    """Performs certificate requests/polls against AD CS over RPC/DCOM.

    Construct from a :class:`~adsubmit.settings.Settings`.  Kerberos is the only
    supported authentication mechanism.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._dcom: Optional[DCOMConnection] = None

    @property
    def poll_interval(self) -> int:
        return self._settings.poll_interval

    @property
    def default_template(self) -> Optional[str]:
        """The configured fallback template, used when a request supplies none."""
        return self._settings.template

    # -- DCOM connection ----------------------------------------------------

    def _keytab_credentials(self) -> "tuple[str, str]":
        """Extract the account's key from the keytab as ``(aes_key, rc4_hash)``.

        impacket does *not* read a keytab on its own (KRB5_KTNAME is ignored), so
        we read the principal's long-term key here and hand it to impacket, which
        then acquires its own TGT from the KDC on every run -- the unattended,
        ccache-free path a domain-joined service needs.

        Returns hex strings; exactly one is non-empty (AES preferred over RC4).
        """
        cfg = self._settings
        keytab = Keytab.loadFile(cfg.keytab)
        keyblock = keytab.getKey("{}@{}".format(cfg.username, cfg.domain))
        if keyblock is None:
            raise RuntimeError(
                "No key for principal {}@{} found in keytab {}".format(
                    cfg.username, cfg.domain, cfg.keytab
                )
            )

        keytype = keyblock["keytype"]
        if keytype in (Enctype.AES256.value, Enctype.AES128.value):
            return keyblock.hexlifiedValue().decode("ascii"), ""
        if keytype == Enctype.RC4.value:
            return "", keyblock.hexlifiedValue().decode("ascii")
        raise RuntimeError(
            "Unsupported keytab enctype {} for {}@{}".format(
                keytype, cfg.username, cfg.domain
            )
        )

    @property
    def dcom(self) -> DCOMConnection:
        """Lazily establish (and cache) a Kerberos DCOM connection to the CA.

        ``target`` is the CA hostname, which drives the Kerberos service
        principal; ``remoteHost`` (when an explicit IP is configured) is what
        impacket actually connects to, so DNS need not resolve the hostname.

        With a keytab, the account's key is read from it and passed to impacket
        so it can mint its own TGT (no pre-existing ccache).  Without one,
        impacket falls back to the credential cache in ``KRB5CCNAME``.
        """
        if self._dcom is not None:
            return self._dcom

        cfg = self._settings

        aes_key = ""
        nthash = ""
        if cfg.keytab:
            if not cfg.username:
                raise RuntimeError(
                    "--username is required when --keytab is used "
                    "(the keytab principal, e.g. 'REALMLAB0$@DOMAIN')"
                )
            aes_key, nthash = self._keytab_credentials()

        self._dcom = DCOMConnection(
            cfg.target,
            username=cfg.username or "",
            password="",
            domain=cfg.domain,
            lmhash="",
            nthash=nthash,
            aesKey=aes_key,
            doKerberos=True,
            kdcHost=cfg.dc_ip,
            remoteHost=cfg.target_ip or cfg.target,
            oxidResolver=True,
        )
        return self._dcom

    def disconnect(self) -> None:
        if self._dcom is not None:
            try:
                self._dcom.disconnect()
            finally:
                self._dcom = None

    # -- the raw ICertRequestD::Request call --------------------------------

    def _server_request(self, request_id: int, attributes: str, csr_der: bytes):
        """Issue one ICertRequestD::Request (opnum 3) and return the response.

        For a new submission pass ``request_id=0`` with the CSR and attributes;
        to retrieve a pending request pass its ``request_id`` with empty
        CSR/attributes.
        """
        if csr_der:
            pctb_request = CERTTRANSBLOB()
            pctb_request["cb"] = len(csr_der)
            pctb_request["pb"] = csr_der
            attribs = checkNullString(attributes)
        else:
            pctb_request = CERTTRANSBLOB()
            pctb_request["cb"] = 0
            pctb_request["pb"] = NULL
            attribs = NULL

        req = CertServerRequestD()
        req["dwFlags"] = 0
        req["pwszAuthority"] = checkNullString(self._settings.ca)
        req["pdwRequestId"] = request_id
        req["pwszAttributes"] = attribs
        req["pctbRequest"] = pctb_request

        i_cert_req = self.dcom.CoCreateInstanceEx(
            CLSID_ICertRequest, IID_ICertRequestD
        )
        i_cert_req.get_cinstance().set_auth_level(RPC_C_AUTHN_LEVEL_PKT_PRIVACY)

        cert_req_d = ICertRequestD(i_cert_req)
        return cert_req_d.request(req)

    def _interpret(self, response) -> RequestResult:
        """Map a raw ICertRequestD response to a :class:`RequestResult`."""
        disposition = response["pdwDisposition"]
        request_id = int(response["pdwRequestId"])

        if disposition == DISPOSITION_SUCCESS:
            cert_der = _blob_bytes(response["pctbEncodedCert"])
            return RequestResult(token=cert_der, request_id=request_id)

        if disposition == DISPOSITION_PENDING:
            return RequestResult(request_id=request_id)

        message = _disposition_message(response) or "disposition {}".format(disposition)
        return RequestResult(rejected=True, request_id=request_id, message=message)

    # -- public operations --------------------------------------------------

    def request(self, csr_pem: str, template: str) -> RequestResult:
        """Submit certmonger's CSR to the CA for the given template.

        :param csr_pem: PEM-encoded PKCS#10 CSR from ``CERTMONGER_CSR``.
        :param template: certificate template name.
        """
        csr_der = pem_to_der(csr_pem)

        attributes = "\n".join(create_csr_attributes(template))

        response = self._server_request(0, attributes, csr_der)
        return self._interpret(response)

    def poll(self, request_id: int) -> RequestResult:
        """Retrieve the disposition of a previously deferred request."""
        response = self._server_request(request_id, "", b"")
        return self._interpret(response)
