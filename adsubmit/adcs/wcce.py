"""MS-WCCE / DCOM certificate-request protocol (ICertRequestD).

A self-contained implementation of the pieces of the Microsoft Windows Client
Certificate Enrollment Protocol (MS-WCCE) needed to submit a certificate request
to an AD CS CA over DCOM (the ``ICertRequestD::Request`` method, opnum 3).

The protocol structures, interface and constants here are adapted from Certipy's
request implementation (``certipy/lib/req.py`` and ``certipy/commands/ca.py``,
MIT-licensed, https://github.com/ly4k/Certipy) so that ad-submit does not depend
on Certipy as a package -- only on impacket.

References:
* [MS-WCCE] 3.1.1.4.3  ICertRequestD::Request
* [MS-WCCE] 2.2.2.2    CERTTRANSBLOB
"""

from typing import Any

from impacket.dcerpc.v5.dcom.oaut import string_to_bin
from impacket.dcerpc.v5.dcomrt import (
    DCOMANSWER,
    DCOMCALL,
    IRemUnknown,
    IRemUnknown2,
)
from impacket.dcerpc.v5.dtypes import DWORD, LPWSTR, PBYTE, ULONG
from impacket.dcerpc.v5.ndr import NDRSTRUCT
from impacket.dcerpc.v5.rpcrt import DCERPCException
from impacket.uuid import uuidtup_to_bin

# ---------------------------------------------------------------------------
# Protocol UUIDs and constants
# ---------------------------------------------------------------------------

# DCOM class / interface identifiers for the certificate request service.
CLSID_ICertRequest = string_to_bin("D99E6E74-FC88-11D0-B498-00A0C90312F3")
IID_ICertRequestD = uuidtup_to_bin(("D99E6E70-FC88-11D0-B498-00A0C90312F3", "0.0"))

# Certificate request disposition codes ([MS-WCCE] 3.2.2.6.2.1.4.5.2).
DISPOSITION_INCOMPLETE = 0
DISPOSITION_ERROR = 1
DISPOSITION_DENIED = 2
DISPOSITION_SUCCESS = 3
DISPOSITION_PENDING = 5


# ---------------------------------------------------------------------------
# Protocol structures
# ---------------------------------------------------------------------------


class CERTTRANSBLOB(NDRSTRUCT):
    """Certificate data transfer blob ([MS-WCCE] 2.2.2.2)."""

    structure = (
        ("cb", ULONG),  # size of pb in bytes
        ("pb", PBYTE),  # the data
    )


class CertServerRequestD(DCOMCALL):
    """ICertRequestD::Request call ([MS-WCCE] 3.1.1.4.3), opnum 3."""

    opnum = 3
    structure = (
        ("dwFlags", DWORD),
        ("pwszAuthority", LPWSTR),
        ("pdwRequestId", DWORD),
        ("pwszAttributes", LPWSTR),
        ("pctbRequest", CERTTRANSBLOB),
    )


class CertServerRequestDResponse(DCOMANSWER):
    """ICertRequestD::Request response ([MS-WCCE] 3.1.1.4.3)."""

    structure = (
        ("pdwRequestId", DWORD),
        ("pdwDisposition", ULONG),
        ("pctbCertChain", CERTTRANSBLOB),  # PKCS#7 chain
        ("pctbEncodedCert", CERTTRANSBLOB),  # the issued (DER) certificate
        ("pctbDispositionMessage", CERTTRANSBLOB),
    )


# ---------------------------------------------------------------------------
# DCOM interface
# ---------------------------------------------------------------------------


class ICertCustom(IRemUnknown):
    """Minimal DCOM call helper for the certificate service interfaces.

    Sends a request to the bound interface, wrapping the standard ORPC plumbing.
    Adapted from Certipy's ``ICertCustom``.
    """

    def request(self, req: Any, *args, **kwargs):
        req["ORPCthis"] = self.get_cinstance().get_ORPCthis()
        req["ORPCthis"]["flags"] = 0
        self.connect(self._iid)
        dce = self.get_dce_rpc()
        try:
            resp = dce.request(req, self.get_iPid(), *args, **kwargs)
        except Exception as e:
            if str(e).find("RPC_E_DISCONNECTED") >= 0:
                msg = (
                    str(e)
                    + "\nDCOM keep-alive pinging might not be working as expected; "
                    "you can't be idle for more than 14 minutes.\n"
                )
                raise DCERPCException(msg)
            raise
        return resp


class ICertRequestD(ICertCustom):
    """The ICertRequestD DCOM interface ([MS-WCCE] 3.1.1.4)."""

    def __init__(self, interface: IRemUnknown2):
        super().__init__(interface)
        self._iid = IID_ICertRequestD
