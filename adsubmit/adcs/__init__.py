"""Talking to AD CS over the MS-WCCE RPC/DCOM protocol.

* :mod:`adsubmit.adcs.wcce`       -- the MS-WCCE DCOM protocol structures and
                                     the ``ICertRequestD`` interface (vendored).
* :mod:`adsubmit.adcs.attributes` -- enrollment request-attribute helpers.
* :mod:`adsubmit.adcs.service`    -- :class:`Service`, the submit/poll API used
                                     by the certmonger operations.

Importing this package pulls in impacket; only operations that actually connect
to the CA should import it.
"""

from adsubmit.adcs.service import RequestResult, Service

__all__ = ["Service", "RequestResult"]
