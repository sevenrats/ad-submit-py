"""ad-submit: a certmonger submission helper for AD CS over RPC/DCOM (MS-WCCE).

This package implements the certmonger "submit" helper contract (the same CLI
contract demonstrated by cepces) but performs the actual certificate request
over the native Windows RPC/DCOM protocol (MS-WCCE, ICertRequestD) rather than
the SOAP-based WSTEP/XCEP protocol.

Layout by concern:

* :mod:`adsubmit.settings`          -- connection settings (from CLI args).
* :mod:`adsubmit.certmonger`        -- the certmonger contract (result codes,
                                       operations dispatched via the helper).
* :mod:`adsubmit.adcs`              -- talking to AD CS over MS-WCCE/DCOM.

The console entry point is the top-level ``ad_submit`` module (its ``cli``
function), installed as the ``ad-submit`` executable.
"""

__title__ = "ad-submit"
__version__ = "0.1.0"
