"""The certmonger submission-helper contract.

certmonger drives a submission helper by invoking it once per operation, naming
the operation in ``CERTMONGER_OPERATION`` and passing inputs via other
``CERTMONGER_*`` environment variables; the helper's stdout and exit status
carry the result.  This subpackage models that contract:

* :mod:`adsubmit.certmonger.result`     -- the :class:`Result` exit codes.
* :mod:`adsubmit.certmonger.operations` -- the :class:`Operation` handlers.
"""

from adsubmit.certmonger.result import MissingEnvironmentVariable, Result

__all__ = ["Result", "MissingEnvironmentVariable"]
