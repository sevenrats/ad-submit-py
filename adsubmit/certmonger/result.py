"""certmonger result codes and shared exceptions.

The :class:`Result` enumeration mirrors the exit codes certmonger expects from a
submission helper.  certmonger interprets the helper's exit status as follows:

* ``0``  (ISSUED/DEFAULT)  -- the certificate was issued (printed on stdout) or
  the informational operation completed normally.
* ``1``  (WAIT)            -- the request is pending; wait the default interval
  before polling again (no cookie/interval provided).
* ``2``  (REJECTED)        -- the CA rejected the request.
* ``3``  (CONNECTERROR)    -- a transient connection error; retry later.
* ``4``  (UNDERCONFIGURED) -- the helper is missing configuration/inputs.
* ``5``  (WAITMORE)        -- the request is pending; the first line of stdout is
  the number of seconds to wait, the second line is the cookie to pass back on
  the next POLL.
* ``6``  (UNSUPPORTED)     -- the requested operation is not supported.
"""

from enum import IntEnum


class Result(IntEnum):
    """The result codes expected by certmonger from a submission helper."""

    DEFAULT = 0
    ISSUED = 0
    WAIT = 1
    REJECTED = 2
    CONNECTERROR = 3
    UNDERCONFIGURED = 4
    WAITMORE = 5
    UNSUPPORTED = 6


class MissingEnvironmentVariable(RuntimeError):
    """Raised when a required certmonger environment variable is missing."""

    def __init__(self, variable: str) -> None:
        self._variable = variable
        super().__init__(
            "The mandatory environment variable {} is missing, "
            "cannot proceed.".format(variable)
        )

    @property
    def variable(self) -> str:
        """The name of the missing environment variable."""
        return self._variable
