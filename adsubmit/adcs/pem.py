"""Minimal PEM <-> DER conversion using only the standard library.

ad-submit does no cryptographic operations of its own -- certmonger owns the
key and CSR, and the CA returns the issued certificate.  The helper only needs
to move a PKCS#10 CSR and an X.509 certificate between PEM (base64 with header
lines) and DER (raw bytes), which is pure ``base64`` work.  Doing it here keeps
the dependency surface pure-Python (no ``cryptography``/OpenSSL/Rust), so the
helper can be packaged as a single standalone binary.
"""

import base64
import re

_PEM_LINE = 64


def pem_to_der(pem: str) -> bytes:
    """Decode a PEM block (any label) to its raw DER bytes."""
    body = re.sub(r"-----(BEGIN|END)[^-]*-----", "", pem)
    return base64.b64decode("".join(body.split()))


def der_to_pem(der: bytes, label: str) -> str:
    """Wrap DER bytes as a PEM block with the given label (no trailing newline).

    :param label: the PEM type, e.g. ``"CERTIFICATE"``.
    """
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + _PEM_LINE] for i in range(0, len(b64), _PEM_LINE)]
    return "-----BEGIN {0}-----\n{1}\n-----END {0}-----".format(
        label, "\n".join(lines)
    )
