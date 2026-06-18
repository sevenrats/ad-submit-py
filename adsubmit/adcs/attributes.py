"""CSR request-attribute helpers for AD CS enrollment.

These format the enrollment *request attributes* that accompany a CSR in an
MS-WCCE request -- most importantly ``CertificateTemplate:<name>``, which tells
the CA which template to issue against.  Adapted from Certipy's
``create_csr_attributes`` (MIT-licensed, https://github.com/ly4k/Certipy).
"""

from typing import List, Optional, Union

# Prefix used to encode an object SID into a SAN URL entry (Microsoft AD CS
# convention for the szOID_NTDS_CA_SECURITY_EXT mapping).
SAN_URL_PREFIX = "tag:microsoft.com,2022-09-14:sid:"


def create_csr_attributes(
    template: str,
    alt_dns: Optional[Union[bytes, str]] = None,
    alt_upn: Optional[Union[bytes, str]] = None,
    alt_sid: Optional[Union[bytes, str]] = None,
    application_policies: Optional[List[str]] = None,
) -> List[str]:
    """Build the request-attribute strings for a certificate request.

    :param template: certificate template name to request.
    :param alt_dns: optional Subject Alternative Name DNS entry.
    :param alt_upn: optional Subject Alternative Name UPN entry.
    :param alt_sid: optional object SID, encoded as a SAN URL entry.
    :param application_policies: optional application-policy OIDs.
    :returns: a list of attribute strings (joined with newlines on the wire).
    """
    attributes = [f"CertificateTemplate:{template}"]

    if any(value is not None for value in (alt_dns, alt_upn, alt_sid)):
        san_parts = []

        if alt_dns:
            if isinstance(alt_dns, bytes):
                alt_dns = alt_dns.decode("utf-8")
            san_parts.append(f"dns={alt_dns}")

        if alt_upn:
            if isinstance(alt_upn, bytes):
                alt_upn = alt_upn.decode("utf-8")
            san_parts.append(f"upn={alt_upn}")

        if alt_sid:
            if isinstance(alt_sid, bytes):
                alt_sid = alt_sid.decode("utf-8")
            san_parts.append(f"url={SAN_URL_PREFIX}{alt_sid}")

        attributes.append(f"SAN:{'&'.join(san_parts)}")

    if application_policies:
        attributes.append(f"ApplicationPolicies:{'&'.join(application_policies)}")

    return attributes
