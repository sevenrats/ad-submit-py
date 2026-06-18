#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ad-submit: certmonger submission helper enrolling against AD CS over RPC/DCOM.

certmonger invokes this helper once per operation, passing the operation name in
the ``CERTMONGER_OPERATION`` environment variable and per-request inputs via
other ``CERTMONGER_*`` variables.  It does *not* tell the helper where the CA is
or how to authenticate, so -- like certmonger's own ``scep-submit`` and
``dogtag-submit`` helpers -- those connection settings are passed as command-line
arguments baked into the helper invocation and persisted by certmonger::

    getcert add-ca -c AD -e '/usr/libexec/certmonger/ad-submit \\
        --ca MARS-CA\\\\ca.mars.example.com \\
        --target ca.mars.example.com \\
        --domain MARS.EXAMPLE.COM \\
        --dc-ip 10.0.0.1'

This module dispatches to the matching Operation subclass and exits with the
certmonger result code it returns.
"""

import argparse
import logging
import os
import sys
import traceback

from adsubmit.certmonger.operations import Operation
from adsubmit.certmonger.result import Result
from adsubmit.settings import DEFAULT_POLL_INTERVAL, Settings


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ad-submit",
        description="certmonger submission helper for AD CS over RPC/DCOM (MS-WCCE)",
    )
    # Connection settings (the durable per-CA configuration).  Required for
    # operations that contact the CA; validated in main() only when needed so
    # informational operations (IDENTIFY, GET-*) still run without them.
    parser.add_argument(
        "--ca",
        help="CA name as shown by the CA (the 'authority' / common name, e.g. "
        "'KVCC Enterprise Issuing CA') -- this is the same value Certipy takes "
        "as -ca, sent verbatim as the MS-WCCE pwszAuthority",
    )
    parser.add_argument("--target", help="FQDN of the CA host (drives the Kerberos SPN)")
    parser.add_argument("--domain", help="Active Directory domain / Kerberos realm")
    parser.add_argument(
        "--target-ip",
        dest="target_ip",
        help="Explicit IP of the CA host (used if DNS cannot resolve --target)",
    )
    parser.add_argument(
        "--dc-ip",
        dest="dc_ip",
        help="Domain-controller IP, used as the Kerberos KDC host",
    )
    parser.add_argument(
        "--username",
        help="Username (defaults to the principal in the Kerberos credential cache)",
    )
    parser.add_argument(
        "--template",
        help="Fallback template when certmonger supplies none "
        "(CERTMONGER_CA_PROFILE / 'getcert -T')",
    )
    parser.add_argument(
        "--poll-interval",
        dest="poll_interval",
        type=int,
        default=DEFAULT_POLL_INTERVAL,
        help="Seconds certmonger should wait before polling a pending request "
        "(default: %(default)s)",
    )
    parser.add_argument(
        "--keytab",
        help="Kerberos keytab to authenticate from (the account key is read and "
        "used to acquire a TGT). Required for unattended/root operation where no "
        "credential cache exists. The principal is taken from the keytab itself, "
        "so --username is not needed; pass --username only to pick a specific "
        "principal from a multi-entry keytab.",
    )
    return parser


def _settings_from_args(args, logger) -> "Settings | None":
    """Build Settings from parsed args, or None if a required value is missing."""
    missing = [name for name in ("ca", "target", "domain") if not getattr(args, name)]
    if missing:
        logger.error(
            "Missing required argument(s) for CA operations: %s",
            ", ".join("--" + m for m in missing),
        )
        return None

    return Settings(
        ca=args.ca,
        target=args.target,
        domain=args.domain,
        target_ip=args.target_ip,
        dc_ip=args.dc_ip,
        username=args.username,
        template=args.template,
        poll_interval=args.poll_interval,
        keytab=args.keytab,
    )


def main(args) -> Result:
    """Dispatch the certmonger operation named in ``CERTMONGER_OPERATION``."""
    # certmonger captures the helper's stdout as the operation result, so send
    # diagnostics to stderr.  Honour AD_SUBMIT_DEBUG for verbose output.
    level = logging.DEBUG if os.environ.get("AD_SUBMIT_DEBUG") else logging.WARNING
    logging.basicConfig(level=level, stream=sys.stderr, format="ad-submit: %(message)s")
    logger = logging.getLogger("ad-submit")

    if "CERTMONGER_OPERATION" not in os.environ:
        logger.error("Missing environment variable: CERTMONGER_OPERATION")
        return Result.UNDERCONFIGURED

    operations = {op.name: op for op in Operation.iter_operations()}
    operation_name = os.environ["CERTMONGER_OPERATION"]

    if operation_name not in operations:
        return Result.UNSUPPORTED

    service = None
    try:
        operation_class = operations[operation_name]
        needs_service = getattr(operation_class, "needs_service", True)

        if needs_service:
            settings = _settings_from_args(args, logger)
            if settings is None:
                return Result.UNDERCONFIGURED

            # Imported here, not at module top, so impacket is only loaded for
            # operations that actually connect to the CA -- the informational
            # operations (IDENTIFY, GET-*) run without it.
            from adsubmit.adcs import Service

            service = Service(settings)

        return operation_class(service)()
    except Exception:
        logger.error(traceback.format_exc())
        return Result.UNDERCONFIGURED
    finally:
        # impacket's DCOMConnection starts a non-daemon keep-alive ping thread
        # (oxidResolver). Without disconnect() that thread keeps the process
        # alive after we've printed the result, so the helper hangs and
        # certmonger times out. Tear it down on every path.
        if service is not None:
            service.disconnect()


def cli() -> None:
    """Console-script entry point."""
    args = _build_parser().parse_args()
    sys.exit(main(args))


if __name__ == "__main__":
    cli()
