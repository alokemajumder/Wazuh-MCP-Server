"""Fuzz what lookup_threat_intel decides may leave the network.

Whatever the indicator, a value approved for sending must never be or point at a non-global
address, and a URL must never keep its credentials.
"""

import ipaddress
import sys
from urllib.parse import urlsplit

from wazuh_mcp_server import threat_intel

INTEL = threat_intel.ThreatIntel()


def _must_be_global(host: str, sent: str) -> None:
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return
    for candidate in (address, *threat_intel._embedded_ipv4(address)):
        if not candidate.is_global:
            raise AssertionError(f"approved for sending: {sent!r} ({candidate} is not a public address)")


def TestOneInput(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    for kind in ("ip", "domain", "url"):
        try:
            value, refusal = INTEL.prepare(kind, text)
        except ValueError:
            continue  # not an address or a URL at all: the tool rejects it before this point
        if value is None:
            assert refusal, "refused without a reason"
            continue
        if kind == "url":
            parts = urlsplit(value)
            assert parts.username is None and parts.password is None, f"credentials kept in {value!r}"
            _must_be_global(parts.hostname or "", value)
        else:
            _must_be_global(value, value)


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
