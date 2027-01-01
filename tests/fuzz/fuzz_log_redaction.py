"""Fuzz the redaction of credentials from log text.

Request paths, headers and tool arguments reach the logs, so the text is attacker-chosen. A
labelled credential must not survive whatever surrounds it, and the patterns must not hang.
"""

import sys

from wazuh_mcp_server import security

SECRET = "Zq9vT4mK7xW2pL8s"
LABELS = ("password", "token", "api_key", "secret", "authorization")


def TestOneInput(data: bytes) -> None:
    text = data.decode("utf-8", "replace").replace(SECRET, "")
    half = min(len(text), 2000) // 2
    before, after = text[:half], text[half : half * 2]
    for label in LABELS:
        for line in (f"{before} {label}={SECRET} {after}", f'{before} "{label}": "{SECRET}" {after}'):
            if SECRET in security.sanitize_log_message(line):
                raise AssertionError(f"{label} survived redaction")
    security.sanitize_log_message(text)


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
