"""Fuzz Sigma rule parsing, validation and conversion to an Indexer query.

A rule is YAML text from a model or a user. A rule that cannot be used must be refused with a
SigmaError; any other exception, or a hang, is a bug.
"""

import json
import sys

from wazuh_mcp_server import sigma_rules


def TestOneInput(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    try:
        rule = sigma_rules.parse(text)
        errors, _ = sigma_rules.validate(rule)
        if errors:
            return
        for major in (4, 5):
            query, _, _ = sigma_rules.to_query(rule, major)
            json.dumps(query)
    except sigma_rules.SigmaError:
        return


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
