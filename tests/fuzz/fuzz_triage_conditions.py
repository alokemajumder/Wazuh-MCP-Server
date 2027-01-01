"""Fuzz the validation of triage conditions and alert fields.

Both take JSON a model wrote. Anything they do not accept must be refused with a ValueError,
never with another exception, and what they accept must stay within the documented limits.
"""

import json
import sys

from wazuh_mcp_server import triage


def TestOneInput(data: bytes) -> None:
    try:
        value = json.loads(data.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return
    try:
        conditions = triage.clean_conditions(value)
    except ValueError:
        conditions = None
    if conditions:
        assert len(conditions) <= triage.MAX_CONDITIONS
        for condition in conditions:
            assert condition["match"] in triage.MATCHES
            assert len(condition["field"]) <= triage.FIELD_MAX
            assert 0 < len(condition["values"]) <= triage.MAX_CONDITION_VALUES
    try:
        fields = triage.clean_fields(value)
    except ValueError:
        fields = None
    if fields:
        assert len(fields) <= triage.MAX_FIELDS
        if conditions:
            for condition in conditions:
                triage._met(condition, fields)


def main() -> None:
    import atheris

    atheris.instrument_all()
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
