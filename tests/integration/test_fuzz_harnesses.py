"""
The fuzz harnesses in tests/fuzz run here on fixed inputs, so a harness that no longer imports
or whose property no longer holds fails in the ordinary test run, and the defects fuzzing has
found stay fixed.
"""

import importlib
import os
import random
import sys

import pytest

from wazuh_mcp_server import security
from wazuh_mcp_server import threat_intel as ti

FUZZ_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "fuzz")

SEEDS = {
    "fuzz_threat_intel_prepare": [
        b"8.8.8.8",
        b"http://user:pw@10.0.0.1./x",
        b"::ffff:10.0.0.1",
        b"https://[::ffff:0:10.0.0.5]/a",
        b"http://0x0a.0.0.1/",
        b"fd00::1%0e.b1",
        b"http://[fe80::1%25eth0]:80/",
    ],
    "fuzz_triage_conditions": [
        b'[{"field":"data.win.eventdata.image","match":"contains","values":["a"]}]',
        b'{"data":{"a":[1,2,"x"]}}',
    ],
    "fuzz_sigma_rule": [
        b"title: t\nlogsource:\n  product: windows\ndetection:\n  sel:\n    data.srcip|cidr: 10.0.0.0/8\n"
        b'    a|contains: "x*y"\n  condition: sel and not 1 of sel*\nlevel: high\n',
    ],
    "fuzz_log_redaction": [b"GET /x?token=abc Authorization: Bearer eyJ", b'password="'],
}
ALPHABET = b"0123456789abcdefx.:/[]@%{}\"',=- \n|*\\?#_ABC"


def _mutations(seeds, count, rnd):
    for _ in range(count):
        data = bytearray(rnd.choice(seeds))
        for _ in range(rnd.randint(1, 8)):
            position = rnd.randint(0, len(data))
            roll = rnd.random()
            if roll < 0.4:
                data[position:position] = bytes(rnd.choice(ALPHABET) for _ in range(rnd.randint(1, 4)))
            elif roll < 0.7:
                del data[position : position + rnd.randint(1, 3)]
            else:
                data[position:position] = rnd.choice(seeds)[: rnd.randint(1, 12)]
        yield bytes(data)


@pytest.mark.parametrize("name", sorted(SEEDS))
def test_harness_holds_on_seeds_and_mutations(name, monkeypatch):
    monkeypatch.syspath_prepend(FUZZ_DIR)
    sys.modules.pop(name, None)
    harness = importlib.import_module(name)
    for data in SEEDS[name]:
        harness.TestOneInput(data)
    for data in _mutations(SEEDS[name], 2000, random.Random(20270101)):
        harness.TestOneInput(data)


def test_every_harness_is_exercised():
    on_disk = {f[:-3] for f in os.listdir(FUZZ_DIR) if f.startswith("fuzz_") and f.endswith(".py")}
    assert on_disk == set(SEEDS)


class TestZonedAddressesAreNeverSent:
    """Found by fuzz_threat_intel_prepare: the zone hid a private address from the check."""

    @pytest.mark.parametrize(
        "value",
        ["fd00::1%0e.b1", "::ffff:10.0.0.5%0e.b1", "fe80::1%eth0", "fd00::1%a.b", "2001:4860:4860::8888%0e.b1"],
    )
    def test_an_address_with_a_zone(self, value):
        assert security.validate_indicator(value, "ip") == value  # the tool's own validation lets it through
        sent, refusal = ti.ThreatIntel().prepare("ip", value)
        assert sent is None and refusal

    @pytest.mark.parametrize(
        "value", ["http://[fd00::1%0e.b1]/x", "http://[fd00::1%250e.b1]/x", "http://[::ffff:10.0.0.5%25a.b]/"]
    )
    def test_a_url_whose_host_has_a_zone(self, value):
        sent, refusal = ti.ThreatIntel().prepare("url", value)
        assert sent is None and refusal

    def test_a_refusal_carries_no_control_characters(self):
        _, refusal = ti.ThreatIntel().prepare("url", "http://[fd00::1%0e.b1]/x")
        assert refusal.isprintable()

    @pytest.mark.parametrize(
        "kind,value,sent",
        [
            ("ip", "8.8.8.8", "8.8.8.8"),
            ("ip", "2001:4860:4860::8888", "2001:4860:4860::8888"),
            ("url", "http://[2001:4860:4860::8888]:8080/a", "http://[2001:4860:4860::8888]:8080/a"),
            ("url", "https://evil.example:8443/a?b#c", "https://evil.example:8443/a?b"),
            ("domain", "login.office365.com", "login.office365.com"),
        ],
    )
    def test_public_indicators_are_still_sent(self, kind, value, sent):
        assert ti.ThreatIntel().prepare(kind, value) == (sent, None)


class TestALabelIsNotRedactedInPlaceOfItsValue:
    """Found by fuzz_log_redaction: 'token= "token": "abc"' lost the key and kept the secret."""

    @pytest.mark.parametrize("label", ["password", "token", "api_key", "secret", "authorization"])
    @pytest.mark.parametrize("before", ["token=", "password= ", 'secret="', "GET /x?api_key=\n", "authorization: "])
    def test_a_dangling_label_before_a_real_one(self, label, before):
        secret = "Zq9vT4mK7xW2pL8s"
        for line in (f'{before} "{label}": "{secret}"', f"{before} {label}={secret}", f"{before}{label}={secret}"):
            assert secret not in security.sanitize_log_message(line)

    def test_ordinary_lines_read_as_before(self):
        assert security.sanitize_log_message("password=hunter2 next") == "password=[REDACTED] next"
        assert security.sanitize_log_message('{"token": "abc", "n": 1}') == '{"token": "[REDACTED]", "n": 1}'
        assert security.sanitize_log_message("token=abc") == "token=[REDACTED]"
