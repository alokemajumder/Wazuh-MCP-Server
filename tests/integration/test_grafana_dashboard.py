"""The Grafana dashboard in deploy/grafana must only chart metrics the server exports."""

import json
import re
from pathlib import Path

import pytest

from wazuh_mcp_server.monitoring import REGISTRY

DASHBOARD = Path(__file__).resolve().parents[2] / "deploy" / "grafana" / "wazuh-mcp-server.json"
VARIABLES = {"datasource", "job", "instance", "max_memory_mb"}
# Variables Grafana defines itself.
BUILT_IN = {"__rate_interval", "__range", "__interval"}


@pytest.fixture(scope="module")
def dashboard():
    return json.loads(DASHBOARD.read_text(encoding="utf-8"))


def _panels(dashboard):
    """Every panel that draws data, including those nested in collapsed rows."""
    for panel in dashboard["panels"]:
        if panel["type"] == "row":
            yield from panel.get("panels", [])
        else:
            yield panel


def _exported_series():
    """Sample names (counter _total, histogram _bucket, ...) with their label names."""
    series = {}
    for metric in REGISTRY.collect():
        for sample in metric.samples:
            series.setdefault(sample.name, set()).update(sample.labels)
    return series


def _declared_series():
    """Sample names and label names of every metric, including labelled ones with no events yet."""
    series = _exported_series()
    for collector in list(REGISTRY._collector_to_names):
        labels = set(getattr(collector, "_labelnames", ()))
        for name in REGISTRY._collector_to_names[collector]:
            series.setdefault(name, set()).update(labels)
    for name in list(series):
        if name.endswith("_bucket"):
            series[name].add("le")
    return series


def test_dashboard_identity_and_variables(dashboard):
    assert dashboard["uid"] == "wazuh-mcp-server"
    assert dashboard["id"] is None  # an id would clash on import
    assert {v["name"] for v in dashboard["templating"]["list"]} == VARIABLES
    assert "__inputs" not in dashboard  # the datasource variable replaces import-time inputs


def test_panels_use_the_datasource_variable(dashboard):
    panels = list(_panels(dashboard))
    assert panels
    for panel in panels:
        assert panel["datasource"] == {"type": "prometheus", "uid": "${datasource}"}, panel["title"]
        assert panel["targets"], panel["title"]
        for target in panel["targets"]:
            assert target["datasource"]["uid"] == "${datasource}", panel["title"]


def test_panel_ids_are_unique_and_do_not_overlap(dashboard):
    ids = [p["id"] for p in dashboard["panels"]]
    assert len(ids) == len(set(ids))
    cells = set()
    for panel in dashboard["panels"]:
        pos = panel["gridPos"]
        assert pos["x"] + pos["w"] <= 24, panel["title"]
        for x in range(pos["x"], pos["x"] + pos["w"]):
            for y in range(pos["y"], pos["y"] + pos["h"]):
                assert (x, y) not in cells, f"{panel['title']} overlaps another panel"
                cells.add((x, y))


def test_queries_reference_only_exported_metrics_and_labels(dashboard):
    declared = _declared_series()
    seen = set()
    for panel in _panels(dashboard):
        for target in panel["targets"]:
            expr = target["expr"]
            for name, selector in re.findall(r"(wazuh_mcp_[a-z0-9_]+)\{([^}]*)\}", expr):
                assert name in declared, f"{panel['title']}: {name} is not exported"
                seen.add(name)
                for label in re.findall(r"([a-z_]+)\s*(?:=~|!~|!=|=)", selector):
                    if label in ("job", "instance"):  # added by Prometheus at scrape time
                        continue
                    assert label in declared[name], f"{panel['title']}: {name} has no label {label}"
            bare = set(re.findall(r"wazuh_mcp_[a-z0-9_]+", expr))
            assert bare <= set(declared), f"{panel['title']}: {bare - set(declared)}"
            for variable in re.findall(r"\$\{?([A-Za-z_]+)\}?", expr):
                assert variable in VARIABLES | BUILT_IN, f"{panel['title']}: unknown variable ${variable}"
    assert seen, "no metric selectors were found"


def test_every_metric_family_is_charted(dashboard):
    """A metric added to monitoring.py should get a panel (or be left out here on purpose)."""
    text = " ".join(t["expr"] for p in _panels(dashboard) for t in p["targets"])
    families = {m.name for m in REGISTRY.collect()}
    missing = {f for f in families if f not in text}
    assert not missing, f"not on the dashboard: {sorted(missing)}"
