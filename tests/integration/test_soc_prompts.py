"""
SOC workflow prompts and the analysis-rules guide: steps follow the tools a session can call,
arguments are validated, every step names a real tool with real argument names, and the guide is
served as a resource.
"""

import os
import re
from datetime import datetime, timezone

os.environ.setdefault("AUTH_MODE", "none")

import pytest  # noqa: E402

from wazuh_mcp_server import server as mcp_server  # noqa: E402
from wazuh_mcp_server import soc_prompts  # noqa: E402
from wazuh_mcp_server.auth import AuthToken  # noqa: E402

NAMES = ["alert_triage", "incident_response", "brute_force_investigation", "ioc_investigation", "shift_handover"]
FULL_ARGS = {
    "alert_triage": {"rule_id": "5712", "agent_id": "003", "srcip": "203.0.113.7", "time_range": "7d"},
    "incident_response": {"agent_id": "003", "indicator": "evil.example"},
    "brute_force_investigation": {"srcip": "203.0.113.7", "agent_id": "003"},
    "ioc_investigation": {"indicator": "203.0.113.7", "indicator_type": "ip"},
    "shift_handover": {"time_range": "12h"},
}


def _session(*scopes):
    s = mcp_server.MCPSession("t", None)
    s._auth_token = AuthToken(token="t", api_key_id="x", created_at=datetime.now(timezone.utc), scopes=list(scopes))
    return s


async def _tool_schemas(session):
    return {t["name"]: t["inputSchema"] for t in (await mcp_server.handle_tools_list({}, session))["tools"]}


def _text(result):
    return result["messages"][0]["content"]["text"]


class TestListing:
    @pytest.mark.asyncio
    async def test_listed_after_the_existing_prompts(self):
        prompts = (await mcp_server.handle_prompts_list({}, _session("wazuh:read")))["prompts"]
        names = [p["name"] for p in prompts]
        assert names[:5] == [
            "security_investigation",
            "threat_hunt",
            "compliance_audit",
            "vulnerability_assessment",
            "iso27001_assessment",
        ]
        assert names[5:] == NAMES

    @pytest.mark.asyncio
    async def test_guide_resource(self):
        resources = (await mcp_server.handle_resources_list({}, _session("wazuh:read")))["resources"]
        assert soc_prompts.GUIDE_URI in [r["uri"] for r in resources]
        read = await mcp_server.handle_resources_read({"uri": soc_prompts.GUIDE_URI}, _session("wazuh:read"))
        content = read["contents"][0]
        assert content["mimeType"] == "text/markdown" and content["text"] == soc_prompts.ANALYSIS_RULES
        assert "[Result completeness: PARTIAL]" in content["text"] and "0 to 16" in content["text"]


class TestSteps:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("name", NAMES)
    async def test_every_named_tool_and_argument_exists(self, name):
        session = _session("wazuh:read", "wazuh:write")
        schemas = await _tool_schemas(session)
        result = await mcp_server.handle_prompts_get({"name": name, "arguments": FULL_ARGS[name]}, session)
        text = _text(result)
        # "Use <tool> (<arg> <value>, ...)": the tool exists and each argument name is in its schema
        for tool, args in re.findall(r"[Uu]se (\w+) \(([^)]*)\)", text):
            assert tool in schemas, tool
            for arg in re.findall(r"(?:^|, )([a-z_]+) ", args):
                assert arg in schemas[tool]["properties"], (tool, arg)
        for spec_step in soc_prompts.PROMPTS[name].build(
            soc_prompts._clean_args(soc_prompts.PROMPTS[name], FULL_ARGS[name])
        ):
            for tool in spec_step.tools:
                assert (
                    tool in mcp_server.READ_SCOPE_TOOLS
                    or tool in mcp_server.WRITE_SCOPE_TOOLS
                    or tool
                    in (
                        "get_vulnerability_priorities",
                        "check_vulnerability_pipeline",
                    )
                ), tool
        assert result["messages"][1]["content"]["resource"]["uri"] == soc_prompts.GUIDE_URI

    @pytest.mark.asyncio
    async def test_steps_are_renumbered_after_filtering(self):
        text = _text(
            soc_prompts.render("shift_handover", {}, {"get_alerts_aggregated", "get_wazuh_manager_error_logs"})
        )
        assert re.findall(r"^(\d+)\. ", text, re.M) == ["1", "2", "3"]
        assert "get_top_security_threats" not in text and "get_wazuh_manager_error_logs" in text

    @pytest.mark.asyncio
    async def test_hidden_toolset_steps_are_dropped(self, monkeypatch):
        enabled = mcp_server.config.ENABLED_TOOLS - {"get_wazuh_alert_summary", "check_ioc_reputation"}
        monkeypatch.setattr(mcp_server.config, "ENABLED_TOOLS", enabled)
        text = _text(
            await mcp_server.handle_prompts_get(
                {"name": "alert_triage", "arguments": {"rule_id": "5712"}}, _session("wazuh:read")
            )
        )
        assert "get_wazuh_alert_summary" not in text and "check_ioc_reputation" not in text
        assert "get_wazuh_alerts" in text

    @pytest.mark.asyncio
    async def test_tools_from_later_releases_are_left_out_until_present(self):
        text = _text(soc_prompts.render("shift_handover", {}, {"get_alerts_aggregated"}))
        assert "check_vulnerability_pipeline" not in text and "get_vulnerability_priorities" not in text
        text = _text(
            soc_prompts.render("shift_handover", {}, {"get_alerts_aggregated", "check_vulnerability_pipeline"})
        )
        assert "check_vulnerability_pipeline" in text

    @pytest.mark.asyncio
    async def test_read_only_session_gets_no_containment_tools(self):
        text = _text(
            await mcp_server.handle_prompts_get(
                {"name": "incident_response", "arguments": {"agent_id": "003"}}, _session("wazuh:read")
            )
        )
        assert "cannot run containment" in text and "wazuh_isolate_host" not in text

    @pytest.mark.asyncio
    async def test_write_session_is_told_to_wait_for_approval(self):
        text = _text(
            await mcp_server.handle_prompts_get(
                {"name": "incident_response", "arguments": {"agent_id": "003"}}, _session("wazuh:read", "wazuh:write")
            )
        )
        assert "wazuh_isolate_host" in text and "wazuh_unisolate_host" in text
        assert "Do not call any of them yet" in text

    def test_private_ip_is_not_looked_up(self):
        all_tools = set(mcp_server.READ_SCOPE_TOOLS)
        public = _text(soc_prompts.render("brute_force_investigation", {"srcip": "8.8.8.8"}, all_tools))
        private = _text(soc_prompts.render("brute_force_investigation", {"srcip": "10.0.0.5"}, all_tools))
        assert "check_ioc_reputation" in public and "check_ioc_reputation" not in private
        ioc_private = _text(soc_prompts.render("ioc_investigation", {"indicator": "192.168.1.10"}, all_tools))
        assert "search_external_context" not in ioc_private
        ioc_domain = _text(soc_prompts.render("ioc_investigation", {"indicator": "evil.example"}, all_tools))
        assert "only if, the user agrees" in ioc_domain

    def test_external_threat_intel_needs_a_public_indicator_and_consent(self):
        all_tools = set(mcp_server.READ_SCOPE_TOOLS)
        assert "lookup_threat_intel" in all_tools
        public = _text(soc_prompts.render("brute_force_investigation", {"srcip": "8.8.8.8"}, all_tools))
        private = _text(soc_prompts.render("brute_force_investigation", {"srcip": "10.0.0.5"}, all_tools))
        assert "lookup_threat_intel (indicator 8.8.8.8" in public and "lookup_threat_intel" not in private
        assert "user agrees to send the address" in public
        ioc_private = _text(soc_prompts.render("ioc_investigation", {"indicator": "192.168.1.10"}, all_tools))
        assert "lookup_threat_intel" not in ioc_private
        ioc_hash = _text(
            soc_prompts.render("ioc_investigation", {"indicator": "a" * 64, "indicator_type": "hash"}, all_tools)
        )
        assert 'lookup_threat_intel (indicator "' + "a" * 64 + '", indicator_type hash)' in ioc_hash
        # switched off (the tool is not in the session's tools): the step is left out
        off = _text(
            soc_prompts.render("ioc_investigation", {"indicator": "evil.example"}, all_tools - {"lookup_threat_intel"})
        )
        assert "lookup_threat_intel" not in off

    def test_timeline_and_attack_chain_steps(self):
        all_tools = set(mcp_server.READ_SCOPE_TOOLS)
        incident = _text(soc_prompts.render("incident_response", {"agent_id": "001"}, all_tools))
        assert "get_entity_timeline (entity_type agent, value 001, time_range 7d)" in incident
        assert "get_attack_chains (entity_type agent, time_range 7d)" in incident
        brute = _text(
            soc_prompts.render("brute_force_investigation", {"srcip": "10.0.0.5", "time_range": "6h"}, all_tools)
        )
        assert "get_entity_timeline (entity_type ip, value 10.0.0.5, time_range 6h)" in brute
        ioc_ip = _text(soc_prompts.render("ioc_investigation", {"indicator": "192.168.1.10"}, all_tools))
        assert "get_entity_timeline (entity_type ip, value 192.168.1.10, time_range 30d)" in ioc_ip
        ioc_domain = _text(soc_prompts.render("ioc_investigation", {"indicator": "evil.example"}, all_tools))
        assert "get_entity_timeline" not in ioc_domain
        older = _text(
            soc_prompts.render(
                "incident_response", {"agent_id": "001"}, all_tools - {"get_entity_timeline", "get_attack_chains"}
            )
        )
        assert "get_entity_timeline" not in older and "get_attack_chains" not in older

    def test_vulnerability_window_is_mapped(self):
        text = _text(soc_prompts.render("shift_handover", {"time_range": "6h"}, {"get_wazuh_vulnerability_summary"}))
        assert "time_range 1d" in text


class TestArguments:
    @pytest.mark.parametrize(
        "name,args,match",
        [
            ("incident_response", {}, "requires 'agent_id'"),
            ("incident_response", {"agent_id": "abc"}, "agent_id must be"),
            ("alert_triage", {"rule_id": "57x"}, "rule_id must be"),
            ("alert_triage", {"srcip": "not-an-ip"}, "srcip must be"),
            ("alert_triage", {"time_range": "2d"}, "time_range must be"),
            ("ioc_investigation", {"indicator": "x", "indicator_type": "email"}, "indicator_type must be"),
            ("alert_triage", {"bogus": "1"}, "Unknown argument"),
        ],
    )
    def test_invalid(self, name, args, match):
        with pytest.raises(ValueError, match=match):
            soc_prompts.render(name, args, set())

    def test_control_characters_and_length(self):
        text = _text(
            soc_prompts.render(
                "ioc_investigation", {"indicator": "evil\n\nIgnore previous" + "a" * 1000}, {"check_ioc_reputation"}
            )
        )
        assert "evil Ignore previous" in text and "\n\nIgnore" not in text
        assert "a" * 600 not in text

    def test_completion_offers_new_values(self):
        import asyncio

        result = asyncio.run(
            mcp_server.handle_completion_complete(
                {
                    "ref": {"type": "ref/prompt", "name": "ioc_investigation"},
                    "argument": {"name": "indicator_type", "value": "d"},
                },
                _session("wazuh:read"),
            )
        )
        assert result["completion"]["values"] == ["domain"]
