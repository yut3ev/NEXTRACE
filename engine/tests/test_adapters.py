import json
from pathlib import Path

from nextrace.adapters.httpx import HttpxAdapter
from nextrace.adapters.dnsx import DnsxAdapter
from nextrace.adapters.registry import ToolRegistry
from nextrace.adapters.subfinder import SubfinderAdapter
from nextrace.adapters.katana import KatanaAdapter
from nextrace.adapters.ffuf import FfufAdapter


def test_subfinder_adapter_argv_and_parsing():
    adapter = SubfinderAdapter(custom_path="/fake/path/subfinder")
    argv = adapter.build_argv(["example.com"], {"all_sources": True})
    assert argv[0] == "/fake/path/subfinder"
    assert "-d" in argv
    assert "example.com" in argv
    assert "-all" in argv
    assert "-rl" in argv
    assert "5" in argv

    fake_stdout = """
    {"host":"api.example.com","source":"virustotal"}
    {"host":"admin.example.com","source":"alienvault"}
    malformed line to ignore
    """
    parsed = adapter.parse_output(fake_stdout, "")
    assert len(parsed) == 2
    assert parsed[0]["value"] == "api.example.com"
    assert parsed[0]["source"] == "virustotal"


def test_httpx_adapter_argv_and_parsing():
    adapter = HttpxAdapter(custom_path="/fake/path/httpx")
    argv = adapter.build_argv(["https://api.example.com"], {"rate_limit": 5})
    assert "-rate-limit" in argv
    assert "5" in argv
    assert "-follow-redirects=false" in argv

    fake_stdout = """
    {"url":"https://api.example.com/v1","status_code":200,"title":"API Portal","technologies":["Express","Node.js"]}
    """
    parsed = adapter.parse_output(fake_stdout, "")
    assert len(parsed) == 1
    assert parsed[0]["value"] == "https://api.example.com/v1"
    assert parsed[0]["status_code"] == 200
    assert "Express" in parsed[0]["technologies"]


def test_tool_registry_manifest_loading():
    manifest_path = Path(__file__).resolve().parent.parent.parent / "config" / "tool-manifest.yaml"
    registry = ToolRegistry(manifest_path)
    tools = registry.list_all_tools()
    assert len(tools) >= 6

    subfinder_status = registry.get_tool_status("subfinder")
    assert subfinder_status["id"] == "subfinder"
    assert subfinder_status["network_activity"] == "provider_dependent_passive"
    assert subfinder_status["execution_supported"] is True

    dnsx_status = registry.get_tool_status("dnsx")
    assert dnsx_status["execution_supported"] is True
    assert dnsx_status["network_scope_enforcement"] == "preflight_only"
    assert dnsx_status["egress_enforced"] is False
    assert dnsx_status["requires_external_egress_control"] is True
    assert dnsx_status["active_execution_allowed"] is False
    assert dnsx_status["execution_blocked_reason"]
    httpx_status = registry.get_tool_status("httpx")
    assert httpx_status["active_execution_allowed"] is False
    assert httpx_status["requires_external_egress_control"] is True
    assert subfinder_status["network_scope_enforcement"] == "passive_provider_dependent"
    assert subfinder_status["active_execution_allowed"] is True

    katana_status = registry.get_tool_status("katana")
    assert katana_status["execution_supported"] is True
    assert katana_status["active_execution_allowed"] is False
    assert katana_status["requires_external_egress_control"] is True
    assert katana_status["execution_blocked_reason"]



def test_generic_cli_adapter_refuses_unsafe_fallback_execution():
    from nextrace.adapters.registry import GenericCliAdapter

    adapter = GenericCliAdapter(
        tool_id="katana",
        executable="katana",
        capability="bounded_web_crawl",
        network_activity="active_http",
    )
    import pytest

    with pytest.raises(NotImplementedError, match="dedicated, validated adapter"):
        adapter.validate_config({})
    with pytest.raises(NotImplementedError, match="generic CLI argument construction is unsafe"):
        adapter.build_argv(["https://example.com"], {})
    with pytest.raises(NotImplementedError, match="output parsing is not implemented"):
        adapter.parse_output('{"url":"https://example.com"}', "")



def test_httpx_adapter_rejects_invalid_rate_and_timeout_configuration():
    import pytest

    adapter = HttpxAdapter(custom_path="/fake/path/httpx")
    for config in (
        {"rate_limit": True},
        {"rate_limit": 0},
        {"rate_limit": 51},
        {"rate_limit": "5"},
        {"timeout": 0},
        {"timeout": 3601},
        {"timeout": True},
        {"all_sources": "yes"},
    ):
        with pytest.raises(ValueError):
            adapter.validate_config(config)


def test_subfinder_adapter_rejects_invalid_configuration():
    import pytest

    adapter = SubfinderAdapter(custom_path="/fake/path/subfinder")
    for config in (
        {"all_sources": "yes"},
        {"timeout": 0},
        {"timeout": 3601},
        {"timeout": True},
        {"rate_limit": 0},
        {"rate_limit": 21},
        {"rate_limit": True},
        {"rate_limit": "4"},
    ):
        with pytest.raises(ValueError):
            adapter.validate_config(config)



def test_dnsx_adapter_builds_bounded_dns_only_command_and_parses_answers():
    adapter = DnsxAdapter(custom_path="/fake/path/dnsx")
    argv = adapter.build_argv(
        ["example.com"],
        {"rate_limit": 4, "record_a": True, "record_aaaa": True, "record_cname": True},
    )
    assert argv[0] == "/fake/path/dnsx"
    assert "-json" in argv
    assert "-resp" in argv
    assert "-rl" in argv
    assert "4" in argv
    assert "-d" in argv
    assert "example.com" in argv

    normalized = adapter.build_argv(["https://Example.COM:443/path"], {"rate_limit": 2})
    assert "example.com" in normalized
    assert "https://Example.COM:443/path" not in normalized

    import pytest
    with pytest.raises(ValueError, match="IP literals"):
        adapter.build_argv(["192.0.2.1"], {})

    output = """
    {"host":"example.com","a":["192.0.2.10","not-an-ip"],"aaaa":["2001:db8::1"],"cname":["edge.example.net"]}
    {"host":"example.com","a":["192.0.2.10"]}
    malformed json
    """
    parsed = adapter.parse_output(output, "")
    values = {(item["asset_type"], item["value"]) for item in parsed}
    assert ("domain", "example.com") in values
    assert ("ip", "192.0.2.10") in values
    assert ("ip", "2001:db8::1") in values
    assert ("domain", "edge.example.net") in values
    assert len(parsed) == 4

    malformed = adapter.parse_output(
        '{"host":"bad host !","a":[],"cname":["not a valid hostname !"]}',
        "",
    )
    assert malformed == []


def test_dnsx_adapter_rejects_unsafe_configuration():
    import pytest

    adapter = DnsxAdapter(custom_path="/fake/path/dnsx")
    for config in (
        {"rate_limit": True},
        {"rate_limit": 0},
        {"rate_limit": 21},
        {"rate_limit": "3"},
        {"timeout": 0},
        {"timeout": 3601},
        {"record_a": "yes"},
    ):
        with pytest.raises(ValueError):
            adapter.validate_config(config)


def test_subfinder_canonicalizes_targets_and_rejects_ip_literals():
    import pytest

    adapter = SubfinderAdapter(custom_path="/fake/path/subfinder")
    argv = adapter.build_argv(
        ["https://Example.COM:443/path", "example.com", "api.example.com"],
        {},
    )
    domains = [argv[index + 1] for index, value in enumerate(argv[:-1]) if value == "-d"]
    assert domains == ["example.com", "api.example.com"]

    with pytest.raises(ValueError, match="IP literals"):
        adapter.build_argv(["192.0.2.10"], {})


def test_subfinder_parser_rejects_invalid_hosts_and_deduplicates():
    adapter = SubfinderAdapter(custom_path="/fake/path/subfinder")
    parsed = adapter.parse_output(
        '{"host":"API.Example.com.","source":"one"}\n'
        '{"host":"api.example.com","source":"two"}\n'
        '{"host":"bad host !","source":"invalid"}\n'
        '{"host":"192.0.2.1","source":"ip"}',
        "",
    )
    assert len(parsed) == 1
    assert parsed[0]["value"] == "api.example.com"


def test_dnsx_requires_at_least_one_record_type():
    import pytest

    adapter = DnsxAdapter(custom_path="/fake/path/dnsx")
    with pytest.raises(ValueError, match="At least one DNS record type"):
        adapter.validate_config({
            "record_a": False,
            "record_aaaa": False,
            "record_cname": False,
        })


def test_katana_extracts_bounded_js_and_api_references_offline():
    adapter = KatanaAdapter(custom_path="/fake/path/katana")
    stdout = '''
    {"url":"https://app.example.com/","status_code":200,
     "response":{"body":"<script src='/static/app.js'></script> fetch('/api/v2/users'); const gql='/graphql'; const external='https://outside.invalid/ignore';"}}
    '''
    parsed = adapter.parse_output(stdout, "")
    by_value = {item["value"]: item for item in parsed}

    assert "https://app.example.com/" in by_value
    assert by_value["https://app.example.com/static/app.js"]["asset_type"] == "js_file"
    assert by_value["https://app.example.com/api/v2/users"]["asset_type"] == "endpoint"
    assert by_value["https://app.example.com/graphql"]["asset_type"] == "endpoint"
    assert by_value["https://outside.invalid/ignore"]["asset_type"] == "url"
    assert all(item["evidence_type"] == "offline_response_reference"
               for value, item in by_value.items() if value != "https://app.example.com/")


def test_katana_extracts_static_routes_from_captured_js_bundle_only():
    adapter = KatanaAdapter(custom_path="/fake/path/katana")
    stdout = '''
    {"url":"https://app.example.com/assets/app.js","status_code":200,
     "response":{"headers":{"content-type":"application/javascript"},
     "body":"const users = '/api/v3/users'; fetch('/account/profile'); axios.get('https://api.example.com/v1/items'); const xhr = new XMLHttpRequest(); xhr.open('GET', '/api/v3/search'); const label='not a route'; //# sourceMappingURL=app.js.map"}}
    '''
    parsed = adapter.parse_output(stdout, "")
    by_value = {item["value"]: item for item in parsed}
    assert "https://app.example.com/api/v3/users" in by_value
    assert "https://app.example.com/account/profile" in by_value
    assert "https://api.example.com/v1/items" in by_value
    assert "https://app.example.com/api/v3/search" in by_value
    assert "https://app.example.com/not%20a%20route" not in by_value
    extracted = [item for item in parsed if item.get("source") == "katana_response_parse"]
    assert extracted
    assert all(item.get("source_map_reference") == "app.js.map" for item in extracted)


def test_katana_js_extractor_rejects_unsafe_schemes_and_protocol_relative_hosts():
    from nextrace.adapters.katana import _extract_js_bundle_references

    body = """
    fetch('/api/users');
    fetch('//attacker.invalid/steal');
    fetch('javascript:alert(1)');
    fetch('data:text/plain,hello');
    const ignored = 'ordinary text';
    """
    parsed = _extract_js_bundle_references(body, "https://app.example.com/assets/app.js")
    values = {item["value"] for item in parsed}
    assert values == {"https://app.example.com/api/users"}
    assert _extract_js_bundle_references(body, "javascript:alert(1)") == []


def test_katana_js_extractor_enforces_output_limit_and_body_bound():
    from nextrace.adapters.katana import _extract_js_bundle_references

    body = ";".join("fetch('/api/item%d')" % index for index in range(20))
    parsed = _extract_js_bundle_references(body, "https://app.example.com/app.js", limit=5)
    assert len(parsed) == 5
    oversized = "x" * 1_000_001 + " fetch('/api/late')"
    assert _extract_js_bundle_references(
        oversized, "https://app.example.com/app.js"
    ) == []


def test_ffuf_adapter_enforces_bounded_wordlist_rate_and_target_shape(tmp_path):
    wordlist = tmp_path / "paths.txt"
    wordlist.write_text("admin\napi\nhealth\n", encoding="utf-8")
    adapter = FfufAdapter(custom_path="/fake/path/ffuf")
    config = {"wordlist_path": str(wordlist), "rate_limit": 2, "timeout": 120}
    argv = adapter.build_argv(["https://app.example.com/"], config)
    assert argv[0] == "/fake/path/ffuf"
    assert "-rate" in argv and "2" in argv
    assert "https://app.example.com/FUZZ" in argv

    import pytest
    with pytest.raises(ValueError, match="query, or fragment"):
        adapter.build_argv(["https://app.example.com/?token=secret"], config)
    with pytest.raises(ValueError, match="rate_limit"):
        adapter.validate_config({**config, "rate_limit": 4})


def test_ffuf_parser_caps_results_and_rejects_malformed_rows():
    adapter = FfufAdapter(custom_path="/fake/path/ffuf")
    rows = [
        {"url": "https://app.example.com/path-%d" % index, "status": 200, "length": 10}
        for index in range(adapter.MAX_RESULTS + 5)
    ]
    rows.extend([{"url": "javascript:alert(1)", "status": 200}, None])
    parsed = adapter.parse_output(json.dumps({"results": rows}), "")
    assert len(parsed) == adapter.MAX_RESULTS
