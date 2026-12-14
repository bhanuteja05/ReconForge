import json
import logging
from pathlib import Path

from ai_engine.false_positive_filter import FalsePositiveFilter
from ai_engine.risk_scoring import RiskScorer
from core.config import Config, sanitize_domain
from modules.security_headers import evaluate_response_headers
from modules.subdomain_takeover_check import SubdomainTakeoverChecker
from modules.vulnerability_scan import parse_nuclei_output
from reconforge.main import main
from reporting.sarif_export import SARIFExporter


def _silent_logger() -> logging.Logger:
    logger = logging.getLogger("reconforge-test")
    logger.handlers.clear()
    logger.addHandler(logging.NullHandler())
    return logger


def test_sanitize_domain_strips_scheme_and_unsafe_chars() -> None:
    assert sanitize_domain("https://Sub.Example.COM/login?x=1") == "sub.example.com"
    assert sanitize_domain("  http://test.org;rm -rf / ") == "test.org"


def test_false_positive_filter_removes_noise() -> None:
    cfg = Config("unit.example.com")
    fp = FalsePositiveFilter(cfg, _silent_logger())
    vulns = [
        {"template-id": "banner", "info": {"name": "Server Banner", "severity": "info"}},
        {"template-id": "hb", "info": {"name": "SSL Heartbeat Check", "severity": "low"}},
        {"template-id": "cve-1", "info": {"name": "Exposed Admin", "severity": "high"}},
    ]
    kept = fp.filter(vulns)
    assert len(kept) == 1
    assert kept[0]["template-id"] == "cve-1"


def test_risk_scorer_weights_and_clamps_to_100() -> None:
    cfg = Config("score.example.com")
    scorer = RiskScorer(cfg, _silent_logger())
    scores = scorer.score_hosts(
        live_hosts=["https://app.example.com"],
        ports={"https://app.example.com": {"22": {}, "5432": {}}},
        vulnerabilities=[
            {"host": "https://app.example.com", "info": {"severity": "critical"}}
        ] * 10,
        technologies={"https://app.example.com": {"framework": ["Struts"], "cms": ["WordPress"]}},
    )
    assert scores["https://app.example.com"] == 100


def test_sarif_exporter_builds_valid_schema(tmp_path) -> None:
    cfg = Config("sarif.example.com")
    cfg.output_dir = str(tmp_path)
    exporter = SARIFExporter(cfg, _silent_logger())
    out_path = exporter.export(
        {
            "target": "sarif.example.com",
            "vulnerabilities": [
                {
                    "template-id": "CVE-2025-0001",
                    "host": "https://app.sarif.example.com",
                    "info": {"name": "Auth Bypass", "severity": "critical"},
                }
            ],
            "subdomain_takeovers": [
                {"subdomain": "old.sarif.example.com", "cname": "dead.herokuapp.com"}
            ],
        }
    )
    sarif = json.loads(Path(out_path).read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["results"][0]["level"] == "error"


def test_demo_end_to_end_generates_all_reports() -> None:
    results = main("demo.example.com", demo=True, export_sarif=True)
    out_dir = Path(Config("demo.example.com").output_dir)
    assert (out_dir / "reconforge_results.json").exists()
    assert (out_dir / "reconforge_results.sarif").exists()
    assert (out_dir / "reconforge_report.html").exists()
    assert (out_dir / "reconforge_dashboard.html").exists()
    assert len(results["vulnerabilities"]) >= 2
    assert results["critical_assets"]


def test_security_headers_auditor_flags_missing_headers_and_cors() -> None:
    findings = evaluate_response_headers(
        "https://app.example.com",
        {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        },
    )
    ids = {f["template-id"] for f in findings}
    assert "cors-wildcard-with-credentials" in ids
    assert "header-missing-strict-transport-security" in ids
    assert "header-missing-content-security-policy" in ids


def test_nuclei_ndjson_and_takeover_detection() -> None:
    ndjson = '{"template-id":"cve-1","info":{"severity":"high"}}\n{"template-id":"cve-2","info":{"severity":"low"}}\n'
    parsed = parse_nuclei_output(ndjson)
    assert len(parsed) == 2

    cfg = Config("takeover.example.com")
    checker = SubdomainTakeoverChecker(cfg, _silent_logger())
    found = checker.check({"docs.takeover.example.com": {"CNAME": ["my-docs.s3.amazonaws.com"]}})
    assert len(found) == 1
    assert found[0]["provider"] == "AWS S3"
