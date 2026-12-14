import os
import time
from datetime import datetime, timezone
from typing import Any, Dict

from core.config import Config
from core.logger import get_logger, banner
from core.thread_manager import ThreadManager

from modules.subdomain_enum import SubdomainEnumerator
from modules.dns_intelligence import DNSIntelligence
from modules.live_host_detection import LiveHostDetector
from modules.screenshot_capture import ScreenshotCapture
from modules.tech_stack_detector import TechStackDetector
from modules.port_scanner import PortScanner
from modules.vulnerability_scan import VulnerabilityScanner
from modules.directory_discovery import DirectoryDiscovery
from modules.subdomain_takeover_check import SubdomainTakeoverChecker
from modules.api_endpoint_finder import APIEndpointFinder
from modules.darkweb_breach_check import DarkwebBreachChecker
from modules.security_headers import SecurityHeaderAuditor, evaluate_response_headers

from ai_engine.risk_scoring import RiskScorer
from ai_engine.false_positive_filter import FalsePositiveFilter
from ai_engine.attack_surface_analysis import AttackSurfaceAnalyzer

from reporting.html_report import HTMLReportWriter
from reporting.json_export import JSONExporter
from reporting.dashboard_generator import DashboardGenerator
from reporting.sarif_export import SARIFExporter


def _build_demo_findings(target_domain: str) -> Dict[str, Any]:
    """Return realistic offline findings for deterministic testing and CI demos."""
    api_host = f"api.{target_domain}"
    portal_host = f"portal.{target_domain}"
    legacy_host = f"legacy.{target_domain}"
    return {
        "subdomains": [api_host, portal_host, legacy_host],
        "dns_records": {
            api_host: {"A": ["203.0.113.10"]},
            portal_host: {"A": ["203.0.113.20"]},
            legacy_host: {"CNAME": ["old-app.herokuapp.com"]},
        },
        "live_hosts": [f"https://{api_host}", f"https://{portal_host}"],
        "screenshots": {},
        "technologies": {
            f"https://{api_host}": {"framework": ["FastAPI"], "cms": []},
            f"https://{portal_host}": {"framework": ["Struts"], "cms": ["WordPress"]},
        },
        "ports": {
            f"https://{api_host}": {"443": {"service": "https"}, "5432": {"service": "postgresql"}},
            f"https://{portal_host}": {"80": {"service": "http"}, "22": {"service": "ssh"}},
        },
        "vulnerabilities": [
            {
                "template-id": "CVE-2024-DEMO-001",
                "host": f"https://{portal_host}",
                "info": {
                    "name": "Exposed Admin Interface Without MFA",
                    "severity": "high",
                    "description": "Administrative endpoint reachable over unencrypted HTTP.",
                },
            },
            {
                "template-id": "info-server-banner",
                "host": f"https://{api_host}",
                "info": {"name": "HTTP Server Banner", "severity": "info"},
            },
        ],
        "directories": {f"https://{portal_host}": ["/admin", "/.env.bak"]},
        "subdomain_takeovers": [
            {"subdomain": legacy_host, "cname": "old-app.herokuapp.com", "provider": "Heroku"}
        ],
        "api_endpoints": {f"https://{api_host}": ["/api/v1/health", "/api/v1/auth/token"]},
        "darkweb_breaches": [],
    }


def main(target_domain: str, demo: bool = False, export_sarif: bool = True) -> Dict[str, Any]:
    start_time = time.time()
    config = Config(target_domain)
    logger = get_logger(config)

    banner("ReconForge - Advanced Bug Bounty Reconnaissance", logger)
    logger.info(f"[INFO] Starting reconnaissance (demo={demo})")

    os.makedirs(config.output_dir, exist_ok=True)
    os.makedirs(config.log_dir, exist_ok=True)

    results: Dict[str, Any] = {
        "target": target_domain,
        "started_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "subdomains": [],
        "dns_records": {},
        "live_hosts": [],
        "screenshots": {},
        "technologies": {},
        "ports": {},
        "vulnerabilities": [],
        "directories": {},
        "subdomain_takeovers": [],
        "api_endpoints": {},
        "darkweb_breaches": [],
        "risk_scores": {},
        "critical_assets": [],
    }

    if demo:
        results.update(_build_demo_findings(config.target))
        results["vulnerabilities"].extend(
            evaluate_response_headers(
                f"https://portal.{config.target}",
                {
                    "Server": "nginx",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        )
    else:
        tm = ThreadManager(max_workers=config.max_workers)

        logger.info("[INFO] Enumerating subdomains")
        sub_enum = SubdomainEnumerator(config, logger)
        results["subdomains"] = sub_enum.enumerate()

        logger.info("[INFO] Collecting DNS intelligence")
        dns_intel = DNSIntelligence(config, logger)
        results["dns_records"] = dns_intel.collect(results["subdomains"])

        logger.info("[INFO] Detecting live hosts")
        live_detector = LiveHostDetector(config, logger, tm)
        results["live_hosts"] = live_detector.detect(results["subdomains"])

        logger.info("[INFO] Capturing screenshots")
        screenshotter = ScreenshotCapture(config, logger, tm)
        results["screenshots"] = screenshotter.capture(results["live_hosts"])

        logger.info("[INFO] Detecting technology stacks")
        tech_detector = TechStackDetector(config, logger, tm)
        results["technologies"] = tech_detector.detect(results["live_hosts"])

        logger.info("[INFO] Scanning ports and services")
        port_scanner = PortScanner(config, logger, tm)
        results["ports"] = port_scanner.scan(results["live_hosts"])

        logger.info("[INFO] Running vulnerability scan")
        vuln_scanner = VulnerabilityScanner(config, logger)
        results["vulnerabilities"] = vuln_scanner.scan(results["live_hosts"])

        logger.info("[INFO] Discovering directories and endpoints")
        dir_discovery = DirectoryDiscovery(config, logger, tm)
        results["directories"] = dir_discovery.discover(results["live_hosts"])

        logger.info("[INFO] Checking for subdomain takeover issues")
        takeover_checker = SubdomainTakeoverChecker(config, logger)
        results["subdomain_takeovers"] = takeover_checker.check(results["dns_records"])

        logger.info("[INFO] Discovering API endpoints")
        api_finder = APIEndpointFinder(config, logger, tm)
        results["api_endpoints"] = api_finder.find(results["live_hosts"])

        logger.info("[INFO] Auditing HTTP security headers & CORS policies")
        header_auditor = SecurityHeaderAuditor(config, logger)
        results["vulnerabilities"].extend(header_auditor.audit(results["live_hosts"]))

        logger.info("[INFO] Checking dark web / breach data")
        darkweb_checker = DarkwebBreachChecker(config, logger)
        results["darkweb_breaches"] = darkweb_checker.check(target_domain)

    # AI Intelligence Layer
    logger.info("[INFO] Performing AI-driven risk and attack surface analysis")
    fp_filter = FalsePositiveFilter(config, logger)
    filtered_vulns = fp_filter.filter(results["vulnerabilities"])
    results["vulnerabilities"] = filtered_vulns

    risk_scorer = RiskScorer(config, logger)
    results["risk_scores"] = risk_scorer.score_hosts(
        live_hosts=results["live_hosts"],
        ports=results["ports"],
        vulnerabilities=results["vulnerabilities"],
        technologies=results["technologies"],
    )

    attack_surface = AttackSurfaceAnalyzer(config, logger)
    results["critical_assets"] = attack_surface.identify_critical_assets(
        live_hosts=results["live_hosts"],
        risk_scores=results["risk_scores"],
        vulnerabilities=results["vulnerabilities"],
        ports=results["ports"],
    )

    # Reporting
    logger.info("[INFO] Generating security report")
    html_writer = HTMLReportWriter(config, logger)
    html_report_path = html_writer.write(results)

    json_exporter = JSONExporter(config, logger)
    json_path = json_exporter.export(results)

    sarif_path = None
    if export_sarif:
        sarif_exporter = SARIFExporter(config, logger)
        sarif_path = sarif_exporter.export(results)

    dashboard_gen = DashboardGenerator(config, logger)
    dashboard_path = dashboard_gen.generate(results)

    duration = time.time() - start_time
    results["finished_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    results["duration_seconds"] = duration

    logger.info(f"[INFO] Reconnaissance completed in {duration:.2f} seconds")
    logger.info(f"[INFO] HTML report: {html_report_path}")
    logger.info(f"[INFO] JSON export: {json_path}")
    if sarif_path:
        logger.info(f"[INFO] SARIF export: {sarif_path}")
    logger.info(f"[INFO] Dashboard: {dashboard_path}")
    return results

