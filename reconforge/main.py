import os
import time
from datetime import datetime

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

from ai_engine.risk_scoring import RiskScorer
from ai_engine.false_positive_filter import FalsePositiveFilter
from ai_engine.attack_surface_analysis import AttackSurfaceAnalyzer

from reporting.html_report import HTMLReportWriter
from reporting.json_export import JSONExporter
from reporting.dashboard_generator import DashboardGenerator


def main(target_domain: str) -> None:
    start_time = time.time()
    config = Config(target_domain)
    logger = get_logger(config)

    banner("ReconForge - Advanced Bug Bounty Reconnaissance", logger)
    logger.info("[INFO] Starting reconnaissance")

    os.makedirs(config.output_dir, exist_ok=True)
    os.makedirs(config.log_dir, exist_ok=True)

    results = {
        "target": target_domain,
        "started_at": datetime.utcnow().isoformat() + "Z",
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

    tm = ThreadManager(max_workers=config.max_workers)

    # 1. Subdomain enumeration
    logger.info("[INFO] Enumerating subdomains")
    sub_enum = SubdomainEnumerator(config, logger)
    results["subdomains"] = sub_enum.enumerate()

    # 2. DNS intelligence
    logger.info("[INFO] Collecting DNS intelligence")
    dns_intel = DNSIntelligence(config, logger)
    results["dns_records"] = dns_intel.collect(results["subdomains"])

    # 3. Live host detection
    logger.info("[INFO] Detecting live hosts")
    live_detector = LiveHostDetector(config, logger, tm)
    results["live_hosts"] = live_detector.detect(results["subdomains"])

    # 4. Screenshot capture
    logger.info("[INFO] Capturing screenshots")
    screenshotter = ScreenshotCapture(config, logger, tm)
    results["screenshots"] = screenshotter.capture(results["live_hosts"])

    # 5. Technology stack detection
    logger.info("[INFO] Detecting technology stacks")
    tech_detector = TechStackDetector(config, logger, tm)
    results["technologies"] = tech_detector.detect(results["live_hosts"])

    # 6. Port scanning
    logger.info("[INFO] Scanning ports and services")
    port_scanner = PortScanner(config, logger, tm)
    results["ports"] = port_scanner.scan(results["live_hosts"])

    # 7. Vulnerability scanning
    logger.info("[INFO] Running vulnerability scan")
    vuln_scanner = VulnerabilityScanner(config, logger)
    results["vulnerabilities"] = vuln_scanner.scan(results["live_hosts"])

    # 8. Directory & endpoint discovery
    logger.info("[INFO] Discovering directories and endpoints")
    dir_discovery = DirectoryDiscovery(config, logger, tm)
    results["directories"] = dir_discovery.discover(results["live_hosts"])

    # 9. Subdomain takeover detection
    logger.info("[INFO] Checking for subdomain takeover issues")
    takeover_checker = SubdomainTakeoverChecker(config, logger)
    results["subdomain_takeovers"] = takeover_checker.check(results["dns_records"])

    # 10. API endpoint discovery
    logger.info("[INFO] Discovering API endpoints")
    api_finder = APIEndpointFinder(config, logger, tm)
    results["api_endpoints"] = api_finder.find(results["live_hosts"])

    # 11. Dark web breach check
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

    dashboard_gen = DashboardGenerator(config, logger)
    dashboard_path = dashboard_gen.generate(results)

    duration = time.time() - start_time
    results["finished_at"] = datetime.utcnow().isoformat() + "Z"
    results["duration_seconds"] = duration

    logger.info(f"[INFO] Reconnaissance completed in {duration:.2f} seconds")
    logger.info(f"[INFO] HTML report: {html_report_path}")
    logger.info(f"[INFO] JSON export: {json_path}")
    logger.info(f"[INFO] Dashboard: {dashboard_path}")

