import logging
import requests
from typing import Any, Dict, Optional
from version_compare import compare_versions

def ubuntu_ecosystem_match(ecosystem: str, os_release: Optional[str]) -> bool:
    if not ecosystem or not os_release:
        return False
    return f"Ubuntu:{os_release}" in ecosystem or f"Ubuntu:Pro:{os_release}" in ecosystem

def get_fixed_version_from_osv_affected(affected: Dict[str, Any]) -> Optional[str]:
    for r in affected.get("ranges", []) or []:
        for event in r.get("events", []) or []:
            if "fixed" in event:
                return event.get("fixed")
    return None

def fetch_ubuntu_osv(cve: str, config: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    base_url = config.get("providers", {}).get("ubuntu", {}).get("osv_api_url", "https://api.osv.dev/v1/vulns/").rstrip("/")
    osv_id = f"UBUNTU-{cve}"
    url = f"{base_url}/{osv_id}"

    try:
        r = requests.get(url, timeout=20)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()
    except Exception:
        logging.exception("Failed to fetch Ubuntu OSV for %s", cve)
        return None

def enrich_ubuntu(doc: Dict[str, Any], base_enrichment: Dict[str, Any], config: Dict[str, Any]) -> Dict[str, Any]:
    enrichment = base_enrichment.copy()
    cve = enrichment.get("cve")
    binary_package = enrichment.get("binary_package")
    installed_version = enrichment.get("installed_version")
    os_release = enrichment.get("os_release")

    enrichment.update({
        "vendor": "Canonical",
        "vendor_source": "ubuntu_osv",
        "vendor_reference": f"{config.get('providers', {}).get('ubuntu', {}).get('cve_page_base', 'https://ubuntu.com/security/')}{cve}" if cve else None,
    })

    if not cve or not binary_package or not os_release:
        enrichment.update({
            "fix_available": False,
            "status": "lookup_failed",
            "error": "Missing required fields: cve, package.name, or host.os.version",
            "recommended_action": "manual_review",
        })
        return enrichment

    osv = fetch_ubuntu_osv(cve, config)
    if not osv:
        enrichment.update({
            "fix_available": False,
            "status": "lookup_failed",
            "error": "Ubuntu OSV record not found or fetch failed",
            "recommended_action": "manual_review",
        })
        return enrichment

    candidates = []

    for affected in osv.get("affected", []) or []:
        pkg_info = affected.get("package", {}) or {}
        source_package = pkg_info.get("name")
        ecosystem = pkg_info.get("ecosystem", "")

        if not ubuntu_ecosystem_match(ecosystem, os_release):
            continue

        fixed_version = get_fixed_version_from_osv_affected(affected)

        candidates.append({
            "source_package": source_package,
            "ecosystem": ecosystem,
            "fixed_version": fixed_version,
            "affected": affected,
        })

    if not candidates:
        enrichment.update({
            "fix_available": False,
            "status": "not_affected_or_not_in_release",
            "source_package": None,
            "fixed_version": None,
            "recommended_action": "manual_review",
        })
        return enrichment

    exact = [c for c in candidates if c.get("source_package") == binary_package]

    if exact:
        chosen = exact[0]
    elif len(candidates) == 1:
        chosen = candidates[0]
    else:
        enrichment.update({
            "fix_available": False,
            "status": "multiple_source_packages_found",
            "source_package_candidates": [c.get("source_package") for c in candidates],
            "fixed_version": None,
            "recommended_action": "manual_review",
            "error": "Multiple source packages matched this CVE/release. Need binary-to-source mapping.",
        })
        return enrichment

    fixed_version = chosen.get("fixed_version")
    source_package = chosen.get("source_package")

    enrichment["source_package"] = source_package

    if fixed_version:
        is_installed_lower = True
        if installed_version:
            is_installed_lower = compare_versions("deb", installed_version, fixed_version) < 0

        enrichment.update({
            "fix_available": bool(is_installed_lower),
            "status": "vendor_fix_available" if is_installed_lower else "installed_version_not_lower_than_fixed",
            "fixed_version": fixed_version,
            "recommended_package": binary_package,
            "recommended_action": "upgrade_package" if is_installed_lower else "verify_detection",
        })
    else:
        enrichment.update({
            "fix_available": False,
            "status": "vendor_fix_pending",
            "fixed_version": None,
            "recommended_package": None,
            "recommended_action": "wait_for_vendor_fix",
        })

    return enrichment
