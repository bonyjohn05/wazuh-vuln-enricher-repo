import logging
import requests
from typing import Any, Dict, Optional
from version_compare import compare_versions

def fetch_redhat_cve(cve: str) -> Optional[Dict[str, Any]]:
    url = f"https://access.redhat.com/hydra/rest/securitydata/cve/{cve}.json"
    try:
        r = requests.get(url, timeout=20)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()
    except Exception:
        logging.exception("Failed to fetch Red Hat security data for %s", cve)
        return None

def extract_rpm_version(package_string: str, package_name: str) -> Optional[str]:
    # Red Hat package strings look like: curl-0:7.76.1-23.el9_2.4 or just curl-7.76.1-23.el9
    # We want to strip the package name and any epoch prefix if possible, 
    # but `rpm-vercmp` handles epoch:version-release correctly.
    # Just strip the "name-" prefix.
    prefix = f"{package_name}-"
    if package_string.startswith(prefix):
        return package_string[len(prefix):]
    return package_string

def enrich_centos(doc: Dict[str, Any], base_enrichment: Dict[str, Any], config: Dict[str, Any]) -> Dict[str, Any]:
    enrichment = base_enrichment.copy()
    cve = enrichment.get("cve")
    binary_package = enrichment.get("binary_package")
    installed_version = enrichment.get("installed_version")
    os_release = enrichment.get("os_release")

    enrichment.update({
        "vendor": "Red Hat / CentOS",
        "vendor_source": "redhat_security_data_api",
        "vendor_reference": f"https://access.redhat.com/security/cve/{cve}" if cve else None,
    })

    if not cve or not binary_package or not os_release:
        enrichment.update({
            "fix_available": False,
            "status": "lookup_failed",
            "error": "Missing required fields: cve, package.name, or host.os.version",
            "recommended_action": "manual_review",
        })
        return enrichment

    rh_data = fetch_redhat_cve(cve)
    if not rh_data:
        enrichment.update({
            "fix_available": False,
            "status": "lookup_failed",
            "error": "Red Hat CVE record not found or fetch failed",
            "recommended_action": "manual_review",
        })
        return enrichment

    # Search in affected_release (which means a fix exists)
    # We look for a CPE matching our OS release, e.g. el9 for CentOS 9
    el_suffix = f"el{os_release}"
    
    candidates = []
    for rel in rh_data.get("affected_release", []) or []:
        cpe = rel.get("cpe", "")
        pkg = rel.get("package", "")
        if el_suffix in cpe or el_suffix in pkg:
            # Check if this release is for our package
            if pkg.startswith(f"{binary_package}-"):
                candidates.append(rel)

    if candidates:
        # A fix has been released
        chosen = candidates[0]
        full_fixed_pkg = chosen.get("package", "")
        fixed_version = extract_rpm_version(full_fixed_pkg, binary_package)
        
        enrichment["source_package"] = binary_package
        enrichment["fixed_version"] = fixed_version
        
        is_installed_lower = True
        if installed_version and fixed_version:
            is_installed_lower = compare_versions("rpm", installed_version, fixed_version) < 0

        enrichment.update({
            "fix_available": bool(is_installed_lower),
            "status": "vendor_fix_available" if is_installed_lower else "installed_version_not_lower_than_fixed",
            "recommended_package": binary_package,
            "recommended_action": "upgrade_package" if is_installed_lower else "verify_detection",
            "advisory": chosen.get("advisory")
        })
        return enrichment

    # If not in affected_release, check package_state to see if it's explicitly Not Affected or Will Not Fix
    for state in rh_data.get("package_state", []) or []:
        cpe = state.get("cpe", "")
        pkg_name = state.get("package_name", "")
        if (el_suffix in cpe or el_suffix in state.get("product_name", "").lower()) and pkg_name == binary_package:
            fix_state = state.get("fix_state", "")
            
            enrichment.update({
                "fix_available": False,
                "status": "vendor_status_known",
                "vendor_status": fix_state,
                "recommended_action": "no_action_needed" if fix_state in ["Not affected", "Will not fix", "Out of support scope"] else "wait_for_vendor_fix"
            })
            return enrichment

    # Package wasn't found in the CVE data at all for this release
    enrichment.update({
        "fix_available": False,
        "status": "not_affected_or_not_in_release",
        "recommended_action": "manual_review",
    })
    return enrichment
