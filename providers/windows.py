import logging
import requests
from typing import Any, Dict, Optional

def fetch_msrc_cvrf(cve: str) -> Optional[Dict[str, Any]]:
    # Microsoft provides a CVRF API. Let's fetch the metadata for the given CVE.
    url = f"https://api.msrc.microsoft.com/cvrf/v2.0/cve/{cve}"
    headers = {"Accept": "application/json"}
    try:
        r = requests.get(url, headers=headers, timeout=20)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()
    except Exception:
        logging.exception("Failed to fetch MSRC data for %s", cve)
        return None

def enrich_windows(doc: Dict[str, Any], base_enrichment: Dict[str, Any], config: Dict[str, Any]) -> Dict[str, Any]:
    enrichment = base_enrichment.copy()
    cve = enrichment.get("cve")
    os_name = enrichment.get("os_version", "") # "Windows 10", "Windows Server 2019" etc.

    enrichment.update({
        "vendor": "Microsoft",
        "vendor_source": "msrc_api",
        "vendor_reference": f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}" if cve else None,
    })

    if not cve:
        enrichment.update({
            "fix_available": False,
            "status": "lookup_failed",
            "error": "Missing required fields: cve",
            "recommended_action": "manual_review",
        })
        return enrichment

    msrc_data = fetch_msrc_cvrf(cve)
    if not msrc_data:
        enrichment.update({
            "fix_available": False,
            "status": "lookup_failed",
            "error": "MSRC record not found or fetch failed",
            "recommended_action": "manual_review",
        })
        return enrichment

    # The MSRC API returns a list of Vulnerability objects, which contain Remediations.
    # We will look for remediations (patches) that match our OS platform loosely.
    has_patch = False
    kb_articles = set()

    for vuln in msrc_data.get("Vulnerability", []) or []:
        for rem in vuln.get("Remediations", []) or []:
            desc = rem.get("Description", "")
            # Windows updates are often associated with KB numbers in the Description
            if rem.get("Type") == "Vendor Fix":
                has_patch = True
                if str(desc).isdigit():
                    kb_articles.add(f"KB{desc}")

    if has_patch:
        enrichment.update({
            "fix_available": True,
            "status": "vendor_fix_available",
            "vendor_status": "Patch Published",
            "kb_articles": list(kb_articles),
            "recommended_action": "apply_windows_update",
        })
    else:
        enrichment.update({
            "fix_available": False,
            "status": "vendor_fix_pending",
            "recommended_action": "wait_for_vendor_fix",
        })

    return enrichment
