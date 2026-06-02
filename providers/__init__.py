from typing import Any, Dict, Callable

from .ubuntu import enrich_ubuntu
from .centos import enrich_centos
from .windows import enrich_windows
from .debian import enrich_debian

def base_enrichment(doc: Dict[str, Any], enricher_version: str) -> Dict[str, Any]:
    from datetime import datetime, timezone
    import re
    
    def utc_now() -> str:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        
    def normalize_os_version(version: str) -> str:
        if not version:
            return None
        m = re.match(r"^(\d+\.\d+)", str(version))
        if m:
            return m.group(1)
        m = re.match(r"^(\d+)", str(version))
        if m:
            return m.group(1)
        return str(version)

    src = doc.get("_source", doc)
    host_os = src.get("host", {}).get("os", {})
    pkg = src.get("package", {})
    vuln = src.get("vulnerability", {})

    platform = (host_os.get("platform") or host_os.get("type") or "").lower()
    os_version = normalize_os_version(host_os.get("version"))

    return {
        "processed": True,
        "enricher_version": enricher_version,
        "checked_at": utc_now(),
        "os_platform": platform,
        "os_version": host_os.get("version"),
        "os_release": os_version,
        "binary_package": pkg.get("name"),
        "installed_version": pkg.get("version"),
        "package_type": pkg.get("type"),
        "architecture": pkg.get("architecture"),
        "cve": vuln.get("id"),
    }

def get_provider_function(vendor_key: str) -> Callable:
    providers = {
        "ubuntu": enrich_ubuntu,
        "centos": enrich_centos,
        "windows": enrich_windows,
        "debian": enrich_debian,
    }
    return providers.get(vendor_key)
