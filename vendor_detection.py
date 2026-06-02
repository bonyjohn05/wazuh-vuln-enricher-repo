import re
from typing import Any, Dict, Optional


def clean(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip().lower()


def get_nested(data: Dict[str, Any], path: str) -> Optional[Any]:
    current = data
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current


def detect_os_vendor_from_wazuh_doc(doc: Dict[str, Any]) -> Dict[str, Any]:
    src = doc.get("_source", doc)

    platform = clean(get_nested(src, "host.os.platform"))
    os_type = clean(get_nested(src, "host.os.type"))
    os_name = clean(get_nested(src, "host.os.name"))
    os_full = clean(get_nested(src, "host.os.full"))
    os_version = clean(get_nested(src, "host.os.version"))
    package_type = clean(get_nested(src, "package.type"))
    package_name = clean(get_nested(src, "package.name"))
    scanner_source = clean(get_nested(src, "vulnerability.scanner.source"))
    vulnerability_reference = clean(get_nested(src, "vulnerability.reference"))

    combined = " ".join([
        platform,
        os_type,
        os_name,
        os_full,
        os_version,
        package_type,
        package_name,
        scanner_source,
        vulnerability_reference,
    ])

    platform_map = {
        "ubuntu": {"vendor_key": "ubuntu", "vendor_name": "Canonical Ubuntu", "package_family": "deb", "reason": "host.os.platform matched ubuntu"},
        "debian": {"vendor_key": "debian", "vendor_name": "Debian", "package_family": "deb", "reason": "host.os.platform matched debian"},
        "rhel": {"vendor_key": "redhat", "vendor_name": "Red Hat Enterprise Linux", "package_family": "rpm", "reason": "host.os.platform matched rhel"},
        "centos": {"vendor_key": "centos", "vendor_name": "CentOS / CentOS Stream", "package_family": "rpm", "reason": "host.os.platform matched centos"},
        "windows": {"vendor_key": "windows", "vendor_name": "Microsoft Windows", "package_family": "windows", "reason": "host.os.platform matched windows"},
    }

    supported_vendors = {"ubuntu", "centos", "windows", "debian"}

    if platform in platform_map:
        result = platform_map[platform].copy()
        result.update({
            "confidence": "high",
            "supported": result["vendor_key"] in supported_vendors,
            "raw": {
                "platform": platform,
                "name": os_name,
                "full": os_full,
                "version": os_version,
                "package_type": package_type,
                "scanner_source": scanner_source,
            }
        })
        return result

    fallback_patterns = [
        (r"\bubuntu\b",  "ubuntu",  "Canonical Ubuntu",    "deb"),
        (r"\bdebian\b",  "debian",  "Debian",              "deb"),
        (r"\bcentos\b",  "centos",  "CentOS / CentOS Stream", "rpm"),
        (r"\bwindows\b", "windows", "Microsoft Windows",   "windows"),
    ]

    for pattern, vendor_key, vendor_name, pkg_family in fallback_patterns:
        if re.search(pattern, combined):
            return {
                "vendor_key": vendor_key,
                "vendor_name": vendor_name,
                "package_family": pkg_family,
                "confidence": "medium",
                "reason": f"Pattern {pattern} matched in document fields",
                "supported": vendor_key in supported_vendors,
                "raw": {
                    "platform": platform,
                    "name": os_name,
                    "full": os_full,
                    "version": os_version,
                    "package_type": package_type,
                    "scanner_source": scanner_source,
                }
            }

    if package_type == "deb":
        return {
            "vendor_key": "debian_family",
            "vendor_name": "Unknown Debian-based",
            "package_family": "deb",
            "confidence": "low",
            "reason": "Package type is deb",
            "supported": False,
            "raw": {"package_type": package_type}
        }
    elif package_type in ["rpm", "pkg"]:
        return {
            "vendor_key": "redhat_family",
            "vendor_name": "Unknown RPM-based",
            "package_family": "rpm",
            "confidence": "low",
            "reason": "Package type is rpm",
            "supported": False,
            "raw": {"package_type": package_type}
        }

    return {
        "vendor_key": "unknown",
        "vendor_name": "Unknown OS",
        "package_family": package_type if package_type else "unknown",
        "confidence": "none",
        "reason": "Could not detect vendor from any fields",
        "supported": False,
        "raw": {
            "platform": platform,
            "name": os_name,
            "full": os_full,
            "package_type": package_type
        }
    }
