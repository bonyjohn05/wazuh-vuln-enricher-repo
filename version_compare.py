import logging
from debian.debian_support import Version

try:
    from rpm_vercmp import vercmp as rpm_vercmp
except ImportError:
    rpm_vercmp = None

def compare_deb_versions(installed: str, fixed: str) -> int:
    try:
        a = Version(installed)
        b = Version(fixed)
        if a < b:
            return -1
        if a == b:
            return 0
        return 1
    except Exception:
        logging.exception("Failed to compare deb versions installed=%s fixed=%s", installed, fixed)
        return -1

def compare_rpm_versions(installed: str, fixed: str) -> int:
    if rpm_vercmp:
        try:
            return rpm_vercmp(installed, fixed)
        except Exception:
            logging.exception("Failed to compare rpm versions installed=%s fixed=%s", installed, fixed)
            return -1
    else:
        logging.warning("rpm-vercmp not installed, cannot compare RPM versions reliably.")
        return -1

def compare_versions(package_family: str, installed: str, fixed: str) -> int:
    if package_family == "deb":
        return compare_deb_versions(installed, fixed)
    elif package_family == "rpm":
        return compare_rpm_versions(installed, fixed)
    else:
        # Fallback simplistic string compare
        if installed == fixed:
            return 0
        return -1 if installed < fixed else 1
