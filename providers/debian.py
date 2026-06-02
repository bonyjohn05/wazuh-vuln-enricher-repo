import logging
import requests
from typing import Any, Dict, Optional
from version_compare import compare_versions

# Maps Debian major version numbers to their release codenames.
# Wazuh reports host.os.version as e.g. "12" or "12.5", so we normalise to
# the major integer and look up the codename used by the Security Tracker.
DEBIAN_VERSION_TO_CODENAME: Dict[str, str] = {
    "10": "buster",
    "11": "bullseye",
    "12": "bookworm",
    "13": "trixie",
}

# Inverse mapping used when the Security Tracker returns suite names.
DEBIAN_CODENAME_TO_VERSION: Dict[str, str] = {v: k for k, v in DEBIAN_VERSION_TO_CODENAME.items()}

# Suite aliases used by the tracker for in-progress / rolling releases.
DEBIAN_SUITE_ALIASES: Dict[str, str] = {
    "stable": "bookworm",    # update when Trixie is released
    "oldstable": "bullseye",
    "testing": "trixie",
    "unstable": "sid",
    "sid": "sid",
}


# ---------------------------------------------------------------------------
# Binary → source package mapping
# ---------------------------------------------------------------------------

# Well-known binary packages whose source package name differs significantly.
# Key: binary package name (as reported by Wazuh/dpkg).
# Value: Debian source package name (as used by the Security Tracker).
#
# This list covers the most common cases. The heuristic stripper below handles
# the long tail (linux-image-*, *-dev, *-dbg, etc.).
BINARY_TO_SOURCE: Dict[str, str] = {
    # Linux kernel – all linux-image-*, linux-headers-*, linux-libc-dev, etc.
    # map to the "linux" source.  Handled by the heuristic, but listed
    # explicitly for clarity and fast-path matching.
    "linux-libc-dev":               "linux",
    "linux-compiler-gcc-amd64":     "linux",
    # libc / glibc family
    "libc6":                        "glibc",
    "libc6-dev":                    "glibc",
    "libc-bin":                     "glibc",
    "libc-dev-bin":                 "glibc",
    "locales":                      "glibc",
    "multiarch-support":            "glibc",
    # OpenSSL
    "libssl3":                      "openssl",
    "libssl1.1":                    "openssl",
    "libssl-dev":                   "openssl",
    "openssl":                      "openssl",
    # libcrypto (part of openssl source)
    "libcrypto3":                   "openssl",
    # curl
    "libcurl4":                     "curl",
    "libcurl3-gnutls":              "curl",
    "libcurl4-openssl-dev":         "curl",
    # Python
    "python3":                      "python3-defaults",
    "python3-minimal":              "python3-defaults",
    "libpython3-stdlib":            "python3-defaults",
    "python3.11":                   "python3.11",
    "python3.11-minimal":           "python3.11",
    "libpython3.11":                "python3.11",
    "libpython3.11-stdlib":         "python3.11",
    "python3.12":                   "python3.12",
    "python3.12-minimal":           "python3.12",
    "libpython3.12":                "python3.12",
    # Perl
    "perl":                         "perl",
    "perl-base":                    "perl",
    "perl-modules-5.36":            "perl",
    # systemd family
    "libsystemd0":                  "systemd",
    "libudev1":                     "systemd",
    "udev":                         "systemd",
    "systemd-sysv":                 "systemd",
    # util-linux
    "libmount1":                    "util-linux",
    "libblkid1":                    "util-linux",
    "libfdisk1":                    "util-linux",
    "libsmartcols1":                "util-linux",
    "mount":                        "util-linux",
    "util-linux":                   "util-linux",
    # apt
    "apt":                          "apt",
    "libapt-pkg6.0":                "apt",
    # dpkg
    "dpkg":                         "dpkg",
    "libdpkg-perl":                 "dpkg",
    # bash / dash
    "bash":                         "bash",
    "dash":                         "dash",
    # coreutils / findutils / grep / sed / gawk
    "coreutils":                    "coreutils",
    "findutils":                    "findutils",
    "grep":                         "grep",
    "sed":                          "sed",
    "gawk":                         "gawk",
    # tar / gzip / bzip2 / xz
    "tar":                          "tar",
    "gzip":                         "gzip",
    "bzip2":                        "bzip2",
    "libbz2-1.0":                   "bzip2",
    "xz-utils":                     "xz-utils",
    "liblzma5":                     "xz-utils",
    # zlib
    "zlib1g":                       "zlib",
    "zlib1g-dev":                   "zlib",
    # pcre / pcre2
    "libpcre3":                     "pcre3",
    "libpcre2-8-0":                 "pcre2",
    # sqlite
    "libsqlite3-0":                 "sqlite3",
    # expat / libxml2
    "libexpat1":                    "expat",
    "libxml2":                      "libxml2",
    # krb5 / GSSAPI
    "libkrb5-3":                    "krb5",
    "libgssapi-krb5-2":             "krb5",
    "libk5crypto3":                 "krb5",
    # GnuTLS
    "libgnutls30":                  "gnutls28",
    "libgnutls-openssl27":          "gnutls28",
    # p11-kit
    "libp11-kit0":                  "p11-kit",
    # nettle
    "libnettle8":                   "nettle",
    "libhogweed6":                  "nettle",
    # libgcrypt
    "libgcrypt20":                  "libgcrypt20",
    # openssh
    "openssh-client":               "openssh",
    "openssh-server":               "openssh",
    "openssh-sftp-server":          "openssh",
    # nginx
    "nginx":                        "nginx",
    "nginx-common":                 "nginx",
    "nginx-core":                   "nginx",
    "libnginx-mod-http-gzip-static": "nginx",
    # apache2
    "apache2":                      "apache2",
    "apache2-bin":                  "apache2",
    "apache2-data":                 "apache2",
    "apache2-utils":                "apache2",
    "libapache2-mod-php":           "apache2",
    # bind9 / dns
    "bind9":                        "bind9",
    "bind9-libs":                   "bind9",
    "bind9-host":                   "bind9",
    # nss
    "libnss3":                      "nss",
    "libnspr4":                     "nspr",
    # vim
    "vim":                          "vim",
    "vim-common":                   "vim",
    "vim-runtime":                  "vim",
    "vim-tiny":                     "vim",
    "xxd":                          "vim",
    # less / more
    "less":                         "less",
    # login / passwd / shadow
    "login":                        "shadow",
    "passwd":                       "shadow",
    "libpam-modules":               "pam",
    "libpam0g":                     "pam",
}

# Heuristic prefixes/suffixes that indicate a binary is part of a specific
# source package.  Checked in order; first match wins.
# Each entry: (binary_prefix_or_pattern, source_package)
_KERNEL_BINARY_PREFIXES = (
    "linux-image-",
    "linux-headers-",
    "linux-modules-",
    "linux-modules-extra-",
    "linux-tools-",
    "linux-kbuild-",
    "linux-perf-",
    "linux-source-",
    "linux-support-",
    "linux-compiler-",
    "linux-doc-",
    "linux-libc-",
)


def _resolve_source_package(binary_package: str) -> str:
    """
    Return the most likely Debian source package name for a given binary
    package name.

    Resolution order:
      1. Explicit mapping in BINARY_TO_SOURCE.
      2. linux-* binary prefix heuristic → "linux".
      3. Strip common binary suffixes (-dev, -dbg, -doc, -common, :arch).
      4. Return the binary name unchanged as a last resort.
    """
    # 1. Exact lookup
    if binary_package in BINARY_TO_SOURCE:
        return BINARY_TO_SOURCE[binary_package]

    # Strip architecture qualifier (e.g. "libssl3:amd64" → "libssl3")
    name = binary_package.split(":")[0]

    if name in BINARY_TO_SOURCE:
        return BINARY_TO_SOURCE[name]

    # 2. Kernel heuristic
    for prefix in _KERNEL_BINARY_PREFIXES:
        if name.startswith(prefix):
            return "linux"

    # 3. Strip common suffixes that don't appear in source package names.
    #    We strip greedily from right to left so "libfoo2-dev" → "libfoo2" → "libfoo".
    _STRIP_SUFFIXES = (
        "-dev", "-dbg", "-dbgsym", "-doc", "-common", "-data",
        "-utils", "-tools", "-bin", "-libs", "-runtime",
        "-static", "-udeb", "-extra", "-full", "-lite",
    )
    stripped = name
    changed = True
    while changed:
        changed = False
        for suffix in _STRIP_SUFFIXES:
            if stripped.endswith(suffix):
                stripped = stripped[: -len(suffix)]
                changed = True
                break

    # Check the stripped name in the explicit map too.
    if stripped in BINARY_TO_SOURCE:
        return BINARY_TO_SOURCE[stripped]

    # 4. Return stripped name if we made progress, otherwise the arch-stripped original.
    return stripped if stripped != name else name


def _resolve_codename(os_release: Optional[str]) -> Optional[str]:
    """
    Return the Debian codename for a given os_release string.
    Accepts both numeric versions ("12", "12.5") and codenames ("bookworm").
    Returns None when the release cannot be resolved.
    """
    if not os_release:
        return None

    # Already a codename?
    lower = os_release.lower().strip()
    if lower in DEBIAN_VERSION_TO_CODENAME.values():
        return lower
    if lower in DEBIAN_SUITE_ALIASES:
        return DEBIAN_SUITE_ALIASES[lower]

    # Numeric – take only the major part (version_compare normalises this
    # already, but be safe).
    major = lower.split(".")[0]
    return DEBIAN_VERSION_TO_CODENAME.get(major)


# ---------------------------------------------------------------------------
# Debian Security Tracker  (per-package JSON endpoint)
# ---------------------------------------------------------------------------

def fetch_debian_tracker(package: str, config: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Fetch CVE data for a specific source package from the Debian Security Tracker.

    The tracker exposes one large JSON dump at /tracker/data/json with the shape:
        { "<source_package>": { "<CVE>": { "<suite>": { status, fixed_version, ... } } } }

    We fetch the full dump and return only the slice for the requested package.
    The dump is ~5-10 MB so we use a generous timeout.
    """
    base_url = (
        config.get("providers", {})
        .get("debian", {})
        .get("tracker_api_url", "https://security-tracker.debian.org/tracker/data/json")
    )
    # Support both the old per-package URL (if someone overrides) and the correct dump URL.
    # If the configured URL still contains "source-package", correct it automatically.
    if "source-package" in base_url:
        base_url = "https://security-tracker.debian.org/tracker/data/json"

    try:
        r = requests.get(base_url, timeout=60)
        if r.status_code == 404:
            logging.debug("Debian tracker data dump returned 404 at %s", base_url)
            return None
        r.raise_for_status()
        full_data = r.json()
        pkg_data = full_data.get(package)
        if pkg_data is None:
            logging.debug("Package %r not found in Debian tracker data dump", package)
            return None
        logging.debug("Debian tracker returned %d CVE entries for package %r", len(pkg_data), package)
        return pkg_data
    except requests.exceptions.Timeout:
        logging.warning("Debian tracker data dump timed out (60s) fetching from %s", base_url)
        return None
    except Exception:
        logging.exception("Failed to fetch Debian Security Tracker data dump from %s", base_url)
        return None


# ---------------------------------------------------------------------------
# OSV  (fallback – used when the tracker entry has no per-package endpoint)
# ---------------------------------------------------------------------------

def fetch_debian_osv(cve: str, config: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """
    Fetch CVE data from OSV using the Debian ecosystem prefix.

    OSV Debian IDs are stored as the raw CVE identifier without a prefix,
    queried via the /v1/query endpoint with ecosystem=Debian.
    We use the /v1/vulns/<id> lookup first (works for DLA-* and DSA-* IDs
    that OSV mirrors), then fall back to the query endpoint.
    """
    base_url = (
        config.get("providers", {})
        .get("debian", {})
        .get("osv_api_url", "https://api.osv.dev/v1")
        .rstrip("/")
    )

    # Try direct lookup by CVE ID in the Debian ecosystem via the query API.
    query_url = f"{base_url}/query"
    payload = {
        "version": "",
        "package": {"ecosystem": "Debian"},
        "query": cve,
    }
    # OSV query API does not support free-text CVE search directly; use the
    # vulnerability lookup instead.
    vuln_url = f"{base_url}/vulns/{cve}"
    try:
        r = requests.get(vuln_url, timeout=20)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json()
    except Exception:
        logging.exception("Failed to fetch OSV record for %s", cve)
        return None


# ---------------------------------------------------------------------------
# Main enrichment function
# ---------------------------------------------------------------------------

def enrich_debian(doc: Dict[str, Any], base_enrichment: Dict[str, Any], config: Dict[str, Any]) -> Dict[str, Any]:
    enrichment = base_enrichment.copy()

    cve               = enrichment.get("cve")
    binary_package    = enrichment.get("binary_package")
    installed_version = enrichment.get("installed_version")
    os_release        = enrichment.get("os_release")   # e.g. "12" or "12.5"

    codename = _resolve_codename(os_release)

    enrichment.update({
        "vendor":           "Debian",
        "vendor_source":    "debian_security_tracker",
        "vendor_reference": (
            f"{config.get('providers', {}).get('debian', {}).get('cve_page_base', 'https://security-tracker.debian.org/tracker/')}{cve}"
            if cve else None
        ),
        "debian_codename":  codename,
    })

    if not cve or not binary_package or not codename:
        enrichment.update({
            "fix_available":      False,
            "status":             "lookup_failed",
            "error":              "Missing required fields: cve, package.name, or resolvable host.os.version",
            "recommended_action": "manual_review",
        })
        return enrichment

    source_package = _resolve_source_package(binary_package)
    enrichment["source_package"] = source_package

    if source_package != binary_package:
        logging.debug(
            "Mapped binary package %s → source package %s", binary_package, source_package
        )

    # ------------------------------------------------------------------
    # Primary source: Debian Security Tracker (per-source-package endpoint)
    # Try the resolved source name first; if the tracker returns nothing,
    # retry with the raw binary name (handles packages where source == binary).
    # ------------------------------------------------------------------
    lookup_names = [source_package]
    if binary_package != source_package:
        lookup_names.append(binary_package)

    tracker_data = None
    used_name = None
    for name in lookup_names:
        tracker_data = fetch_debian_tracker(name, config)
        if tracker_data:
            used_name = name
            break

    if tracker_data:
        result = _enrich_from_tracker(tracker_data, enrichment, cve, used_name, binary_package, installed_version, codename)
        if result is not None:
            return result
        logging.info(
            "CVE %s not found as a key in Debian tracker data for source package %r (%d entries); falling back to OSV",
            cve, used_name, len(tracker_data),
        )
    else:
        logging.info(
            "Debian tracker returned no data for source package %r (fetch failed, timed out, or 404); falling back to OSV",
            source_package,
        )

    # ------------------------------------------------------------------
    # Fallback: OSV Debian ecosystem lookup
    # ------------------------------------------------------------------
    osv_data = fetch_debian_osv(cve, config)
    if osv_data:
        result = _enrich_from_osv(osv_data, enrichment, source_package, binary_package, installed_version, codename, os_release)
        if result is not None:
            return result

    # ------------------------------------------------------------------
    # Nothing found in either source
    # ------------------------------------------------------------------
    enrichment.update({
        "fix_available":      False,
        "status":             "not_affected_or_not_in_release",
        "source_package":     None,
        "fixed_version":      None,
        "recommended_action": "manual_review",
        "error":              "CVE not found in Debian Security Tracker or OSV for this package/release",
    })
    return enrichment


# ---------------------------------------------------------------------------
# Helpers: parse Tracker response
# ---------------------------------------------------------------------------

def _enrich_from_tracker(
    tracker_data: Dict[str, Any],
    enrichment: Dict[str, Any],
    cve: str,
    source_package: str,
    binary_package: str,
    installed_version: Optional[str],
    codename: str,
) -> Optional[Dict[str, Any]]:
    """
    Parse the per-source-package Security Tracker JSON for the given CVE and suite.

    Returns the updated enrichment dict, or None if the CVE was not found
    in the tracker data so the caller can try a fallback.
    """
    cve_entry = tracker_data.get(cve)
    if not cve_entry:
        # The tracker sometimes uses uppercase CVE- prefix; try normalised forms.
        cve_upper = cve.upper()
        cve_lower = cve.lower()
        cve_entry = tracker_data.get(cve_upper) or tracker_data.get(cve_lower)

    if not cve_entry:
        sample = list(tracker_data.keys())[:5]
        logging.debug("CVE key %r not found in tracker data for this package. Sample keys: %s", cve, sample)
        return None

    suite_entry = cve_entry.get(codename)
    if not suite_entry:
        for alias, real in DEBIAN_SUITE_ALIASES.items():
            if real == codename:
                suite_entry = cve_entry.get(alias)
                if suite_entry:
                    break

    if not suite_entry:
        enrichment.update({
            "fix_available":      False,
            "status":             "not_affected_or_not_in_release",
            "source_package":     source_package,
            "fixed_version":      None,
            "recommended_action": "manual_review",
            "error":              f"CVE tracked for {source_package} but not for suite '{codename}'",
        })
        return enrichment

    status        = (suite_entry.get("status") or "").lower()
    fixed_version = suite_entry.get("fixed_version") or ""
    urgency       = suite_entry.get("urgency", "")
    nodsa         = suite_entry.get("nodsa", False)

    enrichment["source_package"]  = source_package
    enrichment["tracker_urgency"] = urgency

    if status == "resolved" and fixed_version and fixed_version != "0":
        is_installed_lower = True
        if installed_version:
            is_installed_lower = compare_versions("deb", installed_version, fixed_version) < 0

        enrichment.update({
            "fix_available":       bool(is_installed_lower),
            "status":              "vendor_fix_available" if is_installed_lower else "installed_version_not_lower_than_fixed",
            "fixed_version":       fixed_version,
            "recommended_package": binary_package,
            "recommended_action":  "upgrade_package" if is_installed_lower else "verify_detection",
            "nodsa":               nodsa,
        })

    elif status == "open":
        enrichment.update({
            "fix_available":       False,
            "status":              "vendor_fix_pending",
            "fixed_version":       None,
            "recommended_package": None,
            "recommended_action":  "wait_for_vendor_fix",
            "nodsa":               nodsa,
        })

    elif status in ("undetermined", ""):
        enrichment.update({
            "fix_available":      False,
            "status":             "vendor_status_undetermined",
            "fixed_version":      None,
            "recommended_action": "manual_review",
            "nodsa":              nodsa,
        })

    else:
        enrichment.update({
            "fix_available":      False,
            "status":             "vendor_status_known",
            "vendor_status":      status,
            "fixed_version":      fixed_version or None,
            "recommended_action": "manual_review",
            "nodsa":              nodsa,
        })

    return enrichment


# ---------------------------------------------------------------------------
# Helpers: parse OSV response
# ---------------------------------------------------------------------------

def _enrich_from_osv(
    osv_data: Dict[str, Any],
    enrichment: Dict[str, Any],
    source_package: str,
    binary_package: str,
    installed_version: Optional[str],
    codename: str,
    os_release: Optional[str],
) -> Optional[Dict[str, Any]]:
    """
    Parse an OSV vulnerability record for Debian-ecosystem affected entries.
    Mirrors the logic used by the Ubuntu provider.
    """
    def _ecosystem_matches(ecosystem: str) -> bool:
        if not ecosystem or not codename:
            return False
        # OSV Debian ecosystems look like "Debian:12" or "Debian:bookworm".
        return (
            f"Debian:{codename}"    in ecosystem
            or f"Debian:{os_release}" in ecosystem
        )

    def _get_fixed_version(affected: Dict[str, Any]) -> Optional[str]:
        for r in affected.get("ranges", []) or []:
            for event in r.get("events", []) or []:
                if "fixed" in event:
                    return event["fixed"]
        return None

    candidates = []
    for affected in osv_data.get("affected", []) or []:
        pkg_info  = affected.get("package", {}) or {}
        ecosystem = pkg_info.get("ecosystem", "")

        if not _ecosystem_matches(ecosystem):
            continue

        candidates.append({
            "source_package": pkg_info.get("name"),
            "ecosystem":      ecosystem,
            "fixed_version":  _get_fixed_version(affected),
        })

    if not candidates:
        return None

    # Match on source package name first, then binary name as fallback.
    exact  = [c for c in candidates if c["source_package"] in (source_package, binary_package)]
    chosen = exact[0] if exact else (candidates[0] if len(candidates) == 1 else None)

    if chosen is None:
        enrichment.update({
            "fix_available":             False,
            "status":                    "multiple_source_packages_found",
            "source_package_candidates": [c["source_package"] for c in candidates],
            "fixed_version":             None,
            "recommended_action":        "manual_review",
            "error":                     "Multiple source packages matched this CVE/release via OSV. Need binary-to-source mapping.",
            "vendor_source":             "debian_osv_fallback",
        })
        return enrichment

    fixed_version = chosen["fixed_version"]
    enrichment["source_package"] = chosen["source_package"]
    enrichment["vendor_source"]  = "debian_osv_fallback"

    if fixed_version:
        is_installed_lower = True
        if installed_version:
            is_installed_lower = compare_versions("deb", installed_version, fixed_version) < 0

        enrichment.update({
            "fix_available":      bool(is_installed_lower),
            "status":             "vendor_fix_available" if is_installed_lower else "installed_version_not_lower_than_fixed",
            "fixed_version":      fixed_version,
            "recommended_package": binary_package,
            "recommended_action": "upgrade_package" if is_installed_lower else "verify_detection",
        })
    else:
        enrichment.update({
            "fix_available":      False,
            "status":             "vendor_fix_pending",
            "fixed_version":      None,
            "recommended_package": None,
            "recommended_action": "wait_for_vendor_fix",
        })

    return enrichment
