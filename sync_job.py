import os
import json
import time
import sqlite3
import logging
import warnings
import requests
import yaml
from datetime import datetime, timezone
from typing import Any, Dict, List

# Suppress the urllib3/chardet version mismatch warning – cosmetic only.
warnings.filterwarnings(
    "ignore",
    message="urllib3.*doesn't match a supported version",
    category=Warning,
)

# Reuse existing detection logic
from vendor_detection import detect_os_vendor_from_wazuh_doc
from providers import base_enrichment, get_provider_function

CONFIG_PATH = os.environ.get("ENRICHER_CONFIG", "/opt/wazuh-vuln-enricher/config.yml")

def load_config(path: str = CONFIG_PATH) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        logging.warning("Config file not found at %s – using defaults", path)
    except Exception:
        logging.exception("Failed to load config from %s – using defaults", path)
    return {}

# Load once at startup; process_pending() reuses it instead of re-loading.
CONFIG = load_config()

def _os_cfg() -> Dict[str, Any]:
    return CONFIG.get("opensearch", {})

# OpenSearch connection parameters – config.yml > env var > built-in default.
def _os_url()        -> str:  return _os_cfg().get("url",        os.environ.get("OS_URL",  "https://localhost:9200"))
def _os_user()       -> str:  return _os_cfg().get("username",   os.environ.get("OS_USER", "admin"))
def _os_pass()       -> str:  return _os_cfg().get("password",   os.environ.get("OS_PASS", ""))
def _os_verify_ssl() -> bool: return bool(_os_cfg().get("verify_ssl", False))
def _os_timeout()    -> int:  return int(_os_cfg().get("timeout", 30))

WAZUH_INDEX_PATTERN = "wazuh-states-vulnerabilities-*"
ENRICHED_INDEX      = "wazuh-enriched-vulnerabilities"

DB_PATH = os.environ.get("ENRICHER_DB", "/opt/wazuh-vuln-enricher/enrichment.db")

def _configure_logging():
    log_cfg   = CONFIG.get("logging", {})
    log_level = getattr(logging, str(log_cfg.get("level", "INFO")).upper(), logging.INFO)
    handlers: list = [logging.StreamHandler()]
    log_file  = log_cfg.get("file")
    if log_file:
        try:
            os.makedirs(os.path.dirname(log_file), exist_ok=True)
            handlers.append(logging.FileHandler(log_file))
        except Exception as exc:
            print(f"Warning: could not open log file {log_file}: {exc}")
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=handlers,
    )

_configure_logging()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id TEXT PRIMARY KEY,
            doc TEXT,
            enriched_doc TEXT,
            status TEXT,
            last_seen_at REAL,
            created_at REAL
        )
    ''')
    conn.commit()
    return conn

def os_request(method, endpoint, json_data=None, params=None):
    url = f"{_os_url()}/{endpoint.lstrip('/')}"
    try:
        r = requests.request(
            method,
            url,
            auth=(_os_user(), _os_pass()),
            json=json_data,
            params=params,
            verify=_os_verify_ssl(),
            timeout=_os_timeout(),
        )
        if r.status_code not in (200, 201) and not (method == 'DELETE' and r.status_code == 404):
            logging.warning("OpenSearch %s %s returned %s: %s", method, endpoint, r.status_code, r.text[:200])
        return r
    except Exception as e:
        logging.error("OpenSearch %s %s failed: %s", method, endpoint, e)
        return None

def fetch_wazuh_vulnerabilities(conn, sync_start_time):
    logging.info("Fetching vulnerabilities from %s...", WAZUH_INDEX_PATTERN)
    
    query = {
        "size": 1000,
        "query": {
            "bool": {
                "must": [
                    {"exists": {"field": "vulnerability.id"}},
                    {"exists": {"field": "package.name"}}
                ]
            }
        }
    }
    
    r = os_request('POST', f"{WAZUH_INDEX_PATTERN}/_search?scroll=5m", json_data=query)
    if not r or r.status_code != 200:
        logging.error("Failed to start scroll")
        return

    data = r.json()
    scroll_id = data.get('_scroll_id')
    hits = data.get('hits', {}).get('hits', [])
    
    total_fetched = 0
    c = conn.cursor()
    
    while hits:
        total_fetched += len(hits)
        for hit in hits:
            doc_id = hit['_id']
            doc_source = hit['_source']
            
            c.execute("SELECT status FROM vulnerabilities WHERE id = ?", (doc_id,))
            row = c.fetchone()
            
            if row:
                c.execute("UPDATE vulnerabilities SET last_seen_at = ? WHERE id = ?", (sync_start_time, doc_id))
            else:
                c.execute(
                    "INSERT INTO vulnerabilities (id, doc, status, last_seen_at, created_at) VALUES (?, ?, ?, ?, ?)",
                    (doc_id, json.dumps(doc_source), "pending", sync_start_time, sync_start_time)
                )
        conn.commit()
        
        r = os_request('POST', "_search/scroll", json_data={"scroll": "5m", "scroll_id": scroll_id})
        if not r or r.status_code != 200:
            break
        data = r.json()
        scroll_id = data.get('_scroll_id')
        hits = data.get('hits', {}).get('hits', [])

    logging.info("Fetched a total of %d active vulnerabilities.", total_fetched)

    if scroll_id:
        os_request('DELETE', "_search/scroll", json_data={"scroll_id": scroll_id})

def ensure_enriched_index():
    r = os_request('GET', ENRICHED_INDEX)
    if r and r.status_code == 404:
        logging.info("Creating new enriched index: %s", ENRICHED_INDEX)
        mapping = {
            "mappings": {
                "dynamic_templates": [
                    {
                        "strings_as_keywords": {
                            "match_mapping_type": "string",
                            "mapping": {
                                "type": "keyword",
                                "ignore_above": 256
                            }
                        }
                    }
                ],
                "properties": {
                    "cve_published_at": {"type": "date"},
                    "enrichment": {
                        "properties": {
                            "checked_at": {"type": "date"}
                        }
                    }
                }
            }
        }
        os_request('PUT', ENRICHED_INDEX, json_data=mapping)

def construct_clean_doc(wazuh_doc, enrichment_data):
    agent   = wazuh_doc.get("agent", {})
    host_os = wazuh_doc.get("host", {}).get("os", {})
    pkg     = wazuh_doc.get("package", {})
    vuln    = wazuh_doc.get("vulnerability", {})

    return {
        "agent_id":                  agent.get("id"),
        "agent_name":                agent.get("name"),
        "os_name":                   host_os.get("full", host_os.get("name")),
        "os_platform":               host_os.get("platform"),
        "os_version":                host_os.get("version"),
        "cve_id":                    vuln.get("id"),
        "cve_severity":              vuln.get("severity"),
        "cve_score":                 vuln.get("score", {}).get("base"),
        "cve_published_at":          vuln.get("published_at"),
        "wazuh_cti_reference":       vuln.get("scanner", {}).get("reference"),
        "vendor_cve_reference":      enrichment_data.get("vendor_reference"),
        "package_name":              pkg.get("name"),
        "package_version":           pkg.get("version"),
        "package_architecture":      pkg.get("architecture"),
        "vulnerability_description": vuln.get("description"),
        "vulnerability_reference":   vuln.get("reference"),
        "enrichment":                enrichment_data,
    }

def enrich_document(doc: Dict[str, Any]) -> Dict[str, Any]:
    vendor_info = detect_os_vendor_from_wazuh_doc(doc)
    vendor_key  = vendor_info.get("vendor_key")

    enricher_version = CONFIG.get("enricher", {}).get("version", "1.0.0")
    b_enrichment = base_enrichment(doc, enricher_version)

    if not vendor_info.get("supported"):
        b_enrichment.update({
            "fix_available":      False,
            "status":             "unsupported_os",
            "error":              f"Unsupported or undetermined OS: {vendor_info.get('vendor_name')}",
            "recommended_action": "manual_review",
        })
        return b_enrichment

    provider_func = get_provider_function(vendor_key)
    if provider_func:
        return provider_func(doc, b_enrichment, CONFIG)

    b_enrichment.update({
        "fix_available":      False,
        "status":             "provider_not_implemented",
        "error":              f"Provider for {vendor_key} is not yet implemented",
        "recommended_action": "manual_review",
    })
    return b_enrichment

def process_pending(conn):
    c = conn.cursor()
    c.execute("SELECT id, doc FROM vulnerabilities WHERE status = 'pending'")
    rows = c.fetchall()
    
    if not rows:
        logging.info("No pending vulnerabilities to enrich.")
        return

    logging.info("Enriching %d pending vulnerabilities...", len(rows))
    ensure_enriched_index()
    
    for row in rows:
        doc_id, doc_json = row
        wazuh_doc = json.loads(doc_json)
        
        enrichment_data = enrich_document(wazuh_doc)
        clean_doc       = construct_clean_doc(wazuh_doc, enrichment_data)
        
        r = os_request('PUT', f"{ENRICHED_INDEX}/_doc/{doc_id}", json_data=clean_doc)
        if r and r.status_code in (200, 201):
            c.execute(
                "UPDATE vulnerabilities SET enriched_doc = ?, status = 'enriched' WHERE id = ?",
                (json.dumps(clean_doc), doc_id)
            )
            conn.commit()
        else:
            logging.error("Failed to push %s to OpenSearch", doc_id)

def cleanup_resolved(conn, sync_start_time):
    c = conn.cursor()
    c.execute("SELECT id FROM vulnerabilities WHERE last_seen_at < ?", (sync_start_time,))
    rows = c.fetchall()
    
    if not rows:
        logging.info("No resolved/removed vulnerabilities found.")
        return
        
    logging.info("Found %d vulnerabilities removed from Wazuh. Cleaning up...", len(rows))
    
    for row in rows:
        doc_id = row[0]
        os_request('DELETE', f"{ENRICHED_INDEX}/_doc/{doc_id}")
        c.execute("DELETE FROM vulnerabilities WHERE id = ?", (doc_id,))
        conn.commit()

def main():
    sync_start_time = time.time()
    conn = init_db()
    
    logging.info("--- Starting Vulnerability Sync Job ---")
    
    fetch_wazuh_vulnerabilities(conn, sync_start_time)
    process_pending(conn)
    cleanup_resolved(conn, sync_start_time)
    
    logging.info("--- Sync Job Completed ---")
    conn.close()

if __name__ == "__main__":
    main()
