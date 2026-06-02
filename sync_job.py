import os
import json
import time
import sqlite3
import logging
import requests
from datetime import datetime, timezone
from typing import Any, Dict, List

# Reuse existing detection logic
from vendor_detection import detect_os_vendor_from_wazuh_doc
from providers import base_enrichment, get_provider_function

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[logging.StreamHandler()]
)

# OpenSearch Configuration
OS_URL = "https://localhost:9200"
OS_USER = "admin"
OS_PASS = "admin"  # You may need to change this if your password differs
OS_VERIFY_SSL = False
WAZUH_INDEX_PATTERN = "wazuh-states-vulnerabilities-*"
ENRICHED_INDEX = "wazuh-enriched-vulnerabilities"

DB_PATH = "/opt/wazuh-vuln-enricher/enrichment.db"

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
    url = f"{OS_URL}/{endpoint.lstrip('/')}"
    try:
        r = requests.request(
            method,
            url,
            auth=(OS_USER, OS_PASS),
            json=json_data,
            params=params,
            verify=OS_VERIFY_SSL,
            timeout=30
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
                # Existing vulnerability, just update last_seen_at
                c.execute("UPDATE vulnerabilities SET last_seen_at = ? WHERE id = ?", (sync_start_time, doc_id))
            else:
                # New vulnerability
                c.execute(
                    "INSERT INTO vulnerabilities (id, doc, status, last_seen_at, created_at) VALUES (?, ?, ?, ?, ?)",
                    (doc_id, json.dumps(doc_source), "pending", sync_start_time, sync_start_time)
                )
        conn.commit()
        
        # Get next batch
        r = os_request('POST', "_search/scroll", json_data={"scroll": "5m", "scroll_id": scroll_id})
        if not r or r.status_code != 200:
            break
        data = r.json()
        scroll_id = data.get('_scroll_id')
        hits = data.get('hits', {}).get('hits', [])

    logging.info("Fetched a total of %d active vulnerabilities.", total_fetched)

    # Clean up scroll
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
    # Map the nested Wazuh JSON into a flattened, professional structure
    agent = wazuh_doc.get("agent", {})
    host_os = wazuh_doc.get("host", {}).get("os", {})
    pkg = wazuh_doc.get("package", {})
    vuln = wazuh_doc.get("vulnerability", {})

    clean = {
        "agent_id": agent.get("id"),
        "agent_name": agent.get("name"),
        "os_name": host_os.get("full", host_os.get("name")),
        "os_platform": host_os.get("platform"),
        "os_version": host_os.get("version"),
        "cve_id": vuln.get("id"),
        "cve_severity": vuln.get("severity"),
        "cve_score": vuln.get("score", {}).get("base"),
        "cve_published_at": vuln.get("published_at"),
        "wazuh_cti_reference": vuln.get("scanner", {}).get("reference"),
        "vendor_cve_reference": enrichment_data.get("vendor_reference"),
        "package_name": pkg.get("name"),
        "package_version": pkg.get("version"),
        "package_architecture": pkg.get("architecture"),
        "vulnerability_description": vuln.get("description"),
        "vulnerability_reference": vuln.get("reference"),
        "enrichment": enrichment_data
    }
    return clean

def enrich_document(doc: Dict[str, Any], config: Dict[str, Any]) -> Dict[str, Any]:
    vendor_info = detect_os_vendor_from_wazuh_doc(doc)
    vendor_key = vendor_info.get("vendor_key")

    enricher_version = config.get("enricher", {}).get("version", "1.0.0")
    b_enrichment = base_enrichment(doc, enricher_version)

    if not vendor_info.get("supported"):
        b_enrichment.update({
            "fix_available": False,
            "status": "unsupported_os",
            "error": f"Unsupported or undetermined OS: {vendor_info.get('vendor_name')}",
            "recommended_action": "manual_review",
        })
        return b_enrichment

    provider_func = get_provider_function(vendor_key)
    if provider_func:
        return provider_func(doc, b_enrichment, config)
    
    b_enrichment.update({
        "fix_available": False,
        "status": "provider_not_implemented",
        "error": f"Provider for {vendor_key} is not yet implemented",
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
    
    # Load config for enricher version
    import yaml
    config = {}
    try:
        with open("/opt/wazuh-vuln-enricher/config.yml", "r", encoding="utf-8") as f:
            config = yaml.safe_load(f)
    except:
        pass
    
    for row in rows:
        doc_id, doc_json = row
        wazuh_doc = json.loads(doc_json)
        
        # Enrich
        enrichment_data = enrich_document(wazuh_doc, config)
        
        # Construct clean doc
        clean_doc = construct_clean_doc(wazuh_doc, enrichment_data)
        
        # Save to OpenSearch
        r = os_request('PUT', f"{ENRICHED_INDEX}/_doc/{doc_id}", json_data=clean_doc)
        if r and r.status_code in (200, 201):
            c.execute("UPDATE vulnerabilities SET enriched_doc = ?, status = 'enriched' WHERE id = ?",
                      (json.dumps(clean_doc), doc_id))
            conn.commit()
        else:
            logging.error("Failed to push %s to OpenSearch", doc_id)

def cleanup_resolved(conn, sync_start_time):
    c = conn.cursor()
    # Any record where last_seen_at < sync_start_time means it was removed from Wazuh index
    c.execute("SELECT id FROM vulnerabilities WHERE last_seen_at < ?", (sync_start_time,))
    rows = c.fetchall()
    
    if not rows:
        logging.info("No resolved/removed vulnerabilities found.")
        return
        
    logging.info("Found %d vulnerabilities removed from Wazuh. Cleaning up...", len(rows))
    
    for row in rows:
        doc_id = row[0]
        # Remove from OpenSearch enriched index
        os_request('DELETE', f"{ENRICHED_INDEX}/_doc/{doc_id}")
        
        # Remove from SQLite
        c.execute("DELETE FROM vulnerabilities WHERE id = ?", (doc_id,))
        conn.commit()

def main():
    sync_start_time = time.time()
    conn = init_db()
    
    logging.info("--- Starting Vulnerability Sync Job ---")
    
    # 1. Fetch current state from Wazuh index
    fetch_wazuh_vulnerabilities(conn, sync_start_time)
    
    # 2. Enrich and push new vulnerabilities
    process_pending(conn)
    
    # 3. Clean up resolved/removed vulnerabilities
    cleanup_resolved(conn, sync_start_time)
    
    logging.info("--- Sync Job Completed ---")
    conn.close()

if __name__ == "__main__":
    main()
