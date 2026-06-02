# Wazuh Vulnerability Patch Enricher

This project runs a background synchronization job that extracts vulnerabilities from Wazuh's native vulnerability index, enriches them with vendor-specific patch statuses (Canonical, Red Hat, Microsoft), and pushes the clean, flattened documents to a dedicated enriched index.

## Features
- **Two-Way Sync:** Automatically detects when Wazuh resolves or deletes a vulnerability and cleans it from the enriched index.
- **Vendor Enrichment:** Queries OSV APIs and vendor databases to determine if a fix is actually available.
- **Clean JSON Output:** Flattens Wazuh's deeply nested vulnerability structure into an analyst-friendly format.
- **SQLite Staging:** Uses a local database to track states, meaning no aggressive webhooks or writes to Wazuh's native `wazuh-states-vulnerabilities-*` indices.
---

![alt text](<Screenshot 2026-06-02 125219.png>)

![alt text](image.png)


## Currently Supported OS for Patch Detection:
- Windows
- Ubuntu
- CentOS

## 1. Prerequisites

- Python 3.9+
- Root/Sudo access for systemd scheduling
---

## 2. Installation

1. **Clone the repository** (or copy the files) into `/opt/wazuh-vuln-enricher/`:
   ```bash
   sudo mkdir -p /opt/wazuh-vuln-enricher/logs
   sudo cp -r ./* /opt/wazuh-vuln-enricher/
   cd /opt/wazuh-vuln-enricher/
   ```

2. **Set up the Virtual Environment:**
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Configure the application:**
   Copy the example config and adjust the OpenSearch credentials:
   ```bash
   cp config.yml.example config.yml
   ```
   *Note: If your OpenSearch server uses a different password than `admin:admin`, you must also update the variables at the top of `sync_job.py`.*

---

## 3. Deployment & Scheduling (Systemd)

The script is designed to be run hourly via a Systemd Timer.

1. **Copy the service and timer files:**
   ```bash
   sudo cp wazuh-sync-job.service /etc/systemd/system/
   sudo cp wazuh-sync-job.timer /etc/systemd/system/
   ```

2. **Enable and start the timer:**
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now wazuh-sync-job.timer
   ```

3. **Check the timer status:**
   ```bash
   systemctl list-timers | grep wazuh
   ```

---

## 4. Manual Execution

If you want to manually trigger a sync without waiting for the top of the hour:
```bash
sudo systemctl start wazuh-sync-job.service
```

You can tail the logs at any time:
```bash
tail -f /opt/wazuh-vuln-enricher/logs/sync_job.log
```

---

## 5. Viewing the Enriched Data

Once the sync job completes, your data will be available in OpenSearch under the index:
`wazuh-enriched-vulnerabilities`

Example query to check the enriched data:
```bash
curl -s -k -u admin:admin -X GET "https://localhost:9200/wazuh-enriched-vulnerabilities/_search?pretty&size=1"
```

### Flattened Output Schema
The resulting JSON documents look like this:
```json
{
    "agent_id": "020",
    "agent_name": "opensearch",
    "os_name": "Ubuntu 24.04.4 LTS (Noble Numbat)",
    "os_platform": "ubuntu",
    "cve_id": "CVE-2026-31452",
    "cve_severity": "High",
    "cve_published_at": "2026-04-22T14:16:39Z",
    "wazuh_cti_reference": "https://cti.wazuh.com/vulnerabilities/cves/CVE-2026-31452",
    "vendor_cve_reference": "https://ubuntu.com/security/CVE-2026-31452",
    "package_name": "linux-image-6.8.0-111-generic",
    "package_version": "6.8.0-111.111",
    "enrichment": {
        "vendor": "Canonical",
        "vendor_status": "multiple_source_packages_found",
        "fix_available": false,
        "recommended_action": "manual_review"
    }
}
```

---

## 6. OpenSearch Dashboard Configuration

To visualize your enriched data, you need to add the new index pattern and import the custom dashboard.

### 1. Create Index Pattern
1. In the Wazuh Dashboard, click the **hamburger menu** (top-left).
2. Navigate to **Dashboard Management > Dashboards Management > Index Patterns**.
3. Click **Create index pattern**.
4. Set the **Index pattern name** to exactly: `wazuh-enriched-vulnerabilities`
5. Click **Next step**.
6. In the **Time Filter field name** dropdown, select **I don't want to use time filter**.
7. Click **Create index pattern**.

### 2. Import the Custom Dashboard
I have provided an `.ndjson` file containing a custom dashboard with pre-built visualizations. 

**How to import it:**
1. In the Wazuh Dashboard, click the **hamburger menu** (top-left).
2. Navigate to **Dashboard Management > Dashboards Management > Saved Objects**.
3. Click the **Import** icon (top-right).
4. Select your shared `.ndjson` file and click **Import**.
5. The dashboard will now appear under the regular **Dashboards** section. You can view it and modify it further with your own custom visualizations.
