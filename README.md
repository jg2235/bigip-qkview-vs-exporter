# F5 BIG-IP QKView Virtual Server Inventory Exporter

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Code style: black](https://img.shields.io/badge/code%20style-black-000000.svg)](https://github.com/psf/black)
[![Security: Enterprise-Hardened](https://img.shields.io/badge/security-audited-green.svg)](README.md#security-controls)

An enterprise-grade tool for F5 Network Engineers, Solutions Architects, and Security Auditors. It connects to the **F5 iHealth REST API**, uploads or retrieves QKViews, analyzes TMOS configuration files, and exports comprehensive Virtual Server configurations into styled **Excel (.xlsx)** workbooks and clean **CSV** tables.

---

## Architecture & Workflow

```mermaid
flowchart TD
    subgraph Sources ["1. Input Sources"]
        A1["F5 iHealth API<br/>(Existing QKView ID)"]
        A2["Local QKView Archive<br/>(Upload to iHealth)"]
        A3["Local bigip.conf<br/>(Offline Mode)"]
        A4["Local .qkview File<br/>(Offline Archive Mode)"]
    end

    subgraph Engine ["2. Processing & Security Engine"]
        B["IHealthClient / Stream Reader"]
        C["Security Controls<br/>(Tar Slip, HTTPS, DDE Neutralization)"]
        D["Linear TMOS Lexer & Parser<br/>(O(N) ReDoS-Immune)"]
    end

    subgraph Outputs ["3. Deliverables"]
        E1["Excel Report (.xlsx)<br/>- Formatted Data Table<br/>- Summary & KPI Dashboard"]
        E2["CSV Inventory (.csv)<br/>- Automated Pipeline Ingest"]
    end

    Sources --> B
    B --> C
    C --> D
    D --> Outputs
```

---

## Key Features

- **Multi-Source Ingestion**:
  - Direct integration with **F5 iHealth API** (OAuth2 Client Credentials & Basic Auth).
  - Automated QKView upload, status polling, and diagnostic extraction.
  - **100% Offline Mode**: Parse local `bigip.conf` or `.qkview` tarball archives without internet access.
- **Complete Virtual Server Attributes**:
  - Virtual Server Name & Partition
  - Description
  - Status (`enabled` / `disabled`)
  - Availability (`available`, `offline`, `unknown`)
  - Destination Address & Port (combined and split columns)
  - IP Protocol (`TCP`, `UDP`, `SCTP`, etc.)
  - Subnet Mask (`255.255.255.255`, `/32`, etc.)
  - Default Pool Name
  - Assigned Profiles (with `clientside` / `serverside` context)
  - Source Address (`0.0.0.0/0`)
  - Source Address Translation / SNAT (`automap`, `snat (pool: ...)`, `none`)
  - Translate Address Status (`enabled` / `disabled`)
  - Translate Port Status (`enabled` / `disabled`)
  - Attached iRules, Persistence Profiles, Connection Limits, and VLAN bindings.
- **Enterprise-Hardened Security**:
  - DDE / Formula Injection mitigation for Excel and CSV.
  - Tar Slip and Directory Traversal protection for `.qkview` archives.
  - Linear $O(N)$ parser immune to Regular Expression Denial of Service (ReDoS).
  - Decompression bomb and memory buffer limits.
- **Executive Deliverables**:
  - Multi-tab Excel workbook with KPI Summary Dashboard, charts/metrics breakdown, auto-filter, and custom F5 color theme (`#004B87`).

---

## Installation

### Standard Setup

```bash
git clone https://github.com/your-org/bigip-qkview-vs-exporter.git
cd bigip-qkview-vs-exporter

# Create and activate virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Docker Setup

```bash
docker build -t f5-vs-exporter .
```

---

## Authentication

Set your F5 iHealth credentials in the environment using `export`:

### Option A: OAuth2 API Client Credentials *(Recommended)*
```bash
export IHEALTH_CLIENT_ID="your_client_id"
export IHEALTH_CLIENT_SECRET="your_client_secret"
```

### Option B: F5 Account Username & Password
```bash
export IHEALTH_USERNAME="user@example.com"
export IHEALTH_PASSWORD="your_password"
```

### Option C: Pre-Generated Bearer Token
```bash
export IHEALTH_TOKEN="eyJhbGciOi..."
```

---

## Usage Examples

### 1. Fetch from F5 iHealth via QKView ID
Query an existing QKView already analyzed on iHealth:
```bash
python3 f5_ihealth_vs_exporter.py --qkview-id 26294432 -o f5_inventory.xlsx --csv
```

### 2. Upload Local QKView to F5 iHealth API
Upload a local `.qkview` file, poll until analysis finishes, and generate the report:
```bash
python3 f5_ihealth_vs_exporter.py --upload /path/to/device.qkview -o f5_inventory.xlsx --csv
```

### 3. Offline Mode: Local `bigip.conf`
Directly parse an exported `bigip.conf` configuration file (no credentials needed):
```bash
python3 f5_ihealth_vs_exporter.py --conf /path/to/bigip.conf -o f5_inventory.xlsx --csv
```

### 4. Offline Mode: Local `.qkview` Archive
Inspect and unpack an unextracted `.qkview` archive locally:
```bash
python3 f5_ihealth_vs_exporter.py --local-qkview /path/to/device.qkview -o f5_inventory.xlsx --csv
```

### Docker Execution
```bash
# Run against a local bigip.conf mounted inside container
docker run --rm -v $(pwd):/data f5-vs-exporter --conf /data/bigip.conf -o /data/f5_inventory.xlsx --csv
```

---

## Extracted Configuration Schema

| Header Column | Description | Example Value |
|---------------|-------------|---------------|
| **Virtual Server Name** | Full object name | `/Common/vs_app_https` |
| **Description** | Human-readable description | `Production Web Application` |
| **Status** | Administrative state | `enabled` / `disabled` |
| **Availability** | Runtime health state | `available (configured)` |
| **Destination (IP:Port)** | VIP and service port | `10.131.1.200:443` |
| **Destination IP** | Extracted IPv4/IPv6 | `10.131.1.200` |
| **Destination Port** | Extracted service port | `443` |
| **IP Protocol** | Layer 4 protocol | `TCP` / `UDP` |
| **Subnet Mask** | VIP subnet mask | `255.255.255.255` |
| **Default Pool** | Bound load balancing pool | `/Common/pool_app_backend` |
| **Profiles** | Assigned profiles with context | `/Common/http, /Common/clientssl (clientside)` |
| **Source Address** | Allowed source network | `0.0.0.0/0` |
| **Source Translation (SNAT)** | SNAT configuration | `automap` or `snat (pool: /Common/snat_pool)` |
| **Translate Address** | Address translation state | `enabled` / `disabled` |
| **Translate Port** | Port translation state | `enabled` / `disabled` |
| **Partition** | TMOS Administrative Partition | `Common` / `DMZ` |
| **iRules** | Bound traffic policies / rules | `/Common/insert_xforwardedfor` |
| **Persistence** | Session persistence profile | `/Common/source_addr` |
| **VLANs** | VLAN scoping | `all` or `enabled-on { /Common/vlan100 }` |

---

## Security Controls

This repository implements defensive software engineering standards:

1. **Formula Injection (DDE) Neutralization**: All cell contents exported to CSV and Excel are sanitized via `sanitize_formula_injection()` to prevent malicious execution of leading `=`, `+`, `-`, `@`, `\t`, `\r` tokens.
2. **Safe Tar Extraction**: Tar archive inspection verifies member integrity and prevents Tar Slip / Directory Traversal attacks (`..` or absolute paths).
3. **Memory Safety & Zip Bomb Limits**: Strict file size boundaries (`MAX_CONFIG_FILE_SIZE_BYTES = 250MB`, `MAX_TOTAL_EXTRACTED_BYTES = 500MB`).
4. **Transport Security**: Forced `https://` schema validation and redirect authorization stripping.
5. **ReDoS-Immune Tokenizer**: TMOS block parsing utilizes linear index seeking and character-level brace tracking without exponential backtracking.

---

## Testing

Run unit tests:

```bash
pytest tests/ -v
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
