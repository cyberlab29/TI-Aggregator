<div align="center">

<br/>

```
 ██████╗██╗   ██╗██████╗ ███████╗██████╗ ██╗      █████╗ ██████╗
██╔════╝╚██╗ ██╔╝██╔══██╗██╔════╝██╔══██╗██║     ██╔══██╗██╔══██╗
██║      ╚████╔╝ ██████╔╝█████╗  ██████╔╝██║     ███████║██████╔╝
██║       ╚██╔╝  ██╔══██╗██╔══╝  ██╔══██╗██║     ██╔══██║██╔══██╗
╚██████╗   ██║   ██████╔╝███████╗██║  ██║███████╗██║  ██║██████╔╝
 ╚═════╝   ╚═╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═════╝
```

# 🛡 TI Aggregator

### **Threat Intelligence Aggregator — Non-AI SOC Console**

*Collect · Parse · Normalize · Correlate · Export*

<br/>

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Browser%20%7C%20Client--Side-navy?style=for-the-badge&logo=google-chrome)](ti-aggregator.html)
[![No AI/ML](https://img.shields.io/badge/AI%2FML-None-success?style=for-the-badge&logo=shield)](README.md)
[![Formats](https://img.shields.io/badge/Formats-TXT%20%7C%20CSV%20%7C%20JSON%20%7C%20STIX-orange?style=for-the-badge)](README.md)
[![IOC Types](https://img.shields.io/badge/IOCs-IP%20%7C%20Domain%20%7C%20URL%20%7C%20Hash%20%7C%20Email-purple?style=for-the-badge)](README.md)

<br/>

> A fully client-side, browser-based Threat Intelligence platform for **SOC analysts and blue teams** —
> aggregating IOC feeds from multiple sources, correlating them with a deterministic risk scoring engine,
> and exporting deployment-ready blocklists. **Zero backend. Zero AI. 100% deterministic.**

<br/>

</div>

---

## 📋 Table of Contents

- [Overview](#-overview)
- [Live Demo](#-live-demo)
- [Features](#-features)
- [Architecture](#-architecture)
- [Processing Pipeline](#-processing-pipeline)
- [Modules](#-modules)
- [Correlation Risk Score (CRS)](#-correlation-risk-score-crs)
- [IOC Types Supported](#-ioc-types-supported)
- [Feed Formats Supported](#-feed-formats-supported)
- [Getting Started](#-getting-started)
- [Usage Guide](#-usage-guide)
- [Export Formats](#-export-formats)
- [Demo Data](#-demo-data)
- [Test Suite](#-test-suite)
- [Browser Compatibility](#-browser-compatibility)
- [Project Structure](#-project-structure)
- [Design Philosophy](#-design-philosophy)
- [Contributing](#-contributing)
- [License](#-license)

---

## 🔍 Overview

The **CyberLab TI Aggregator** is a practical, browser-based Threat Intelligence platform built for cybersecurity practitioners. It solves a real operational problem: IOC data arrives from many different sources in inconsistent formats, making correlation and prioritization difficult.

This tool unifies that process entirely on the client side — no server, no API keys, no cloud dependency.

### Problem Statement

Organizations receive threat feeds from open-source platforms, commercial providers, government advisories, and internal honeypots — each with different formats, conventions, and inconsistent structures. A single malicious IP may appear in three different feed formats with three different field names. Without correlation, analysts cannot confidently prioritize which indicators to act on first.

### Solution

The TI Aggregator normalizes all feeds into a **unified IOC schema**, deduplicates across sources, and calculates a **Correlation Risk Score (CRS)** — a deterministic confidence metric based purely on cross-feed frequency. Indicators seen in more independent feeds receive a higher CRS, enabling analysts to focus enforcement on the most corroborated threats.

---

## 🚀 Live Demo

Open the tool directly in any modern browser — no installation, server, or internet connection required (except for Chart.js CDN):

```bash
# Clone the repository
git clone https://github.com/cyberlab29/TI-Aggregator.git
cd TI-Aggregator

# Open directly in your browser
xdg-open ti-aggregator.html        # Linux
open ti-aggregator.html            # macOS
start ti-aggregator.html           # Windows
```

Then click **⚡ Load Demo Data** on the dashboard to instantly populate the tool with 5 pre-built feeds and see the correlation engine in action.

---

## ✨ Features

### 🎯 Core Intelligence

| Feature | Description |
|---------|-------------|
| **Multi-Feed Ingestion** | Load from pasted text, uploaded files, or known feed URLs simultaneously |
| **Auto-Format Detection** | Automatically identifies TXT, CSV, JSON, and STIX 2.x feed formats |
| **Defang Support** | Restores obfuscated indicators: `hxxp://`, `[.]`, `(.)`, `[dot]`, `198[.]51[.]100[.]1` |
| **Private IP Filtering** | RFC 1918, loopback, and APIPA ranges automatically excluded |
| **Cross-Feed Deduplication** | Same IOC from multiple feeds → single normalized entry with all sources tracked |
| **Correlation Risk Score** | Deterministic 0–100 score based on cross-feed confirmation frequency |
| **Subnet Clustering** | IPs sharing the same /24 block are automatically grouped to reveal hosting patterns |
| **Co-occurring IOC Detection** | Identifies other indicators that share feeds with any selected IOC |

### 🖥 Dashboard & Visualization

| Feature | Description |
|---------|-------------|
| **Live Processing Pipeline** | 6-stage visual pipeline: Feeds → Parse → Normalize → Correlate → Blocklist → Report |
| **Animated Stat Counters** | Numbers count up from 0 when data loads for clear impact visualization |
| **Clickable Stat Cards** | Each card navigates directly to filtered IOC Explorer view |
| **Top Correlated Indicators** | Prominent table showing the highest-CRS multi-feed IOCs first |
| **CRS Distribution Bar** | Proportional severity band (Critical/High/Medium/Low) across all IOCs |
| **Chart.js Visualizations** | IOC type doughnut, severity bar chart, and per-feed source bar chart |
| **Activity Log** | Real-time feed of pipeline events with timestamps |

### 🔗 IOC Explorer

| Feature | Description |
|---------|-------------|
| **Full-text Search** | Queries IOC value, category, and source feed simultaneously |
| **Type & Risk Filters** | Filter by IOC type (IP/Domain/URL/Hash/Email) and CRS risk level |
| **Paginated Table** | 25 IOCs per page with previous/next navigation |
| **Detail Side Panel** | Click any row for full IOC metadata, CRS meter, sources, co-occurring IOCs, and defensive action |

### 🛡 Blocklist Generator

| Feature | Description |
|---------|-------------|
| **4 Category Outputs** | Separate blocklists: IP (firewall), Domain (DNS), URL (proxy), Hash (EDR) |
| **Risk-Level Filtering** | All / Medium+ / High+ / Critical-only thresholds before export |
| **3 Export Formats** | TXT (plain), CSV (enriched metadata), JSON (structured API-ready) |
| **Timestamped Headers** | All exports include generation time, source info, and deployment notes |

### 📊 TI Report

| Feature | Description |
|---------|-------------|
| **Live Preview** | Inline iframe report updates automatically as feeds are loaded |
| **HTML Export** | Self-contained styled report file for sharing or archiving |
| **JSON/CSV Export** | Full IOC dataset for SIEM ingestion or spreadsheet analysis |
| **Print to PDF** | Browser print dialog for professional PDF reports |

---

## 🏗 Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Browser (Client-Side)                   │
│                                                             │
│  ┌──────────┐    ┌─────────────────┐    ┌───────────────────│
│  │  Feed    │───▶│ ti-feedParser.js│───▶│  ti-normalizer    │
│  │  Input   │    │                 │    │  .js              │
│  │(txt/csv/ │    │• TXT/CSV/JSON   │    │• Unified schema   │
│  │ json/    │    │• STIX 2.x       │    │• Category infer   │
│  │ STIX/URL)│    │• Defanging      │    │• URL param strip  │
│  └──────────┘    └─────────────────┘    └────────┬──────────│
│                                                  │          │
│                                                  ▼          │
│                                                  ▼          │
│  ┌───────────────────────────────────────────────────────┐  │
│  │              ti-correlationEngine.js                  │  │
│  │                                                       │  │
│  │  ┌─────────────────┐   ┌────────────────────────┐     │  │
│  │  │  IOC Store (Map)│   │  CRS Calculator        │     │  │
│  │  │  key: ioc.value │   │  1 feed  → 15 (low)    │     │  │
│  │  │  val: enriched  │   │  2 feeds → 45 (medium) │     │  │
│  │  │  IOC object     │   │  3 feeds → 72 (high)   │     │  │
│  │  └─────────────────┘   │  4+ feeds→ 85+(crit.) │      │  │
│  │                        └────────────────────────┘     │  │
│  │  ┌──────────────────┐  ┌─────────────────────────┐    │  │
│  │  │  Subnet Clusters │  │  Cross-Feed Overlap     │    │  │
│  │  │  /24 grouping    │  │  Matrix                 │    │  │
│  │  └──────────────────┘  └─────────────────────────┘    │  │
│  └───────────────────────────────────────────────────────┘  │
│                             │                               │
│            ┌────────────────┼────────────────┐              │
│            ▼                ▼                ▼              │
│  ┌──────────────┐  ┌──────────────┐  ┌─────────────┐        │
│  │ ti-blocklist │  │ ti-reporter  │  │  ti-app.js  │        │
│  │ .js          │  │ .js          │  │ (Controller)│        │
│  │              │  │              │  │             │        │
│  │• TXT export  │  │• Chart.js    │  │• State mgmt │        │
│  │• CSV export  │  │• HTML report │  │• UI routing │        │
│  │• JSON export │  │• PDF print   │  │• Event bus  │        │
│  └──────────────┘  └──────────────┘  └─────────────┘        │
└─────────────────────────────────────────────────────────────┘
```

**Key design decisions:**

- **No backend required** — all processing happens in the browser via JavaScript
- **No AI/ML** — all scoring is deterministic and fully explainable
- **Map-based IOC store** — `O(1)` lookups for deduplication across large feed sets
- **IIFE pattern** for `ti-app.js` — encapsulates all state, exposes only a minimal `window.TIApp` public API

---

## ⚙ Processing Pipeline

Each feed you load goes through these stages automatically:

```
📥 LOAD              🔍 PARSE             🔧 NORMALIZE
─────────────        ─────────────        ─────────────
• Text paste    ───▶ • Format detect ───▶ • Unified schema
• File upload        • Defanging          • Category infer
• URL (simul.)       • IOC extract        • Dedup check
                     • Type classify
                          │
                          ▼
🔗 CORRELATE         🛡 BLOCKLIST          📊 REPORT
─────────────        ─────────────        ─────────────
• CRS scoring   ───▶ • Risk filter   ───▶ • Chart.js charts
• Deduplication      • TXT/CSV/JSON       • HTML report
• Subnet cluster     • Download           • JSON/CSV export
• Overlap matrix
```

---

## 📦 Modules

### `ti-feedParser.js` — Feed Parser

Handles raw text extraction and format detection.

**Responsibilities:**
- Auto-detects format: `txt` | `csv` | `json` | `stix`
- Restores defanged indicators (6 defang patterns supported)
- Extracts IOCs using priority-ordered regexes: `hashes → URLs → emails → IPv4 → domains`
- Classifies hash subtypes: MD5 (32) / SHA1 (40) / SHA256 (64) / SHA512 (128)
- Filters private/reserved IPv4 ranges (RFC 1918, loopback, APIPA, link-local)

**Supported defang patterns:**

| Obfuscated | Restored |
|-----------|---------|
| `hxxp://` | `http://` |
| `hxxps://` | `https://` |
| `evil[.]com` | `evil.com` |
| `evil(.)com` | `evil.com` |
| `evil[dot]com` | `evil.com` |
| `198[.]51[.]100[.]1` | `198.51.100.1` |

---

### `ti-normalizer.js` — IOC Normalizer13

Converts raw parsed IOCs into a **unified schema**. Also applies type-specific value normalization including **URL tracking-parameter stripping** (see below).

**Output schema per IOC:**

```javascript
{
  type:                 'ip' | 'domain' | 'url' | 'hash' | 'email',
  value:                'normalized-value',
  hashType:             'md5' | 'sha1' | 'sha256' | 'sha512',
  category:             'C2' | 'Phishing' | 'Malware' | ...,
  riskLevel:            'low' | 'medium' | 'high' | 'critical',
  sources:              ['Feed-A', 'Feed-B', 'Feed-C'],  // all feeds that reported this IOC
  frequency:            3,                               // count of unique source feeds
  correlationRiskScore: 72,
  firstSeen:            1691234567890,
  lastSeen:             1691234578901,
}
```

**URL Tracking Parameter Normalization**

Known analytics and tracking parameters are removed before URL storage and correlation, ensuring the same phishing page distributed via different channels is stored as a **single IOC**.

```
Before:  https://evil-example.com/login?utm_source=email&fbclid=IwAR3abc123
After:   https://evil-example.com/login

Before:  https://phish.tk/verify?user=victim&utm_campaign=q4&session=abc
After:   https://phish.tk/verify?user=victim&session=abc
```

Removed parameters include `utm_source`, `utm_medium`, `utm_campaign`, `utm_term`, `utm_content`, `fbclid`, `gclid`, `msclkid`, and 10 other ad-platform click IDs. Non-tracking parameters and URL fragments (`#anchor`) are always preserved.

The full parameter list is defined in `TINormalizer.TRACKING_PARAMS` and can be extended without touching any other code.

---

### `ti-correlationEngine.js` — Correlation Engine

The intelligence core. Maintains a `Map<value, IOC>` store across all loaded feeds.

**Key methods:**

| Method | Description |
|--------|-------------|
| `addFeedIOCs(iocs, feedName)` | Ingests normalized IOCs, merges duplicates, recalculates CRS |
| `getStats()` | Returns totals by type, risk level, and feed count |
| `getSubnetClusters()` | Groups IPs by /24 subnet, returns clusters with 2+ members |
| `getCrossMatrix()` | Computes pairwise feed overlap counts |
| `getCoOccurring(iocValue)` | Returns IOCs sharing any source feed with the given indicator |
| `reset()` | Clears all store and registry data |

---

### `ti-blocklist.js` — Blocklist Generator

**Signature:** `generate(iocArray, type, format, minRiskLevel)`

| Parameter | Values |
|-----------|--------|
| `type` | `'ip'` \| `'domain'` \| `'url'` \| `'hash'` |
| `format` | `'txt'` \| `'csv'` \| `'json'` |
| `minRiskLevel` | `'all'` \| `'medium'` \| `'high'` \| `'critical'` |

---

### `ti-reporter.js` — Reporter & Visualizer

Renders Chart.js charts and generates the standalone HTML TI report.

**Charts:** IOC type doughnut · Severity bar · Feed source bar · Correlation frequency

---

### `ti-app.js` — Application Controller

## ⚙️ Core Components

The application is organized into modular JavaScript components responsible for:

- IOC parsing and format detection
- Data normalization and categorization
- Cross-feed correlation and deduplication
- Blocklist generation
- Reporting and visualization
- Application state and user interaction

---

## 📊 Correlation Risk Score (CRS)

The Correlation Risk Score is a deterministic project-defined metric that estimates the confidence of an indicator based on how many independent threat intelligence feeds report it.

| Feed Count | CRS | Risk Level |
|---|---:|---|
| 1 Feed | 15 | Low / Informational |
| 2 Feeds | 45 | Medium |
| 3 Feeds | 72 | High |
| 4+ Feeds | 85–100 | Critical |

> The CRS is a correlation-confidence metric and does not independently confirm that an indicator is malicious.

---

## 🔖 IOC Types Supported

| Type | Examples | Detection Method |
|------|---------|-----------------|
| **IPv4** | `185.220.101.1` | Regex + RFC 1918 filter |
| **Domain** | `evil-domain.ru` | Regex with TLD validation |
| **URL** | `http://phishing.xyz/login` | Regex (extracted before domain scan) |
| **MD5 Hash** | `5f4dcc3b5aa765d61d8327deb882cf99` | 32-char hex |
| **SHA1 Hash** | `da39a3ee5e6b4b0d3255bfef95601890afd80709` | 40-char hex |
| **SHA256 Hash** | `e3b0c44298fc1c149afb...` | 64-char hex |
| **SHA512 Hash** | `cf83e1357eef8461...` | 128-char hex |
| **Email** | `admin@malicious.ru` | RFC 5321 regex |

---

## 📥 Supported Input Formats

TI-Aggregator supports multiple threat intelligence feed formats:

### Plain Text

```text
185.220.101.1
45.146.164.110
evil-domain.example
```
### CSV
```csv
ioc,type,category,confidence
185.220.101.1,ip,botnet,high
evil-domain.example,domain,phishing,medium
```

### JSON (Generic / OTX)
```json
{
  "ioc": "185.220.101.1",
  "type": "ip"
}
```

### STIX 2.x Bundle
```
Basic indicator extraction from STIX bundle structures is supported.
```
---

## 🚦 Getting Started

### Prerequisites

- Any modern browser (Chrome 90+, Firefox 88+, Edge 90+, Safari 14+)
- Internet connection for Chart.js CDN *(optional — all other functions work offline)*
- No Node.js, Python, or server required

### Installation

```bash
# Clone and open
git clone https://github.com/cyberlab29/TI-Aggregator.git
cd TI-Aggregator
open ti-aggregator.html            # macOS
xdg-open ti-aggregator.html       # Linux
start ti-aggregator.html           # Windows

# Or serve locally (recommended for URL tab testing)
python3 -m http.server 8000
# Open: http://localhost:8000/ti-aggregator.html
```

### First Run (30 seconds)

1. Open `ti-aggregator.html` in your browser
2. On the Dashboard, click **⚡ Load Demo Data**
3. Watch the 6-stage pipeline animate and all stats populate
4. Click any row in **Top Correlated Indicators** → IOC detail panel opens
5. Navigate to **Correlation Engine** → see the cross-feed overlap matrix
6. Go to **Blocklist** → download an IP blocklist in TXT format

---

## 📖 Usage Guide

### Loading Your Own Feeds

| Method | How |
|--------|-----|
| **Paste Text** | Feed Loader → Paste Text tab → enter name → paste data → Parse & Load Feed |
| **Upload File** | Feed Loader → Upload File tab → drag & drop or browse for `.txt .csv .json` |
| **URL** | Feed Loader → From URL tab → enter known TI feed URL → Fetch Feed *(CORS-simulated)* |

### IOC Explorer Shortcuts

| Action | Result |
|--------|--------|
| Click a **stat card** on Dashboard | Jumps to Explorer pre-filtered for that type |
| Type in **search box** | Live filter across value, category, and source |
| Select **Type dropdown** | Show only selected IOC type |
| Select **Risk dropdown** | Filter to selected risk level |
| Click any **table row** | Open full IOC detail panel |

---

## 📤 Export Formats

### TXT — Plain Text Blocklist
```
# CyberLab TI Aggregator — Firewall IP Blocklist
# Generated  : 2026-08-19T12:30:01.000Z
# Min Risk   : high
# Total IOCs : 8
185.220.101.1
91.92.109.168
45.146.164.110
```

### CSV — Enriched Metadata
```csv
value,type,risk_level,crs_score,frequency,category,sources,first_seen,last_seen
185.220.101.1,ip,high,72,3,C2 / Botnet,"Feodo-Tracker-Sim,CERT-Alert-Sim",...
```

### JSON — Structured API-ready
```json
{
  "generated": "2026-08-19T12:30:01.000Z",
  "type": "ip",
  "count": 8,
  "indicators": [
    {
      "value": "185.220.101.1",
      "riskLevel": "high",
      "correlationRiskScore": 72,
      "frequency": 3,
      "sources": ["Feodo-Tracker-Sim", "CERT-Alert-Sim", "OSINT-Mixed-Sim"]
    }
  ]
}
```

### Deployment Targets

| Blocklist | Deploy To |
|-----------|-----------|
| **IP** | Perimeter firewall, NGFW deny rules, network ACL |
| **Domain** | DNS sinkhole (RPZ), web proxy, content filter |
| **URL** | Web gateway, proxy server, browser extension |
| **Hash** | EDR/AV hash block list, application allow-listing tool |

---

## 🎭 Demo Data

5 pre-built simulated feeds with **intentional IOC overlaps** to showcase the correlation engine:

| Feed | Type | IOCs | Description |
|------|------|------|-------------|
| Feodo-Tracker-Sim | C2 Botnet IPs | 20 | Known botnet C2 infrastructure |
| PhishTank-Sim | Phishing URLs/Domains | 16 | Active phishing kit URLs |
| MalwareBazaar-Sim | File Hashes | 18 | Malware sample MD5/SHA1/SHA256 |
| OSINT-Mixed-Sim | Mixed types | 14 | Cross-type open-source intel |
| CERT-Alert-Sim | Priority Advisory | 11 | National CERT high-priority IOCs |

**Key overlapping IOCs after loading all 5 feeds:**

| IOC | Feeds | CRS | Risk |
|-----|-------|-----|------|
| `185.220.101.1` | Feodo + CERT + OSINT | 72 | HIGH |
| `91.92.109.168` | Feodo + CERT + OSINT | 72 | HIGH |
| `45.146.164.110` | Feodo + CERT + OSINT | 72 | HIGH |
| `malware-c2.ru` | PhishTank + CERT + OSINT | 72 | HIGH |
| `62.210.178.165` | Feodo + CERT | 45 | MEDIUM |
| `login.fb-security-check.xyz` | PhishTank + CERT | 45 | MEDIUM |

---

## 🧪 Testing

The project includes a Node.js test harness covering core functionality such as:

- IOC extraction and classification
- URL normalization and defanging
- Private IP filtering
- CIDR handling
- Cross-feed deduplication
- Source tracking
- Subnet clustering
- Hash classification
- Export validation

Run the test suite with:

```bash
node test-harness.js
```

---

## 🌐 Browser Support

TI-Aggregator is designed for modern browsers, including current versions of Chrome, Firefox, Edge, Safari, and other Chromium-based browsers.

Internet Explorer is not supported.

---

## 📁 Project Structure

```text
ti-aggregator/
├── ti-aggregator.html       # Main application
├── css/
│   └── ti-aggregator.css    # Application styles
├── js/
│   ├── ti-feedParser.js     # Feed parsing and IOC extraction
│   ├── ti-normalizer.js     # IOC normalization
│   ├── ti-correlationEngine.js # Cross-feed correlation
│   ├── ti-blocklist.js      # Blocklist generation
│   ├── ti-reporter.js       # Reporting and export
│   └── ti-app.js            # Application controller
├── test-harness.js          # Test suite
└── README.md
```
---

## 🎨 Design Principles

- Security-focused interface with clear data hierarchy
- Modular, dependency-light architecture
- Deterministic and explainable correlation logic
- No telemetry or persistent tracking
- Client-side processing for a simple deployment model

---

## 🤝 Contributing

### Development Setup

```bash
git clone https://github.com/cyberlab29/TI-Aggregator.git
cd TI-Aggregator

# No build step — plain HTML/CSS/JS
# Edit files and refresh browser to test

# Run tests after any engine changes
node test-harness.js
```

### Guidelines

1. Fork → feature branch (`git checkout -b feature/ipv6-support`)
2. Follow existing JSDoc comment style and `'use strict'` conventions
3. Add tests to `test-harness.js` for any new parsing or scoring logic
4. Ensure all tests pass before submitting a PR
5. Submit a Pull Request with a clear description

---

## 🔒 Security & Privacy

- **No data leaves your browser.** All feed data is processed entirely client-side.
- **No analytics, telemetry, or tracking** of any kind.
- **No cookies or local storage** used — data exists only in memory for the session.
- **CORS by design:** The URL fetch tab is intentionally CORS-limited to prevent data exfiltration.

---

## 📚 Related Resources

- [OASIS STIX 2.x Specification](https://docs.oasis-open.org/cti/stix/v2.1/stix-v2.1.html) — standard for threat intelligence sharing
- [MITRE ATT&CK](https://attack.mitre.org/) — adversary tactics and techniques knowledge base
- [RFC 1918 — Private Address Space](https://tools.ietf.org/html/rfc1918) — defines ranges excluded by the IP filter

> **Reference note:** The demo feeds in this tool are fully simulated and do not pull from live external sources.

---

## 📝 License

```
MIT License

Copyright (c) 2026 CyberLab

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
```

---

<div align="center">

**Built for the CyberLab blue-team toolkit**

*Non-AI · Client-Side · Open Source*

<br/>

[![Open Tool](https://img.shields.io/badge/Open%20Tool-ti--aggregator.html-blue?style=for-the-badge&logo=google-chrome)](ti-aggregator.html)

</div>
