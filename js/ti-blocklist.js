/**
 * TI Blocklist Generator
 * =============================================================================
 * Generates category-specific blocklists from the normalized IOC store and
 * triggers browser file downloads.
 *
 * Output formats: TXT (plain), CSV (enriched), JSON (structured)
 * Supported IOC types: ip | domain | url | hash
 * =============================================================================
 */
class TIBlocklist {

  // ─── Generation ─────────────────────────────────────────────────────────

  /**
   * Generate a blocklist string for a given IOC type and format.
   * @param {Object[]} allIOCs       - All normalized IOCs from the store
   * @param {'ip'|'domain'|'url'|'hash'} type
   * @param {'txt'|'csv'|'json'} format
   * @param {'all'|'low'|'medium'|'high'|'critical'} minLevel
   * @returns {string}
   */
  generate(allIOCs, type, format = 'txt', minLevel = 'all') {
    const levels = ['low', 'medium', 'high', 'critical'];
    const minIdx = minLevel === 'all' ? 0 : levels.indexOf(minLevel);

    const filtered = allIOCs.filter(ioc => {
      if (ioc.type !== type) return false;
      if (minLevel === 'all') return true;
      return levels.indexOf(ioc.riskLevel) >= minIdx;
    }).sort((a, b) => b.correlationRiskScore - a.correlationRiskScore);

    const now = new Date().toISOString();
    switch (format) {
      case 'csv':  return this._toCSV(filtered, type, now, minLevel);
      case 'json': return this._toJSON(filtered, type, now, minLevel);
      default:     return this._toTXT(filtered, type, now, minLevel);
    }
  }

  // ─── Format Renderers ────────────────────────────────────────────────────

  _toTXT(iocs, type, now, minLevel) {
    const typeLabels = {
      ip:     'Firewall IP Blocklist',
      domain: 'DNS / Web Proxy Domain Block List',
      url:    'Web Gateway URL Blocklist',
      hash:   'EDR / AV File Hash Blocklist',
    };
    const usageNotes = {
      ip:     'Import into perimeter firewall, NGFW deny rules, or network ACL.',
      domain: 'Load into DNS sinkhole, web proxy block list, or content filter.',
      url:    'Import into web gateway, proxy server, or browser extension.',
      hash:   'Add to EDR/AV hash-based block list or application allow-list tool.',
    };

    const header = [
      `# ═══════════════════════════════════════════════════════════════`,
      `# CyberLab TI Aggregator — ${typeLabels[type] || type.toUpperCase() + ' Blocklist'}`,
      `# Generated  : ${now}`,
      `# IOC Type   : ${type.toUpperCase()}`,
      `# Min Level  : ${minLevel.toUpperCase()}`,
      `# Entries    : ${iocs.length}`,
      `# Usage      : ${usageNotes[type] || 'Deploy as needed.'}`,
      `# ═══════════════════════════════════════════════════════════════`,
      '',
    ].join('\n');

    const body = iocs.map(ioc => ioc.value).join('\n');
    return `${header}${body}\n`;
  }

  _toCSV(iocs, type, now, minLevel) {
    const commentLine = `# CyberLab TI Aggregator | ${type.toUpperCase()} Blocklist | Generated: ${now} | Min Level: ${minLevel}\n`;
    const cols = 'value,type,hash_type,risk_level,correlation_risk_score,frequency,category,sources,first_seen,last_seen';
    const rows = iocs.map(ioc =>
      [
        `"${ioc.value}"`,
        `"${ioc.type}"`,
        `"${ioc.hashType || ''}"`,
        `"${ioc.riskLevel}"`,
        ioc.correlationRiskScore,
        ioc.frequency,
        `"${ioc.category}"`,
        `"${ioc.sources.join(';')}"`,
        `"${ioc.firstSeen}"`,
        `"${ioc.lastSeen}"`,
      ].join(',')
    );
    return commentLine + [cols, ...rows].join('\n') + '\n';
  }

  _toJSON(iocs, type, now, minLevel) {
    return JSON.stringify({
      meta: {
        tool:      'CyberLab TI Aggregator',
        purpose:   'Non-AI Threat Intelligence Platform',
        generated: now,
        type,
        minLevel,
        count:     iocs.length,
      },
      indicators: iocs.map(ioc => ({
        value:                ioc.value,
        type:                 ioc.type,
        hashType:             ioc.hashType || null,
        riskLevel:            ioc.riskLevel,
        correlationRiskScore: ioc.correlationRiskScore,
        frequency:            ioc.frequency,
        category:             ioc.category,
        sources:              ioc.sources,
        firstSeen:            ioc.firstSeen,
        lastSeen:             ioc.lastSeen,
      })),
    }, null, 2);
  }

  // ─── Download Helpers ────────────────────────────────────────────────────

  /**
   * Trigger a browser file download with the given content.
   * @param {string} content
   * @param {string} filename
   * @param {string} [mimeType]
   */
  download(content, filename, mimeType = 'text/plain') {
    const blob = new Blob([content], { type: `${mimeType};charset=utf-8` });
    const url  = URL.createObjectURL(blob);
    const a    = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 8000);
  }

  /**
   * Build a timestamped filename for a blocklist export.
   */
  getFilename(type, format, minLevel) {
    const date   = new Date().toISOString().slice(0, 10);
    const suffix = minLevel !== 'all' ? `_${minLevel}plus` : '';
    return `cyberlab_ti_${type}_blocklist${suffix}_${date}.${format}`;
  }

  /**
   * Build a timestamped filename for a full IOC export.
   */
  getExportFilename(ext) {
    return `cyberlab_ti_export_${new Date().toISOString().slice(0, 10)}.${ext}`;
  }
}
