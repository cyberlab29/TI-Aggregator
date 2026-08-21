/**
 * TI Feed Parser
 * =============================================================================
 * Extracts and classifies IOCs from raw threat intelligence feed text.
 * Supported formats: Plain TXT, CSV, JSON (OTX/generic), STIX 2.x JSON
 * Handles defanged indicators: hxxp://, [.], (.), [dot], [at], etc.
 * =============================================================================
 */
class TIFeedParser {
  constructor() {
    // Compiled regex patterns — order matters during extraction
    this.RE = {
      sha512: /\b[a-fA-F0-9]{128}\b/g,
      sha256: /\b[a-fA-F0-9]{64}\b/g,
      sha1:   /\b[a-fA-F0-9]{40}\b/g,
      md5:    /\b[a-fA-F0-9]{32}\b/g,
      url:    /https?:\/\/(?:[a-zA-Z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+)/gi,
      email:  /\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b/g,
      ipv4:   /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g,
      domain: /\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|xyz|ru|cn|tk|ml|ga|cf|gq|onion|info|biz|gov|edu|co|uk|de|fr|nl|se|no|fi|dk|pl|hu|ro|me|rs|vn|th|sg|my|ph|id|tw|hk|kr|sa|ae|tr|eg|za|ng|ke|ma)\b/gi,
    };

    // Private / reserved IP ranges to skip
    this.privateRanges = [
      /^10\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./,
      /^127\./, /^0\./, /^255\./, /^169\.254\./, /^224\./,
    ];

    // Known-benign domains — exclude these to reduce noise
    this.benignDomains = new Set([
      'google.com','googleapis.com','gstatic.com','youtube.com','gmail.com',
      'facebook.com','twitter.com','instagram.com','linkedin.com','reddit.com',
      'microsoft.com','windows.com','live.com','outlook.com','office.com',
      'apple.com','icloud.com','itunes.com','amazon.com','amazonaws.com',
      'cloudflare.com','cloudfront.net','fastly.net','github.com',
      'githubusercontent.com','gitlab.com','jquery.com','jsdelivr.net',
      'unpkg.com','w3.org','schema.org','mozilla.org',
    ]);
  }

  // ─── Public API ─────────────────────────────────────────────────────────

  /**
   * Parse a raw feed string into structured IOCs.
   * @param {string} rawText  - Raw feed content
   * @param {string} feedName - Human-readable feed source name
   * @returns {{ iocs, format, feedName, parseTime, count }}
   */
  parseFeed(rawText, feedName = 'Unknown Feed') {
    if (!rawText || typeof rawText !== 'string') {
      return { iocs: [], format: 'unknown', feedName, parseTime: new Date().toISOString(), count: 0 };
    }

    const text = this.defang(rawText.trim());
    const format = this.detectFormat(text);
    let rawIOCs = [];

    try {
      switch (format) {
        case 'stix': rawIOCs = this._parseSTIX(text);  break;
        case 'json': rawIOCs = this._parseJSON(text);  break;
        case 'csv':  rawIOCs = this._parseCSV(text);   break;
        default:     rawIOCs = this._parseTXT(text);
      }
    } catch (err) {
      console.warn(`[TIFeedParser] Fallback to TXT for "${feedName}":`, err.message);
      rawIOCs = this._parseTXT(text);
    }

    // Deduplicate within this feed
    const seen = new Set();
    const deduped = rawIOCs.filter(ioc => {
      const key = `${ioc.type}:${ioc.value}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });

    return { iocs: deduped, format, feedName, parseTime: new Date().toISOString(), count: deduped.length };
  }

  /**
   * Restore defanged indicators to their original form.
   */
  defang(text) {
    return text
      .replace(/hxxps/gi, 'https')
      .replace(/hxxp/gi, 'http')
      .replace(/\[dot\]/gi, '.')
      .replace(/\[d0t\]/gi, '.')
      .replace(/\[\.\]/g, '.')
      .replace(/\(\.\)/g, '.')
      .replace(/\[at\]/gi, '@')
      .replace(/\[@\]/g, '@')
      .replace(/\\\./g, '.');
  }

  /**
   * Detect the format of raw feed text.
   * @returns {'stix'|'json'|'csv'|'txt'}
   */
  detectFormat(text) {
    const t = text.trim();
    if (t.startsWith('{') || t.startsWith('[')) {
      try {
        const p = JSON.parse(t);
        if (p && typeof p === 'object' && p.type === 'bundle' && Array.isArray(p.objects)) return 'stix';
        return 'json';
      } catch { /* not valid JSON */ }
    }
    // CSV: first non-comment line has commas and at least one alphabetic header token
    const lines = t.split('\n').filter(l => { const s = l.trim(); return s && !s.startsWith('#') && !s.startsWith('//'); });
    if (lines.length > 1) {
      const first = lines[0];
      const parts = first.split(',');
      if (parts.length >= 2 && /[a-zA-Z]{3,}/.test(first) && !/^\d{1,3}\.\d{1,3}/.test(first.trim())) {
        return 'csv';
      }
    }
    return 'txt';
  }

  // ─── Format Parsers ─────────────────────────────────────────────────────

  _parseTXT(text) {
    const iocs = [];
    for (const line of text.split('\n')) {
      const t = line.trim();
      if (!t || t.startsWith('#') || t.startsWith('//') || t.startsWith(';')) continue;
      iocs.push(...this.extractFromString(t));
    }
    return iocs;
  }

  _parseCSV(text) {
    const iocs = [];
    const lines = text.split('\n');
    const header = lines[0]?.split(',').map(h => h.trim().toLowerCase().replace(/"/g, '')) || [];

    const valueIdx = header.findIndex(h =>
      ['indicator','value','ioc','observable','ip','domain','url','hash','indicator_value','ioc_value'].includes(h));
    const typeIdx = header.findIndex(h =>
      ['type','ioc_type','indicator_type','category'].includes(h));

    for (let i = 1; i < lines.length; i++) {
      const cols = this._splitCSVLine(lines[i]);
      if (!cols.length) continue;
      if (valueIdx >= 0 && cols[valueIdx]) {
        const hint = typeIdx >= 0 ? cols[typeIdx]?.trim() : null;
        iocs.push(...this.extractFromString(cols[valueIdx].trim(), hint));
      } else {
        iocs.push(...this.extractFromString(cols.join(' ')));
      }
    }
    return iocs;
  }

  _parseJSON(text) {
    const iocs = [];
    const parsed = JSON.parse(text);
    const items = Array.isArray(parsed)
      ? parsed
      : (parsed.indicators || parsed.data || parsed.results || parsed.iocs || parsed.objects || [parsed]);

    for (const item of items) {
      if (typeof item === 'string') {
        iocs.push(...this.extractFromString(item));
      } else if (item && typeof item === 'object') {
        const v = item.indicator || item.value || item.ioc || item.ip || item.domain || item.url || item.hash || item.address || '';
        const t = item.type || item.ioc_type || item.indicator_type || null;
        if (v) {
          iocs.push(...this.extractFromString(String(v), t));
        } else {
          for (const val of Object.values(item)) {
            if (typeof val === 'string' && val.length > 5) {
              const ex = this.extractFromString(val);
              if (ex.length) { iocs.push(...ex); break; }
            }
          }
        }
      }
    }
    return iocs;
  }

  _parseSTIX(text) {
    const iocs = [];
    const bundle = JSON.parse(text);
    for (const obj of bundle.objects || []) {
      if (obj.type === 'indicator' && obj.pattern) {
        const matches = [...obj.pattern.matchAll(/\[(\w[\w-]*):(\w[\w.]*)\s*=\s*'([^']+)'\]/g)];
        for (const [, stixType, , value] of matches) {
          if (stixType === 'ipv4-addr' || stixType === 'ipv6-addr') iocs.push({ type: 'ip', value });
          else if (stixType === 'domain-name') iocs.push({ type: 'domain', value: value.toLowerCase() });
          else if (stixType === 'url') iocs.push({ type: 'url', value });
          else if (stixType === 'file') iocs.push({ type: 'hash', value, hashType: this._detectHashType(value) });
          else if (stixType === 'email-addr') iocs.push({ type: 'email', value: value.toLowerCase() });
        }
      } else if (obj.type === 'observed-data') {
        for (const o of Object.values(obj.objects || {})) {
          if (o.type === 'ipv4-addr') iocs.push({ type: 'ip', value: o.value });
          else if (o.type === 'domain-name') iocs.push({ type: 'domain', value: o.value?.toLowerCase() });
          else if (o.type === 'url') iocs.push({ type: 'url', value: o.value });
        }
      }
    }
    return iocs;
  }

  // ─── Extraction Engine ───────────────────────────────────────────────────

  /**
   * Extract all IOCs from a string using regex patterns.
   * Extraction order prevents false positives:
   * hashes → URLs → emails → IPv4 → domains
   */
  extractFromString(str, hintType = null) {
    if (!str || str.length < 4) return [];
    const iocs = [];
    const seen = new Set();

    const add = (type, value, extra = {}) => {
      if (!seen.has(value)) { seen.add(value); iocs.push({ type, value, ...extra }); }
    };

    // 1. Hashes (longest first to prevent shorter partial matches)
    for (const v of (str.match(this.RE.sha512) || [])) add('hash', v.toUpperCase(), { hashType: 'sha512' });
    for (const v of (str.match(this.RE.sha256) || [])) { if (!seen.has(v.toUpperCase())) add('hash', v.toUpperCase(), { hashType: 'sha256' }); }
    for (const v of (str.match(this.RE.sha1)   || [])) { if (!seen.has(v.toUpperCase())) add('hash', v.toUpperCase(), { hashType: 'sha1' }); }
    for (const v of (str.match(this.RE.md5)    || [])) { if (!seen.has(v.toUpperCase())) add('hash', v.toUpperCase(), { hashType: 'md5' }); }

    // 2. URLs
    for (const v of (str.match(this.RE.url) || [])) add('url', v);

    // 3. Emails
    for (const v of (str.match(this.RE.email) || [])) add('email', v.toLowerCase());

    // 4. IPv4 — skip private ranges
    for (const v of (str.match(this.RE.ipv4) || [])) {
      if (!this._isPrivateIP(v)) add('ip', v);
    }

    // 5. Domains — strip already-captured URLs and emails first
    const stripped = str.replace(this.RE.url, ' ').replace(this.RE.email, ' ');
    this.RE.domain.lastIndex = 0;
    for (const v of (stripped.match(this.RE.domain) || [])) {
      const lower = v.toLowerCase();
      if (!this.benignDomains.has(lower) && !seen.has(lower) && lower.length >= 5) {
        // Reject common file extension false-positives
        if (!/\.(exe|dll|pdf|doc|zip|png|jpg|gif|js|css|txt)$/i.test(lower)) {
          add('domain', lower);
        }
      }
    }

    return iocs;
  }

  // ─── Private Helpers ────────────────────────────────────────────────────

  _isPrivateIP(ip) { return this.privateRanges.some(r => r.test(ip)); }

  _detectHashType(v) {
    const l = v.replace(/[^a-fA-F0-9]/g, '').length;
    if (l === 128) return 'sha512';
    if (l === 64)  return 'sha256';
    if (l === 40)  return 'sha1';
    if (l === 32)  return 'md5';
    return 'unknown';
  }

  _splitCSVLine(line) {
    const result = []; let cur = ''; let inQ = false;
    for (const ch of line) {
      if (ch === '"') { inQ = !inQ; continue; }
      if (ch === ',' && !inQ) { result.push(cur.trim()); cur = ''; continue; }
      cur += ch;
    }
    if (cur) result.push(cur.trim());
    return result;
  }
}
