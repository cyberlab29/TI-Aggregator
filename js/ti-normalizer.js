/**
 * TI Normalizer
 * =============================================================================
 * Converts raw IOCs into a unified, enriched schema.
 * Applies value normalization, hash type detection, and category inference.
 *
 * URL Normalization:
 *   After parsing a valid URL, common tracking / analytics parameters are
 *   stripped from the query string so that the same phishing page is not stored
 *   as multiple distinct IOCs just because it was distributed via different
 *   marketing channels.  The following parameters are removed:
 *
 *     UTM (Google Analytics / Urchin)
 *       utm_source, utm_medium, utm_campaign, utm_term, utm_content,
 *       utm_id, utm_source_platform, utm_creative_format, utm_marketing_tactic
 *
 *     Social / Ad platform click IDs
 *       fbclid  (Facebook)
 *       gclid   (Google Ads)
 *       msclkid (Microsoft Ads)
 *       dclid   (Google Display)
 *       twclid  (Twitter/X)
 *       li_fat_id (LinkedIn)
 *       ttclid  (TikTok)
 *       ScCid   (Snapchat)
 *       igshid  (Instagram)
 *       yclid   (Yandex)
 *
 *   All other query parameters are preserved.
 * =============================================================================
 *
 * Unified IOC Schema:
 * {
 *   id                  : 'ioc_<uid>'
 *   type                : 'ip' | 'domain' | 'url' | 'hash' | 'email'
 *   value               : string  (normalized)
 *   hashType            : 'md5' | 'sha1' | 'sha256' | 'sha512' | null
 *   sources             : string[]
 *   firstSeen           : ISO timestamp
 *   lastSeen            : ISO timestamp
 *   category            : 'c2' | 'phishing' | 'malware' | 'spam' | 'scanner' | 'mixed' | 'unknown'
 *   correlationRiskScore: number (0–100)
 *   riskLevel           : 'low' | 'medium' | 'high' | 'critical'
 *   frequency           : number
 *   tags                : string[]
 * }
 */
class TINormalizer {
  constructor() {
    // Category inference rules — evaluated in order, first match wins
    this.categoryRules = [
      [/feodo|emotet|trickbot|dridex|qakbot|bazarload|ursnif|icedid/i, 'c2'],
      [/botnet|c2|command.*control|cnc|beacon|cobalt.?strike|brute.?ratel/i, 'c2'],
      [/phish|credential|spoof|spear|secure.*login|login.*secure|account.*verif|verif.*account/i, 'phishing'],
      [/malware|ransomware|trojan|virus|worm|rootkit|backdoor|\brat\b|keylog|stealer|loader/i, 'malware'],
      [/bazaar|hash|malwarebazaar/i, 'malware'],
      [/spam|bulk.*mail|mailer/i, 'spam'],
      [/scan|probe|shodan|masscan|crawler|recon/i, 'scanner'],
      [/cert|advisory|alert|cisa|mitre|national/i, 'mixed'],
      [/osint|open.*source|mixed/i, 'mixed'],
    ];
  }

  /**
   * Tracking / analytics query parameters that are stripped from URLs during
   * normalization.  These never form part of the actual resource identity —
   * they are added by ad/analytics platforms and would cause the same malicious
   * page to be stored as multiple distinct IOCs.
   *
   * The set is intentionally lower-cased; matching is case-insensitive.
   */
  static get TRACKING_PARAMS() {
    return new Set([
      // UTM (Google Analytics / Urchin Tracking Module)
      'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
      'utm_id', 'utm_source_platform', 'utm_creative_format', 'utm_marketing_tactic',
      // Click IDs — social & ad platforms
      'fbclid',    // Facebook
      'gclid',     // Google Ads
      'msclkid',   // Microsoft Advertising
      'dclid',     // Google Display & Video 360
      'twclid',    // Twitter / X
      'li_fat_id', // LinkedIn
      'ttclid',    // TikTok
      'sccid',     // Snapchat
      'igshid',    // Instagram
      'yclid',     // Yandex Direct
    ]);
  }

  /**
   * Normalize a raw IOC into the unified schema.
   * @param {{ type, value, hashType? }} rawIOC
   * @param {string} feedName
   * @param {string} [timestamp]
   * @returns {Object|null}  Normalized IOC or null if invalid
   */
  normalize(rawIOC, feedName, timestamp = new Date().toISOString()) {
    const { type, value, hashType } = rawIOC;
    const normalizedValue = this._normalizeValue(type, value);
    if (!normalizedValue) return null;

    const detectedHashType = hashType || this._detectHashType(normalizedValue, type);

    return {
      id:                   `ioc_${this._uid()}`,
      type,
      value:                normalizedValue,
      hashType:             detectedHashType,
      sources:              [feedName],
      firstSeen:            timestamp,
      lastSeen:             timestamp,
      category:             this._inferCategory(feedName, normalizedValue),
      correlationRiskScore: 0,
      riskLevel:            'low',
      frequency:            1,
      tags:                 [],
    };
  }

  // ─── Value Normalization ─────────────────────────────────────────────────

  _normalizeValue(type, value) {
    if (!value || typeof value !== 'string') return null;
    switch (type) {
      case 'ip':     return this._normalizeIP(value);
      case 'domain': return value.toLowerCase().trim().replace(/\.$/, '').replace(/^www\./, '');
      case 'url':    return this._normalizeURL(value);
      case 'hash':   return value.toUpperCase().replace(/[^A-F0-9]/g, '') || null;
      case 'email':  return value.toLowerCase().trim();
      default:       return value.trim();
    }
  }

  _normalizeIP(ip) {
    const trimmed = ip.trim();
    const parts = trimmed.split('.');
    if (parts.length !== 4) return trimmed;
    // Remove leading zeros from each octet
    const normalized = parts.map(p => {
      const n = parseInt(p, 10);
      return isNaN(n) ? p : String(n);
    });
    return normalized.join('.');
  }

  _normalizeURL(url) {
    try {
      const u = new URL(url.trim());

      // ── Strip tracking / analytics query parameters ───────────────────────
      // Collect the keys to delete first (avoid mutating while iterating)
      const tracking = TINormalizer.TRACKING_PARAMS;
      const toDelete = [];
      for (const key of u.searchParams.keys()) {
        if (tracking.has(key.toLowerCase())) toDelete.push(key);
      }
      toDelete.forEach(k => u.searchParams.delete(k));

      // Rebuild the URL: lowercase scheme + host, original path, cleaned query
      // Strip trailing slash from path (but keep it for root "/")
      const path     = u.pathname.length > 1 ? u.pathname.replace(/\/+$/, '') : u.pathname;
      const query    = u.searchParams.toString() ? `?${u.searchParams.toString()}` : '';
      const fragment = u.hash || '';

      return `${u.protocol}//${u.host}${path}${query}${fragment}` || url.trim();
    } catch {
      return url.trim();
    }
  }

  // ─── Hash Type Detection ─────────────────────────────────────────────────

  _detectHashType(value, type) {
    if (type !== 'hash') return null;
    const clean = value.replace(/[^A-F0-9]/gi, '');
    if (clean.length === 128) return 'sha512';
    if (clean.length === 64)  return 'sha256';
    if (clean.length === 40)  return 'sha1';
    if (clean.length === 32)  return 'md5';
    return 'unknown';
  }

  // ─── Category Inference ──────────────────────────────────────────────────

  _inferCategory(feedName, value) {
    const combined = `${feedName} ${value}`.toLowerCase();
    for (const [pattern, category] of this.categoryRules) {
      if (pattern.test(combined)) return category;
    }
    return 'unknown';
  }

  // ─── ID Generation ───────────────────────────────────────────────────────

  _uid() {
    return Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
  }
}
