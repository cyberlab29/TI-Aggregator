/**
 * TI Correlation Engine
 * =============================================================================
 * Merges IOCs across multiple feeds, de-duplicates by value, and computes a
 * Correlation Risk Score (CRS) based on how many independent feeds confirm
 * the same indicator.
 *
 * CRS Bands:
 *   1 feed  → Low      (score 10–25)
 *   2 feeds → Medium   (score 45)
 *   3 feeds → High     (score 72)
 *   4+feeds → Critical (score 85–100)
 * =============================================================================
 */
class TICorrelationEngine {
  constructor() {
    /** @type {Map<string, Object>}  value → NormalizedIOC */
    this.store = new Map();

    /** @type {Map<string, Set<string>>}  feedName → Set of IOC values */
    this.feedRegistry = new Map();
  }

  // ─── Feed Ingestion ──────────────────────────────────────────────────────

  /**
   * Add an array of normalized IOCs from one feed.
   * Merges duplicates and recomputes CRS for any updated entries.
   * @param {Object[]} normalizedIOCs
   * @param {string} feedName
   */
  addFeedIOCs(normalizedIOCs, feedName) {
    if (!this.feedRegistry.has(feedName)) {
      this.feedRegistry.set(feedName, new Set());
    }
    const feedSet = this.feedRegistry.get(feedName);

    for (const ioc of normalizedIOCs) {
      if (!ioc || !ioc.value) continue;
      feedSet.add(ioc.value);

      if (this.store.has(ioc.value)) {
        // Existing IOC — merge sources and recompute
        const existing = this.store.get(ioc.value);
        if (!existing.sources.includes(feedName)) {
          existing.sources.push(feedName);
          existing.frequency = existing.sources.length;
          existing.lastSeen  = ioc.lastSeen;
          const { score, level } = this.computeCorrelationRiskScore(existing.frequency);
          existing.correlationRiskScore = score;
          existing.riskLevel            = level;
        }
      } else {
        // New IOC
        const entry = { ...ioc };
        const { score, level } = this.computeCorrelationRiskScore(1);
        entry.correlationRiskScore = score;
        entry.riskLevel            = level;
        this.store.set(ioc.value, entry);
      }
    }
  }

  // ─── Scoring ─────────────────────────────────────────────────────────────

  /**
   * Compute the Correlation Risk Score from the number of confirming feeds.
   * @param {number} frequency
   * @returns {{ score: number, level: string, label: string }}
   */
  computeCorrelationRiskScore(frequency) {
    if (frequency <= 1) return { score: 15,                              level: 'low',      label: 'Low Risk' };
    if (frequency === 2) return { score: 45,                             level: 'medium',   label: 'Medium Risk' };
    if (frequency === 3) return { score: 72,                             level: 'high',     label: 'High Risk' };
    return              { score: Math.min(100, 85 + (frequency - 4) * 5), level: 'critical', label: 'Critical Risk' };
  }

  // ─── Queries ─────────────────────────────────────────────────────────────

  /**
   * Top N correlated IOCs (appearing in more than one feed).
   */
  getTopCorrelated(n = 30) {
    return [...this.store.values()]
      .filter(ioc => ioc.frequency > 1)
      .sort((a, b) => b.frequency - a.frequency || b.correlationRiskScore - a.correlationRiskScore)
      .slice(0, n);
  }

  /**
   * All IOCs sorted by CRS descending.
   */
  getAllIOCs() {
    return [...this.store.values()]
      .sort((a, b) => b.correlationRiskScore - a.correlationRiskScore);
  }

  /**
   * Aggregate statistics across all IOCs.
   */
  getStats() {
    const iocs = [...this.store.values()];
    const stats = {
      total:     iocs.length,
      byType:    { ip: 0, domain: 0, url: 0, hash: 0, email: 0 },
      byRiskLevel: { critical: 0, high: 0, medium: 0, low: 0 },
      byCategory: {},
      correlated: 0,
      feeds:      this.feedRegistry.size,
      feedNames:  [...this.feedRegistry.keys()],
    };
    for (const ioc of iocs) {
      if (stats.byType[ioc.type]        !== undefined) stats.byType[ioc.type]++;
      if (stats.byRiskLevel[ioc.riskLevel] !== undefined) stats.byRiskLevel[ioc.riskLevel]++;
      stats.byCategory[ioc.category] = (stats.byCategory[ioc.category] || 0) + 1;
      if (ioc.frequency > 1) stats.correlated++;
    }
    return stats;
  }

  /**
   * Cross-feed overlap matrix.
   * Returns { feeds: string[], matrix: { [f1]: { [f2]: overlapCount } } }
   */
  getCrossMatrix() {
    const feeds = [...this.feedRegistry.keys()];
    const matrix = {};
    for (const f1 of feeds) {
      matrix[f1] = {};
      const s1 = this.feedRegistry.get(f1);
      for (const f2 of feeds) {
        if (f1 === f2) { matrix[f1][f2] = s1.size; continue; }
        const s2 = this.feedRegistry.get(f2);
        let overlap = 0;
        for (const val of s1) { if (s2.has(val)) overlap++; }
        matrix[f1][f2] = overlap;
      }
    }
    return { feeds, matrix };
  }

  /**
   * Subnet clusters — groups of IPs sharing the same /24.
   * Only returns subnets with 2+ IPs.
   */
  getSubnetClusters() {
    const subnets = {};
    for (const ioc of this.store.values()) {
      if (ioc.type !== 'ip') continue;
      const parts = ioc.value.split('.');
      if (parts.length !== 4) continue;
      const subnet = `${parts.slice(0, 3).join('.')}.0/24`;
      (subnets[subnet] = subnets[subnet] || []).push(ioc);
    }
    return Object.entries(subnets)
      .filter(([, ips]) => ips.length > 1)
      .sort(([, a], [, b]) => b.length - a.length)
      .map(([subnet, ips]) => ({ subnet, count: ips.length, ips }));
  }

  /**
   * Find IOCs that co-occur with a given IOC (share any source feed).
   */
  getCoOccurring(iocValue, limit = 8) {
    const target = this.store.get(iocValue);
    if (!target) return [];
    const results = [];
    for (const ioc of this.store.values()) {
      if (ioc.value === iocValue) continue;
      if (target.sources.some(s => ioc.sources.includes(s))) results.push(ioc);
    }
    return results.sort((a, b) => b.correlationRiskScore - a.correlationRiskScore).slice(0, limit);
  }

  /**
   * Reset entire store (used when clearing feeds).
   */
  reset() {
    this.store.clear();
    this.feedRegistry.clear();
  }
}
