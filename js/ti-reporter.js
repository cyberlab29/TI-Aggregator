/**
 * TI Reporter
 * =============================================================================
 * Renders Chart.js visualizations and generates the exportable HTML TI Report.
 * All chart instances are tracked to allow clean re-renders.
 * =============================================================================
 */
class TIReporter {
  constructor() {
    /** @type {Object.<string, Chart>} */
    this.charts = {};
    this.CHART_DEFAULTS = {
      tooltip: { backgroundColor: '#1a2540', titleColor: '#e2e8f0', bodyColor: '#94a3b8', borderColor: '#334155', borderWidth: 1, padding: 10 },
      legend:  { labels: { color: '#94a3b8', padding: 16, font: { family: 'Inter', size: 12 } } },
    };
  }

  // ─── Dashboard Charts ────────────────────────────────────────────────────

  /**
   * Render IOC type doughnut + severity bar charts on the Dashboard.
   */
  renderDashboardCharts(stats) {
    this._destroy('chart-ioc-types');
    this._destroy('chart-risk-dist');

    // IOC Type doughnut
    const typesCtx = this._ctx('chart-ioc-types');
    if (typesCtx && stats.total > 0) {
      this.charts['chart-ioc-types'] = new Chart(typesCtx, {
        type: 'doughnut',
        data: {
          labels: ['IP', 'Domain', 'URL', 'Hash', 'Email'],
          datasets: [{
            data: [stats.byType.ip, stats.byType.domain, stats.byType.url, stats.byType.hash, stats.byType.email],
            backgroundColor: ['rgba(59,130,246,0.82)','rgba(6,182,212,0.82)','rgba(249,115,22,0.82)','rgba(168,85,247,0.82)','rgba(234,179,8,0.82)'],
            borderColor: ['#3b82f6','#06b6d4','#f97316','#a855f7','#eab308'],
            borderWidth: 2,
            hoverOffset: 10,
          }],
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          cutout: '72%',
          plugins: {
            legend: { ...this.CHART_DEFAULTS.legend, position: 'bottom' },
            tooltip: this.CHART_DEFAULTS.tooltip,
          },
        },
      });
    }

    // Severity distribution bar
    const riskCtx = this._ctx('chart-risk-dist');
    if (riskCtx && stats.total > 0) {
      this.charts['chart-risk-dist'] = new Chart(riskCtx, {
        type: 'bar',
        data: {
          labels: ['Critical', 'High', 'Medium', 'Low'],
          datasets: [{
            label: 'IOCs',
            data: [stats.byRiskLevel.critical, stats.byRiskLevel.high, stats.byRiskLevel.medium, stats.byRiskLevel.low],
            backgroundColor: ['rgba(239,68,68,0.72)','rgba(249,115,22,0.72)','rgba(234,179,8,0.72)','rgba(34,197,94,0.72)'],
            borderColor: ['#ef4444','#f97316','#eab308','#22c55e'],
            borderWidth: 2, borderRadius: 6,
          }],
        },
        options: {
          responsive: true, maintainAspectRatio: false,
          plugins: { legend: { display: false }, tooltip: this.CHART_DEFAULTS.tooltip },
          scales: {
            x: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#94a3b8', font: { family: 'Inter' } } },
            y: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#94a3b8', font: { family: 'Inter' } }, beginAtZero: true },
          },
        },
      });
    }
  }

  /**
   * Render horizontal bar chart: IOC count per feed.
   */
  renderFeedChart(feedStats) {
    this._destroy('chart-by-feed');
    const ctx = this._ctx('chart-by-feed');
    if (!ctx || !feedStats.length) return;

    this.charts['chart-by-feed'] = new Chart(ctx, {
      type: 'bar',
      data: {
        labels: feedStats.map(f => f.name.length > 20 ? f.name.slice(0, 19) + '…' : f.name),
        datasets: [{
          label: 'IOCs',
          data: feedStats.map(f => f.count),
          backgroundColor: 'rgba(59,130,246,0.6)',
          borderColor: '#3b82f6',
          borderWidth: 2, borderRadius: 6,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false, indexAxis: 'y',
        plugins: { legend: { display: false }, tooltip: this.CHART_DEFAULTS.tooltip },
        scales: {
          x: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#94a3b8' }, beginAtZero: true },
          y: { grid: { display: false }, ticks: { color: '#94a3b8', font: { family: 'JetBrains Mono', size: 11 } } },
        },
      },
    });
  }

  // ─── Correlation Charts ──────────────────────────────────────────────────

  /**
   * Render frequency distribution bar chart for the Correlation panel.
   */
  renderCorrelationChart(allIOCs) {
    this._destroy('chart-correlation');
    const ctx = this._ctx('chart-correlation');
    if (!ctx || !allIOCs.length) return;

    const freq = {};
    for (const ioc of allIOCs) freq[ioc.frequency] = (freq[ioc.frequency] || 0) + 1;
    const maxFreq = Math.max(...Object.keys(freq).map(Number), 1);
    const labels  = Array.from({ length: maxFreq }, (_, i) => `${i + 1} feed${i ? 's' : ''}`);
    const data    = labels.map((_, i) => freq[i + 1] || 0);
    const colors  = data.map((_, i) => {
      const f = i + 1;
      if (f === 1) return 'rgba(34,197,94,0.68)';
      if (f === 2) return 'rgba(234,179,8,0.68)';
      if (f === 3) return 'rgba(249,115,22,0.68)';
      return 'rgba(239,68,68,0.78)';
    });
    const borders = data.map((_, i) => {
      const f = i + 1;
      if (f === 1) return '#22c55e'; if (f === 2) return '#eab308';
      if (f === 3) return '#f97316'; return '#ef4444';
    });

    this.charts['chart-correlation'] = new Chart(ctx, {
      type: 'bar',
      data: {
        labels,
        datasets: [{
          label: 'IOC Count',
          data,
          backgroundColor: colors,
          borderColor: borders,
          borderWidth: 2, borderRadius: 6,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false }, tooltip: this.CHART_DEFAULTS.tooltip },
        scales: {
          x: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#94a3b8' } },
          y: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#94a3b8', stepSize: 1 }, beginAtZero: true },
        },
      },
    });
  }

  // ─── HTML Report ─────────────────────────────────────────────────────────

  /**
   * Generate a standalone printable HTML TI Report.
   */
  generateHTMLReport(store, stats, feedStats) {
    const now      = new Date().toLocaleString();
    const allIOCs  = [...store.values()].sort((a, b) => b.correlationRiskScore - a.correlationRiskScore);
    const topIOCs  = allIOCs.slice(0, 25);

    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>CyberLab TI Report — ${now}</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',Arial,sans-serif;background:#f1f5f9;color:#1e293b;font-size:14px}
.page{max-width:1100px;margin:0 auto;padding:40px 24px}
.hdr{background:linear-gradient(135deg,#0f172a 0%,#1e3a5f 100%);color:#fff;padding:36px 40px;border-radius:14px;margin-bottom:28px}
.hdr h1{font-size:26px;font-weight:700;letter-spacing:-0.3px}
.hdr .sub{opacity:.65;font-size:13px;margin-top:4px}
.meta-row{display:flex;gap:28px;margin-top:22px;flex-wrap:wrap}
.meta-item .label{font-size:10px;text-transform:uppercase;letter-spacing:1px;opacity:.6}
.meta-item .val{font-size:28px;font-weight:700;color:#60a5fa}
section{background:#fff;border-radius:12px;padding:28px;margin-bottom:20px;box-shadow:0 1px 4px rgba(0,0,0,.07)}
section h2{font-size:16px;font-weight:600;color:#0f172a;margin-bottom:18px;padding-bottom:12px;border-bottom:2px solid #f1f5f9}
.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:14px}
.stat-card{background:#f8fafc;border-radius:10px;padding:18px;text-align:center;border:1px solid #e2e8f0}
.stat-card .n{font-size:34px;font-weight:800;color:#1d4ed8}
.stat-card .l{font-size:11px;color:#64748b;text-transform:uppercase;letter-spacing:.5px;margin-top:4px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:#f8fafc;padding:9px 13px;text-align:left;font-weight:600;color:#475569;font-size:11px;text-transform:uppercase;letter-spacing:.4px}
td{padding:9px 13px;border-top:1px solid #f1f5f9}
td.mono{font-family:monospace;font-size:12px;word-break:break-all}
tr:hover td{background:#fafbff}
.b{display:inline-block;padding:2px 9px;border-radius:100px;font-size:11px;font-weight:600}
.b-critical{background:#fef2f2;color:#dc2626}
.b-high{background:#fff7ed;color:#c2410c}
.b-medium{background:#fefce8;color:#a16207}
.b-low{background:#f0fdf4;color:#15803d}
.b-ip{background:#eff6ff;color:#1d4ed8}
.b-domain{background:#ecfeff;color:#0e7490}
.b-url{background:#fff7ed;color:#c2410c}
.b-hash{background:#faf5ff;color:#7c3aed}
.b-email{background:#fefce8;color:#a16207}
.footer{text-align:center;color:#94a3b8;font-size:12px;margin-top:30px;padding-top:20px;border-top:1px solid #e2e8f0}
@media print{body{background:#fff}.page{padding:0}}
</style>
</head>
<body>
<div class="page">
  <div class="hdr">
    <h1>🛡 Threat Intelligence Report</h1>
    <div class="sub">CyberLab TI Aggregator &nbsp;·&nbsp; Non-AI IOC Analysis Platform &nbsp;·&nbsp; For defensive use only</div>
    <div class="meta-row">
      <div class="meta-item"><div class="label">Generated</div><div class="val" style="font-size:16px;margin-top:4px">${now}</div></div>
      <div class="meta-item"><div class="label">Total IOCs</div><div class="val">${stats.total}</div></div>
      <div class="meta-item"><div class="label">Feeds</div><div class="val">${stats.feeds}</div></div>
      <div class="meta-item"><div class="label">Correlated</div><div class="val">${stats.correlated}</div></div>
      <div class="meta-item"><div class="label">Critical</div><div class="val" style="color:#f87171">${stats.byRiskLevel.critical}</div></div>
    </div>
  </div>

  <section>
    <h2>Executive Summary</h2>
    <div class="stat-grid">
      <div class="stat-card"><div class="n">${stats.total}</div><div class="l">Total IOCs</div></div>
      <div class="stat-card"><div class="n">${stats.byType.ip}</div><div class="l">IP Addresses</div></div>
      <div class="stat-card"><div class="n">${stats.byType.domain}</div><div class="l">Domains</div></div>
      <div class="stat-card"><div class="n">${stats.byType.url}</div><div class="l">URLs</div></div>
      <div class="stat-card"><div class="n">${stats.byType.hash}</div><div class="l">File Hashes</div></div>
      <div class="stat-card"><div class="n">${stats.byType.email}</div><div class="l">Emails</div></div>
      <div class="stat-card"><div class="n" style="color:#dc2626">${stats.byRiskLevel.critical}</div><div class="l">Critical</div></div>
      <div class="stat-card"><div class="n" style="color:#c2410c">${stats.byRiskLevel.high}</div><div class="l">High</div></div>
      <div class="stat-card"><div class="n">${stats.correlated}</div><div class="l">Correlated</div></div>
    </div>
  </section>

  <section>
    <h2>Feed Summary</h2>
    <table>
      <thead><tr><th>#</th><th>Feed Name</th><th>Format</th><th>IOC Count</th><th>Parsed At</th></tr></thead>
      <tbody>
        ${feedStats.map((f, i) => `<tr>
          <td>${i + 1}</td>
          <td class="mono">${f.name}</td>
          <td><span class="b" style="background:#f1f5f9;color:#475569">${(f.format || 'txt').toUpperCase()}</span></td>
          <td><strong>${f.count}</strong></td>
          <td>${new Date(f.parsedAt).toLocaleString()}</td>
        </tr>`).join('')}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Top High-Risk IOCs</h2>
    <table>
      <thead><tr><th>IOC Value</th><th>Type</th><th>Risk</th><th>CRS</th><th>Feeds</th><th>Category</th><th>Sources</th></tr></thead>
      <tbody>
        ${topIOCs.map(ioc => `<tr>
          <td class="mono">${ioc.value.length > 60 ? ioc.value.slice(0, 60) + '…' : ioc.value}</td>
          <td><span class="b b-${ioc.type}">${ioc.type.toUpperCase()}</span></td>
          <td><span class="b b-${ioc.riskLevel}">${ioc.riskLevel.toUpperCase()}</span></td>
          <td><strong>${ioc.correlationRiskScore}</strong></td>
          <td>${ioc.frequency}</td>
          <td>${ioc.category}</td>
          <td style="font-size:11px;color:#64748b">${ioc.sources.join(', ')}</td>
        </tr>`).join('')}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Blocklist Deployment Guide</h2>
    <table>
      <thead><tr><th>Blocklist Type</th><th>IOC Count</th><th>Target System</th><th>Recommended Action</th></tr></thead>
      <tbody>
        <tr><td>IP Firewall Blocklist</td><td>${stats.byType.ip}</td><td>Perimeter FW / NGFW / Network ACL</td><td>Deny inbound/outbound to these IPs</td></tr>
        <tr><td>Domain Block List</td><td>${stats.byType.domain}</td><td>DNS Sinkhole / Web Proxy</td><td>Block DNS resolution; log attempts</td></tr>
        <tr><td>URL Blocklist</td><td>${stats.byType.url}</td><td>Web Gateway / Proxy Server</td><td>Block HTTP(S) requests to these URLs</td></tr>
        <tr><td>Hash Blocklist (EDR)</td><td>${stats.byType.hash}</td><td>EDR / AV / App Whitelisting</td><td>Add to deny-list; quarantine on match</td></tr>
      </tbody>
    </table>
  </section>

  <div class="footer">
    <p>Generated by CyberLab TI Aggregator &nbsp;·&nbsp; Non-AI Threat Intelligence Platform<br>
    For educational and authorized defensive use only. All indicators are simulated or from open-source feeds.</p>
  </div>
</div>
</body>
</html>`;
  }

  // ─── Helpers ─────────────────────────────────────────────────────────────

  _ctx(id) {
    return document.getElementById(id)?.getContext('2d') || null;
  }

  _destroy(id) {
    if (this.charts[id]) {
      try { this.charts[id].destroy(); } catch {}
      delete this.charts[id];
    }
  }
}
