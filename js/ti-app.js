/**
 * TI Aggregator — Main Application Controller
 * =============================================================================
 * Orchestrates all engine modules, manages global UI state, routes between
 * panels, and handles all user interactions.
 *
 * Demo feeds are built-in and intentionally overlap to showcase the
 * correlation engine (15 IOCs appear across 2–3 feeds).
 * =============================================================================
 */
(function () {
  'use strict';

  // ─── Module Instances ────────────────────────────────────────────────────

  const parser     = new TIFeedParser();
  const normalizer = new TINormalizer();
  const correlator = new TICorrelationEngine();
  const blGen      = new TIBlocklist();
  const reporter   = new TIReporter();

  // ─── Global UI State ─────────────────────────────────────────────────────

  const state = {
    feeds:         [],            // { name, count, format, parsedAt }
    currentPanel:  'dashboard',
    selectedIOC:   null,
    filters:       { type: 'all', risk: 'all', query: '' },
    explorerPage:  1,
    pageSize:      25,
    sortBy:        'correlationRiskScore',
    activityLog:   [],            // { msg, type, time }
  };

  // ─── Demo Feed Data ──────────────────────────────────────────────────────
  // 5 feeds with 15 intentionally overlapping IOCs for correlation demo

  const DEMO_FEEDS = [
    {
      name: 'Feodo-Tracker-Sim',
      text: `# Feodo Tracker C2 IP Blocklist — Simulated
# Source  : feodotracker.abuse.ch (offline simulation — CORS-limited)
# Category: Botnet Command & Control
185.220.101.1
45.146.164.110
194.165.16.5
176.113.115.194
91.92.109.168
104.244.74.85
194.61.24.117
45.66.248.135
185.56.80.65
91.108.4.21
81.0.236.93
45.155.205.225
103.77.236.241
37.0.14.207
178.73.215.166
185.125.204.174
62.210.178.165
91.219.236.47
193.106.191.19
45.141.86.93`
    },
    {
      name: 'PhishTank-Sim',
      text: `# PhishTank Phishing Feed — Simulated
# Source  : phishtank.org (offline simulation — CORS-limited)
# Category: Phishing / Credential Theft
http://secure-paypal-login.xyz/verify/account
https://account-google-security.tk/checkpoint/login
http://amazon-order-alert.ml/update/payment
https://microsoft365-portal.ga/signin/auth
http://banking-alert-chase.cf/secure/verify
https://appleid-icloud-verify.xyz/confirm
http://netflix-account-suspended.ml/reactivate
login.fb-security-check.xyz
paypal-secure-update.tk
appleid-verification.ga
netflix-billing-update.ml
bankofamerica-security-alert.cf
accounts-google-verify.xyz
signin-microsoft-live.tk
45.146.164.110
194.165.16.5`
    },
    {
      name: 'MalwareBazaar-Sim',
      text: `# MalwareBazaar File Hash Feed — Simulated
# Source  : bazaar.abuse.ch (offline simulation — CORS-limited)
# Category: Malware File Hashes (MD5, SHA1, SHA256)
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
aec070645fe53ee3b3763059376134f58aa1e3f5c2d6c33b5cd1e7c0e53a4a5
5f4dcc3b5aa765d61d8327deb882cf99
8743b52063cd84097a65d1633f5c74f5
a87ff679a2f3e71d9181a67b7542122c
3858f62230ac3c915f300c664312c11f
eccbc87e4b5ce2fe28308fd9f2a7baf3
c4ca4238a0b923820dcc509a6f75849b
1679091c5a880faf6fb5e6087eb1b2dc
d3d9446802a44259755d38e6d163e820
d41d8cd98f00b204e9800998ecf8427e
6512bd43d9caa6e02c990b0a82652dfa
c9f0f895fb98ab9159f51fd0297e236d
45c48cce2e2d7fbdea1afc51c7c6ad26
da4b9237bacccdf19c0760cab7aec4a8359010b0
f1d2d2f924e986ac86fdf7b36c94bcdf32beec15
0ade7c2cf97f75d009975f4d720d1fa6c19f4897
e358efa489f58062f10dd7316b65649e013bd2cf`
    },
    {
      name: 'OSINT-Mixed-Sim',
      text: `# OSINT Mixed IOC Feed — Simulated
# Source  : Open-source intelligence aggregation (offline simulation)
# Category: Mixed — IPs, Domains, Hashes, Emails
91.92.109.168
104.244.74.85
62.210.178.165
185.220.101.45
malware-c2.ru
exploit-kit.xyz
hxxp://c2-server-001.onion/beacon
admin@malicious-campaign.ru
phisher@spoof-domain.cn
spammer@bulk-mail.info
admin@phishing-bait.net
aec070645fe53ee3b3763059376134f58aa1e3f5c2d6c33b5cd1e7c0e53a4a5
5f4dcc3b5aa765d61d8327deb882cf99
91.219.236.47`
    },
    {
      name: 'CERT-Alert-Sim',
      text: `# National CERT Advisory IOC Feed — Simulated
# Priority: HIGH — Multiple corroborated intelligence sources
# Category: APT Campaign Infrastructure
185.220.101.1
91.92.109.168
45.146.164.110
194.165.16.5
62.210.178.165
login.fb-security-check.xyz
paypal-secure-update.tk
malware-c2.ru
admin@malicious-campaign.ru
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
aec070645fe53ee3b3763059376134f58aa1e3f5c2d6c33b5cd1e7c0e53a4a5`
    },
  ];

  // Map known public TI feed URLs → simulated local data (CORS workaround)
  const URL_FEED_MAP = [
    [/(feodo|abuse\.ch)/i,                    0],
    [/(phish|phishtank)/i,                    1],
    [/(malware|bazaar|bazaar\.abuse)/i,       2],
    [/(osint|otx|alienvault|threatfox)/i,     3],
    [/(cert|advisory|cisa|mitre)/i,           4],
  ];

  // ─── Initialization ──────────────────────────────────────────────────────

  document.addEventListener('DOMContentLoaded', () => {
    initNav();
    initFeedLoader();
    initExplorer();
    initBlocklistPanel();
    initReportPanel();
    initDetailPanel();
    initSidebar();
    animateClock();
    updateDashboard();   // Show empty state on load
    showPanel('dashboard');
  });

  // ─── Navigation ──────────────────────────────────────────────────────────

  function initNav() {
    document.querySelectorAll('.nav-btn').forEach(btn => {
      btn.addEventListener('click', () => showPanel(btn.dataset.panel));
    });
  }

  function showPanel(panelId) {
    state.currentPanel = panelId;
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.panel === panelId));
    document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === `panel-${panelId}`));
    document.getElementById('topbar-title').textContent = {
      dashboard:   'Dashboard',
      feeds:       'Feed Loader',
      explorer:    'IOC Explorer',
      correlation: 'Correlation Engine',
      blocklist:   'Blocklist Generator',
      report:      'TI Report',
    }[panelId] || panelId;

    if (panelId === 'dashboard')   updateDashboard();
    if (panelId === 'explorer')    renderExplorerTable();
    if (panelId === 'correlation') updateCorrelation();
    if (panelId === 'blocklist')   updateBlocklistCounts();
    if (panelId === 'report')      updateReport();
  }

  // ─── Sidebar ─────────────────────────────────────────────────────────────

  function initSidebar() {
    const toggle = document.getElementById('sidebar-toggle');
    if (toggle) toggle.addEventListener('click', () => document.getElementById('sidebar').classList.toggle('collapsed'));
  }

  function updateSidebarStats() {
    const s = correlator.getStats();
    const el = document.getElementById('sidebar-stats');
    if (el) el.textContent = `${s.total} IOCs · ${s.feeds} Feeds`;
  }

  // ─── Feed Loader ─────────────────────────────────────────────────────────

  function initFeedLoader() {
    document.getElementById('btn-load-demo')?.addEventListener('click', loadDemoData);
    document.getElementById('btn-load-text')?.addEventListener('click', loadTextFeed);
    document.getElementById('feed-file-input')?.addEventListener('change', handleFileUpload);
    document.getElementById('btn-load-url')?.addEventListener('click', handleURLLoad);
    document.getElementById('btn-clear-feeds')?.addEventListener('click', () => clearAllFeeds(true));

    document.querySelectorAll('[data-feed-tab]').forEach(tab => {
      tab.addEventListener('click', () => {
        document.querySelectorAll('[data-feed-tab]').forEach(t => t.classList.remove('active'));
        document.querySelectorAll('[data-feed-content]').forEach(c => c.classList.remove('active'));
        tab.classList.add('active');
        document.querySelector(`[data-feed-content="${tab.dataset.feedTab}"]`)?.classList.add('active');
      });
    });
  }

  async function loadDemoData() {
    clearAllFeeds(false);
    const btn = document.getElementById('btn-load-demo');
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span> Loading feeds…'; }

    for (let i = 0; i < DEMO_FEEDS.length; i++) {
      await delay(150 + i * 80); // stagger for visual effect
      processFeed(DEMO_FEEDS[i].text, DEMO_FEEDS[i].name);
    }

    if (btn) {
      btn.disabled = false;
      btn.innerHTML = '✓ Demo Data Loaded';
      setTimeout(() => { btn.innerHTML = '⚡ Load Demo Data'; }, 3000);
    }

    const stats = correlator.getStats();
    showToast(`${DEMO_FEEDS.length} feeds loaded — ${stats.total} unique IOCs · ${stats.correlated} correlated`, 'success');
    updateDashboard();
    renderFeedList();
  }

  function loadTextFeed() {
    const nameEl = document.getElementById('feed-name-input');
    const textEl = document.getElementById('feed-text-input');
    const name   = nameEl?.value.trim() || `Manual-Feed-${state.feeds.length + 1}`;
    const text   = textEl?.value.trim();
    if (!text) { showToast('Paste feed data first', 'warning'); return; }
    processFeed(text, name);
    if (nameEl) nameEl.value = '';
    if (textEl) textEl.value = '';
    showPanel('dashboard');
  }

  function handleFileUpload(e) {
    const file = e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = evt => {
      const name = file.name.replace(/\.[^.]+$/, '').slice(0, 50);
      processFeed(evt.target.result, name);
      showToast(`"${file.name}" loaded`, 'success');
      showPanel('dashboard');
    };
    reader.readAsText(file);
    e.target.value = '';
  }

  function handleURLLoad() {
    const urlInput = document.getElementById('feed-url-input');
    const url = urlInput?.value.trim();
    if (!url) { showToast('Enter a feed URL', 'warning'); return; }

    showToast('⚠ CORS-limited: mapping to simulated feed data…', 'info');
    setTimeout(() => {
      const { feedIdx } = mapURLToFeed(url);
      const demo = DEMO_FEEDS[feedIdx];
      processFeed(demo.text, `${demo.name}-URL`);
      if (urlInput) urlInput.value = '';
      showPanel('dashboard');
    }, 900);
  }

  function mapURLToFeed(url) {
    for (const [pattern, idx] of URL_FEED_MAP) {
      if (pattern.test(url)) return { feedIdx: idx };
    }
    return { feedIdx: 4 }; // default to CERT feed
  }

  function processFeed(text, name) {
    const parseResult = parser.parseFeed(text, name);
    const ts = parseResult.parseTime;
    const normalized = parseResult.iocs.map(r => normalizer.normalize(r, name, ts)).filter(Boolean);
    correlator.addFeedIOCs(normalized, name);
    state.feeds.push({ name, count: parseResult.count, format: parseResult.format, parsedAt: ts });
    renderFeedList();
    updateSidebarStats();
    logActivity(`Feed <strong>${esc(name)}</strong> loaded — ${parseResult.count} raw IOCs parsed (${parseResult.format.toUpperCase()})`, 'success');
    const s = correlator.getStats();
    if (s.correlated > 0) {
      logActivity(`Correlation engine: <strong>${s.correlated}</strong> IOCs confirmed across multiple feeds`, s.byRiskLevel.critical > 0 ? 'warning' : 'info');
    }
    updatePipeline();
  }

  function clearAllFeeds(showMsg = true) {
    correlator.reset();
    state.feeds = [];
    state.selectedIOC = null;
    state.activityLog = [];
    renderFeedList();
    updateSidebarStats();
    updateDashboard();
    renderActivityLog();
    updatePipeline();
    if (showMsg) showToast('All feeds cleared', 'info');
  }

  function renderFeedList() {
    const container = document.getElementById('feed-list');
    if (!container) return;
    if (!state.feeds.length) {
      container.innerHTML = `<div class="feed-empty">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M9 13h6M9 17h6M7 3H5a2 2 0 00-2 2v16a2 2 0 002 2h14a2 2 0 002-2V5a2 2 0 00-2-2h-2M7 3a2 2 0 012-2h6a2 2 0 012 2M7 3a2 2 0 000 4h10a2 2 0 000-4"/></svg>
        <span>No feeds loaded. Click <strong>Load Demo Data</strong> or paste a feed above.</span>
      </div>`;
      return;
    }
    container.innerHTML = state.feeds.map((f, i) => `
      <div class="feed-item" style="animation-delay:${i * 40}ms">
        <div class="feed-seq">${i + 1}</div>
        <div class="feed-info">
          <div class="feed-name">${esc(f.name)}</div>
          <div class="feed-meta">
            <span class="fmt-badge">${f.format.toUpperCase()}</span>
            <span>${f.count} IOCs</span>
            <span>${new Date(f.parsedAt).toLocaleTimeString()}</span>
          </div>
        </div>
        <button class="feed-remove" onclick="TIApp.removeFeed(${i})" title="Remove feed">✕</button>
      </div>`).join('');
  }

  // ─── Dashboard ────────────────────────────────────────────────────────────

  function updateDashboard() {
    const s = correlator.getStats();
    animateCounter('stat-total',     s.total);
    animateCounter('stat-ip',        s.byType.ip);
    animateCounter('stat-domain',    s.byType.domain);
    animateCounter('stat-url',       s.byType.url);
    animateCounter('stat-hash',      s.byType.hash);
    animateCounter('stat-email',     s.byType.email);
    animateCounter('stat-correlated',s.correlated);
    animateCounter('stat-feeds',     s.feeds);
    updateTopbar(s);
    updateSeverityBar(s);
    reporter.renderDashboardCharts(s);
    reporter.renderFeedChart(state.feeds.map(f => ({ name: f.name, count: f.count })));
    renderTopCorrTable();
    renderTopIOCsTable();
    renderActivityLog();
    updateSidebarStats();
    updatePipeline();
    updateEmptyStateHero();
  }

  // Show/hide the empty-state hero based on whether data is loaded
  function updateEmptyStateHero() {
    const hero = document.getElementById('empty-state-hero');
    if (!hero) return;
    const hasData = correlator.store.size > 0;
    hero.classList.toggle('hidden', hasData);
  }

  // Render the Top Correlated Indicators table (IOCs in 2+ feeds, sorted by CRS)
  function renderTopCorrTable() {
    const tbody = document.getElementById('top-corr-tbody');
    const badge = document.getElementById('top-corr-badge');
    if (!tbody) return;

    const correlated = [...correlator.store.values()]
      .filter(ioc => ioc.frequency >= 2)
      .sort((a, b) => b.correlationRiskScore - a.correlationRiskScore)
      .slice(0, 12);

    if (badge) badge.textContent = `${correlated.length} correlated`;

    if (!correlated.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">Load demo data to see correlated threat indicators here — <strong>⚡ Load Demo Data</strong></td></tr>';
      return;
    }

    tbody.innerHTML = correlated.map(ioc => {
      const srcList = ioc.sources.slice(0, 2).map(s => `<span class="src-tag">${esc(s)}</span>`).join(' ');
      const moreCount = ioc.sources.length > 2 ? `<span class="src-tag" style="color:var(--tx-muted)">+${ioc.sources.length - 2}</span>` : '';
      return `
      <tr class="ioc-row" onclick="TIApp.openDetail('${esc(ioc.value)}')">
        <td><span class="mono-val">${esc(ioc.value.length > 42 ? ioc.value.slice(0,42)+'…' : ioc.value)}</span></td>
        <td><span class="type-badge type-${ioc.type}">${ioc.type.toUpperCase()}</span></td>
        <td class="centered"><span class="freq-pill">${ioc.frequency}×</span></td>
        <td class="centered"><span class="crs-num crs-${ioc.riskLevel}">${ioc.correlationRiskScore}</span></td>
        <td><span class="risk-badge risk-${ioc.riskLevel}">${ioc.riskLevel.toUpperCase()}</span></td>
        <td style="font-size:11.5px;color:var(--tx-muted)">${esc(ioc.category || '—')}</td>
        <td style="display:flex;gap:4px;flex-wrap:wrap;padding:8px 0">${srcList}${moreCount}</td>
      </tr>`;
    }).join('');
  }

  // Animated counter — counts from current value to target
  function animateCounter(id, target) {
    const el = document.getElementById(id);
    if (!el) return;
    const current = parseInt(el.textContent, 10) || 0;
    if (current === target) return;
    const diff     = target - current;
    const steps    = Math.min(Math.abs(diff), 28);
    const stepSize = diff / steps;
    let step = 0;
    const tick = () => {
      step++;
      const val = step >= steps ? target : Math.round(current + stepSize * step);
      el.textContent = val;
      if (step < steps) requestAnimationFrame(tick);
      else {
        el.classList.remove('stat-animate');
        void el.offsetWidth; // reflow
        el.classList.add('stat-animate');
      }
    };
    requestAnimationFrame(tick);
  }

  // Pipeline status updater
  function updatePipeline() {
    const s      = correlator.getStats();
    const hasData = s.total > 0;
    const pairs = [
      ['pipe-feeds',      state.feeds.length],
      ['pipe-parsed',     state.feeds.reduce((a, f) => a + f.count, 0)],
      ['pipe-normalized', s.total],
      ['pipe-correlated', s.correlated],
      ['pipe-blocklists', s.byType.ip + s.byType.domain + s.byType.url + s.byType.hash],
      ['pipe-report-ready', hasData ? '✓' : '—'],
    ];
    pairs.forEach(([id, val]) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = val;
      el.classList.toggle('has-data', val > 0 || val === '✓');
    });
    // Activate pipe steps
    const stepIds = ['pipe-step-load','pipe-step-parse','pipe-step-normalize','pipe-step-correlate','pipe-step-blocklist','pipe-step-report'];
    const lineIds = ['pipe-line-1','pipe-line-2','pipe-line-3','pipe-line-4','pipe-line-5'];
    const thresholds = [state.feeds.length > 0, s.total > 0, s.total > 0, s.correlated > 0, hasData, hasData];
    stepIds.forEach((id, i) => document.getElementById(id)?.classList.toggle('pipe-active', !!thresholds[i]));
    lineIds.forEach((id, i) => document.getElementById(id)?.classList.toggle('active', !!thresholds[i]));
  }

  function updateTopbar(s) {
    const el = document.getElementById('topbar-stats');
    if (!el) return;
    const crit = s.byRiskLevel.critical;
    el.innerHTML = `<span>${s.total} IOCs</span><span class="sep">·</span><span>${s.feeds} Feeds</span><span class="sep">·</span><span>${s.correlated} Correlated</span>${crit ? `<span class="sep">·</span><span class="topbar-alert">${crit} Critical</span>` : ''}`;
  }

  function updateSeverityBar(s) {
    const el = document.getElementById('severity-bar');
    if (!el) return;
    const t = s.total || 1;
    el.innerHTML = ['critical','high','medium','low'].map(l =>
      `<div class="sev-seg sev-${l}" style="width:${(s.byRiskLevel[l]/t*100).toFixed(1)}%" title="${l.toUpperCase()}: ${s.byRiskLevel[l]}"></div>`
    ).join('');
  }

  function renderTopIOCsTable() {
    const tbody = document.getElementById('top-iocs-tbody');
    if (!tbody) return;
    const top = [...correlator.store.values()]
      .sort((a, b) => b.correlationRiskScore - a.correlationRiskScore)
      .slice(0, 10);
    if (!top.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No IOCs loaded — click <strong>Load Demo Data</strong> to begin</td></tr>';
      return;
    }
    tbody.innerHTML = top.map(ioc => `
      <tr class="ioc-row" onclick="TIApp.openDetail('${esc(ioc.value)}')">
        <td><span class="mono-val">${esc(ioc.value.length > 44 ? ioc.value.slice(0,44)+'…' : ioc.value)}</span></td>
        <td><span class="type-badge type-${ioc.type}">${ioc.type.toUpperCase()}</span></td>
        <td><span class="risk-badge risk-${ioc.riskLevel}">${ioc.riskLevel.toUpperCase()}</span></td>
        <td class="centered"><span class="freq-pill">${ioc.frequency}×</span></td>
        <td class="centered"><span class="crs-num crs-${ioc.riskLevel}">${ioc.correlationRiskScore}</span></td>
      </tr>`).join('');
  }

  // ─── Activity Log ─────────────────────────────────────────────────────────

  function logActivity(msg, type = 'info') {
    const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
    state.activityLog.unshift({ msg, type, time });
    if (state.activityLog.length > 40) state.activityLog.pop();
    renderActivityLog();
  }

  function renderActivityLog() {
    const el = document.getElementById('activity-log');
    if (!el) return;
    if (!state.activityLog.length) {
      el.innerHTML = '<div class="activity-empty">No activity yet — load a feed to begin</div>';
      return;
    }
    el.innerHTML = state.activityLog.map(e => `
      <div class="activity-entry">
        <div class="activity-dot ${e.type}"></div>
        <div class="activity-text">${e.msg}</div>
        <div class="activity-time">${e.time}</div>
      </div>`).join('');
  }

  // ─── IOC Explorer ─────────────────────────────────────────────────────────

  function initExplorer() {
    document.getElementById('explorer-search')?.addEventListener('input', e => {
      state.filters.query = e.target.value;
      state.explorerPage = 1;
      renderExplorerTable();
    });
    document.getElementById('explorer-type')?.addEventListener('change', e => {
      state.filters.type = e.target.value;
      state.explorerPage = 1;
      renderExplorerTable();
    });
    document.getElementById('explorer-risk')?.addEventListener('change', e => {
      state.filters.risk = e.target.value;
      state.explorerPage = 1;
      renderExplorerTable();
    });
    document.getElementById('explorer-prev')?.addEventListener('click', () => {
      if (state.explorerPage > 1) { state.explorerPage--; renderExplorerTable(); }
    });
    document.getElementById('explorer-next')?.addEventListener('click', () => {
      const max = Math.ceil(getFilteredIOCs().length / state.pageSize);
      if (state.explorerPage < max) { state.explorerPage++; renderExplorerTable(); }
    });
  }

  function getFilteredIOCs() {
    let iocs = [...correlator.store.values()];
    const { type, risk, query } = state.filters;
    if (type !== 'all') iocs = iocs.filter(i => i.type === type);
    if (risk !== 'all') iocs = iocs.filter(i => i.riskLevel === risk);
    if (query) {
      const q = query.toLowerCase();
      iocs = iocs.filter(i =>
        i.value.toLowerCase().includes(q) ||
        i.category.includes(q) ||
        i.sources.some(s => s.toLowerCase().includes(q)));
    }
    return iocs.sort((a, b) => b.correlationRiskScore - a.correlationRiskScore);
  }

  function renderExplorerTable() {
    const filtered = getFilteredIOCs();
    const start    = (state.explorerPage - 1) * state.pageSize;
    const page     = filtered.slice(start, start + state.pageSize);
    const maxPage  = Math.max(1, Math.ceil(filtered.length / state.pageSize));

    setEl('explorer-count',    `${filtered.length} IOC${filtered.length !== 1 ? 's' : ''}`);
    setEl('explorer-page-info', `Page ${state.explorerPage} of ${maxPage}`);

    const tbody = document.getElementById('explorer-tbody');
    if (!tbody) return;
    if (!page.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No IOCs match the current filters</td></tr>';
      return;
    }
    tbody.innerHTML = page.map(ioc => `
      <tr class="ioc-row" onclick="TIApp.openDetail('${esc(ioc.value)}')">
        <td><span class="mono-val">${esc(ioc.value.length > 52 ? ioc.value.slice(0,52)+'…' : ioc.value)}</span></td>
        <td><span class="type-badge type-${ioc.type}">${ioc.type.toUpperCase()}${ioc.hashType ? ' · ' + ioc.hashType.toUpperCase() : ''}</span></td>
        <td><span class="risk-badge risk-${ioc.riskLevel}">${ioc.riskLevel.toUpperCase()}</span></td>
        <td class="centered"><span class="crs-num crs-${ioc.riskLevel}">${ioc.correlationRiskScore}</span></td>
        <td class="centered"><span class="freq-pill">${ioc.frequency}×</span></td>
        <td>${esc(ioc.category)}</td>
        <td>${ioc.sources.map(s => `<span class="src-tag">${esc(s)}</span>`).join('')}</td>
      </tr>`).join('');
  }

  // ─── Correlation Engine Panel ─────────────────────────────────────────────

  function updateCorrelation() {
    const correlated = [...correlator.store.values()].filter(i => i.frequency > 1)
      .sort((a, b) => b.frequency - a.frequency || b.correlationRiskScore - a.correlationRiskScore);

    setEl('corr-count',    correlated.length);
    setEl('corr-critical', correlated.filter(i => i.riskLevel === 'critical').length);

    renderCorrelatedTable(correlated);
    reporter.renderCorrelationChart([...correlator.store.values()]);
    renderCrossMatrix();
    renderSubnetClusters();
  }

  function renderCorrelatedTable(correlated) {
    const tbody = document.getElementById('corr-tbody');
    if (!tbody) return;
    if (!correlated.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Load 2+ feeds to see cross-feed correlation results</td></tr>';
      return;
    }
    tbody.innerHTML = correlated.map(ioc => `
      <tr class="ioc-row" onclick="TIApp.openDetail('${esc(ioc.value)}')">
        <td><span class="mono-val">${esc(ioc.value.length > 50 ? ioc.value.slice(0,50)+'…' : ioc.value)}</span></td>
        <td><span class="type-badge type-${ioc.type}">${ioc.type.toUpperCase()}</span></td>
        <td>
          <div class="crs-meter-wrap">
            <div class="crs-meter"><div class="crs-fill crs-fill-${ioc.riskLevel}" style="width:${ioc.correlationRiskScore}%"></div></div>
            <span class="crs-num crs-${ioc.riskLevel}">${ioc.correlationRiskScore}</span>
          </div>
        </td>
        <td class="centered"><span class="freq-pill freq-${ioc.riskLevel}">${ioc.frequency}×</span></td>
        <td>${ioc.sources.map(s => `<span class="src-tag">${esc(s)}</span>`).join('')}</td>
        <td><span class="risk-badge risk-${ioc.riskLevel}">${ioc.riskLevel.toUpperCase()}</span></td>
      </tr>`).join('');
  }

  function renderCrossMatrix() {
    const el = document.getElementById('cross-matrix');
    if (!el) return;
    const { feeds, matrix } = correlator.getCrossMatrix();
    if (!feeds.length) { el.innerHTML = '<div class="empty-state-sm">Load feeds to see cross-feed overlap</div>'; return; }

    const short = f => f.length > 14 ? f.slice(0, 13) + '…' : f;
    let html = '<table class="matrix-tbl"><thead><tr><th></th>';
    feeds.forEach(f => { html += `<th class="mth">${esc(short(f))}</th>`; });
    html += '</tr></thead><tbody>';
    feeds.forEach(f1 => {
      html += `<tr><td class="mrh">${esc(short(f1))}</td>`;
      feeds.forEach(f2 => {
        const val     = matrix[f1][f2];
        const isDiag  = f1 === f2;
        const intensity = isDiag ? 0 : Math.min(1, val / 8);
        const bg = isDiag
          ? 'rgba(59,130,246,0.12)'
          : val > 0 ? `rgba(239,68,68,${(0.15 + intensity * 0.65).toFixed(2)})` : 'rgba(255,255,255,0.02)';
        html += `<td class="mc" style="background:${bg}" title="${esc(f1)} ∩ ${esc(f2)}: ${val} shared IOCs">${isDiag ? '—' : val > 0 ? val : '·'}</td>`;
      });
      html += '</tr>';
    });
    html += '</tbody></table>';
    el.innerHTML = html;
  }

  function renderSubnetClusters() {
    const el = document.getElementById('subnet-clusters');
    if (!el) return;
    const clusters = correlator.getSubnetClusters();
    if (!clusters.length) { el.innerHTML = '<div class="empty-state-sm">No subnet clusters detected</div>'; return; }
    el.innerHTML = clusters.map(c => `
      <div class="subnet-card">
        <div class="subnet-hdr">
          <span class="subnet-name">${esc(c.subnet)}</span>
          <span class="subnet-count">${c.count} IPs</span>
        </div>
        <div class="subnet-ips">
          ${c.ips.map(ip => `<span class="subnet-ip" onclick="TIApp.openDetail('${esc(ip.value)}')">${esc(ip.value)}</span>`).join('')}
        </div>
      </div>`).join('');
  }

  // ─── Blocklist Panel ──────────────────────────────────────────────────────

  function initBlocklistPanel() {
    document.querySelectorAll('[data-bl-download]').forEach(btn => {
      btn.addEventListener('click', () => {
        const { type, format } = btn.dataset;
        const minLevel = document.getElementById(`bl-filter-${type}`)?.value || 'all';
        const allIOCs  = [...correlator.store.values()];
        const content  = blGen.generate(allIOCs, type, format, minLevel);
        const filename = blGen.getFilename(type, format, minLevel);
        blGen.download(content, filename, format === 'json' ? 'application/json' : 'text/plain');
        showToast(`Downloading ${filename}`, 'success');
      });
    });
  }

  function updateBlocklistCounts() {
    const iocs  = [...correlator.store.values()];
    const cnt   = { ip: 0, domain: 0, url: 0, hash: 0 };
    for (const ioc of iocs) if (cnt[ioc.type] !== undefined) cnt[ioc.type]++;
    for (const [t, n] of Object.entries(cnt)) setEl(`bl-count-${t}`, n);
  }

  // ─── Report Panel ─────────────────────────────────────────────────────────

  function initReportPanel() {
    document.getElementById('btn-export-report')?.addEventListener('click', exportHTMLReport);
    document.getElementById('btn-export-json')?.addEventListener('click', exportJSON);
    document.getElementById('btn-export-csv')?.addEventListener('click', exportCSV);
  }

  function updateReport() {
    const stats   = correlator.getStats();
    const html    = reporter.generateHTMLReport(correlator.store, stats, state.feeds);
    const preview = document.getElementById('report-preview');
    if (preview) preview.srcdoc = html;
  }

  function exportHTMLReport() {
    const stats = correlator.getStats();
    const html  = reporter.generateHTMLReport(correlator.store, stats, state.feeds);
    blGen.download(html, blGen.getExportFilename('html'), 'text/html');
    showToast('TI Report exported as HTML', 'success');
  }

  function exportJSON() {
    const data = {
      generated: new Date().toISOString(),
      stats:     correlator.getStats(),
      feeds:     state.feeds,
      iocs:      [...correlator.store.values()],
    };
    blGen.download(JSON.stringify(data, null, 2), blGen.getExportFilename('json'), 'application/json');
    showToast('Full IOC dataset exported as JSON', 'success');
  }

  function exportCSV() {
    const iocs = [...correlator.store.values()];
    const hdr  = 'value,type,hash_type,risk_level,correlation_risk_score,frequency,category,sources,first_seen,last_seen';
    const rows = iocs.map(i =>
      `"${i.value}","${i.type}","${i.hashType||''}","${i.riskLevel}",${i.correlationRiskScore},${i.frequency},"${i.category}","${i.sources.join(';')}","${i.firstSeen}","${i.lastSeen}"`);
    blGen.download([hdr, ...rows].join('\n'), blGen.getExportFilename('csv'), 'text/csv');
    showToast('IOC dataset exported as CSV', 'success');
  }

  // ─── IOC Detail Panel ─────────────────────────────────────────────────────

  function initDetailPanel() {
    document.getElementById('detail-close')?.addEventListener('click', closeDetail);
    document.getElementById('detail-overlay')?.addEventListener('click', closeDetail);
    document.addEventListener('keydown', e => { if (e.key === 'Escape') closeDetail(); });
    document.getElementById('btn-copy-ioc')?.addEventListener('click', () => {
      if (state.selectedIOC) clipCopy(state.selectedIOC.value);
    });
    document.getElementById('btn-copy-json')?.addEventListener('click', () => {
      if (state.selectedIOC) clipCopy(JSON.stringify(state.selectedIOC, null, 2));
    });
  }

  function openDetail(iocValue) {
    const ioc = correlator.store.get(iocValue);
    if (!ioc) return;
    state.selectedIOC = ioc;

    // Populate fields
    const vEl = document.getElementById('detail-value');
    if (vEl) { vEl.textContent = ioc.value; vEl.className = `detail-value type-text-${ioc.type}`; }
    setEl('detail-type',     (ioc.type.toUpperCase() + (ioc.hashType ? ' · ' + ioc.hashType.toUpperCase() : '')));
    setEl('detail-risk',     ioc.riskLevel.toUpperCase());
    setEl('detail-crs',      ioc.correlationRiskScore);
    setEl('detail-freq',     `Seen in ${ioc.frequency} feed${ioc.frequency !== 1 ? 's' : ''}`);
    setEl('detail-category', ioc.category);
    setEl('detail-first',    new Date(ioc.firstSeen).toLocaleString());
    setEl('detail-last',     new Date(ioc.lastSeen).toLocaleString());

    const srcEl = document.getElementById('detail-sources');
    if (srcEl) srcEl.innerHTML = ioc.sources.map(s => `<span class="src-tag">${esc(s)}</span>`).join('');

    // Update badge classes
    document.getElementById('detail-type')?.setAttribute('class', `type-badge type-${ioc.type} detail-badge`);
    document.getElementById('detail-risk')?.setAttribute('class', `risk-badge risk-${ioc.riskLevel} detail-badge`);
    document.getElementById('detail-crs')?.setAttribute('class', `detail-crs-val crs-${ioc.riskLevel}`);

    // CRS meter
    const meterFill = document.getElementById('detail-crs-fill');
    if (meterFill) {
      meterFill.style.width = `${ioc.correlationRiskScore}%`;
      meterFill.className = `detail-crs-fill crs-fill-${ioc.riskLevel}`;
    }

    // Recommended action
    setEl('detail-action', getAction(ioc.type));

    // Co-occurring IOCs
    const coIOCs = correlator.getCoOccurring(ioc.value);
    const coEl   = document.getElementById('detail-cooccurring');
    if (coEl) {
      coEl.innerHTML = coIOCs.length
        ? coIOCs.map(co => `
          <div class="co-ioc" onclick="TIApp.openDetail('${esc(co.value)}')">
            <span class="type-badge type-${co.type}">${co.type.toUpperCase()}</span>
            <span class="co-val">${esc(co.value.length > 38 ? co.value.slice(0,38)+'…' : co.value)}</span>
            <span class="crs-num crs-${co.riskLevel} co-crs">${co.correlationRiskScore}</span>
          </div>`).join('')
        : '<span class="detail-muted">No co-occurring IOCs detected</span>';
    }

    document.getElementById('ioc-detail-panel')?.classList.add('open');
    document.getElementById('detail-overlay')?.classList.add('visible');
  }

  function closeDetail() {
    document.getElementById('ioc-detail-panel')?.classList.remove('open');
    document.getElementById('detail-overlay')?.classList.remove('visible');
    state.selectedIOC = null;
  }

  function getAction(type) {
    return {
      ip:     'Block at perimeter firewall / NGFW. Add to network ACL deny list. Review any active connections from internal hosts to this IP.',
      domain: 'Add to DNS sinkhole / web proxy block list. Check DNS resolution logs for internal hosts querying this domain.',
      url:    'Block at web gateway / proxy. Alert on any HTTP(S) traffic to this URL. Quarantine files downloaded from this endpoint.',
      hash:   'Submit to EDR / AV hash-based block list. Scan all endpoints for matching files. Isolate any infected hosts immediately.',
      email:  'Block at email security gateway. Quarantine existing emails from this address. Conduct user awareness review.',
    }[type] || 'Investigate and escalate to Tier 2 analyst for further triage.';
  }

  // ─── Toast Notifications ──────────────────────────────────────────────────

  function showToast(msg, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = msg;
    container.appendChild(toast);
    requestAnimationFrame(() => {
      requestAnimationFrame(() => toast.classList.add('visible'));
    });
    setTimeout(() => {
      toast.classList.remove('visible');
      setTimeout(() => toast.remove(), 400);
    }, 3800);
  }

  // ─── Utility ─────────────────────────────────────────────────────────────

  function setEl(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  }

  function esc(str) {
    if (!str) return '';
    return String(str)
      .replace(/&/g,'&amp;').replace(/</g,'&lt;')
      .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }

  function clipCopy(text) {
    navigator.clipboard?.writeText(text).then(() => showToast('Copied to clipboard', 'success')).catch(() => {
      const ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); document.body.removeChild(ta);
      showToast('Copied to clipboard', 'success');
    });
  }

  function animateClock() {
    const el = document.getElementById('live-clock');
    if (!el) return;
    const tick = () => { el.textContent = new Date().toLocaleTimeString('en-GB', { hour12: false }); };
    tick();
    setInterval(tick, 1000);
  }

  function delay(ms) { return new Promise(r => setTimeout(r, ms)); }

  // ─── Public API ───────────────────────────────────────────────────────────

  window.TIApp = {
    openDetail,
    closeDetail,

    removeFeed(idx) {
      if (idx < 0 || idx >= state.feeds.length) return;
      const name = state.feeds[idx].name;
      correlator.reset();
      state.feeds = [];
      renderFeedList();
      updateSidebarStats();
      updateDashboard();
      updatePipeline();
      logActivity(`Feed <strong>${esc(name)}</strong> removed — all data cleared`, 'warning');
      showToast(`Feed "${name}" removed. Reload remaining feeds if needed.`, 'info');
    },

    clearLog() {
      state.activityLog = [];
      renderActivityLog();
    },

    // Navigate to IOC Explorer with preset filters (called by clickable stat cards)
    filterExplorer(type, risk) {
      state.filters.type = type;
      state.filters.risk = risk;
      state.filters.query = '';
      state.explorerPage  = 1;
      // Sync UI selects
      const tSel = document.getElementById('explorer-type');
      const rSel = document.getElementById('explorer-risk');
      const qEl  = document.getElementById('explorer-search');
      if (tSel) tSel.value = type;
      if (rSel) rSel.value = risk;
      if (qEl)  qEl.value  = '';
      showPanel('explorer');
    },

    // Toggle module-info banner open/closed
    toggleInfo(id) {
      const body    = document.getElementById(`info-body-${id}`);
      const chevron = document.getElementById(`chevron-${id}`);
      if (!body) return;
      const isOpen = body.classList.toggle('open');
      if (chevron) chevron.classList.toggle('open', isOpen);
    },
  };
}());
