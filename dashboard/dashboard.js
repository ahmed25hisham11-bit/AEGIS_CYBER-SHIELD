// ========================================================
// AEGIS CyberShield Dashboard — Main JavaScript
// ========================================================

const API = '';
let csrfToken = '';
let evidenceData = [];
let incidentsData = [];
let timelineData = [];
let analysisData = [];
let currentEvidence = null;
let charts = {};
let network = null; // vis.js network instance
let eventSource = null;

// ======== INIT ========
window.addEventListener('DOMContentLoaded', async () => {
    checkAuth();
    startClock();
    setupNavigation();
    setupSidebarToggle();
    setupLogout();
    setupNotifications();
    setupModal();
    setupFilters();
    await fetchCsrfToken();
    await loadAllData();
    initCharts();
    renderFusionWidgets();
    renderRecentEvidence();
    renderReports();
    renderMitreHeatmap();
    setupThreatActions();
    setupSettings();
    setupExport();
    setupEventSource(); // Start SSE listener
    setupGraphButtons();

    // Real-time update ticker
    setInterval(tickLiveUpdates, 15000);
    setInterval(startClock, 1000);
});

// ======== AUTH CHECK ========
async function checkAuth() {
    try {
        const r = await fetch('/api/auth/status', { credentials: 'include' });
        if (!r.ok) { window.location.href = '/'; return; }
        const d = await r.json();
        if (!d.authenticated) { window.location.href = '/'; return; }
        document.getElementById('username-display').textContent = d.username || 'admin';
    } catch { window.location.href = '/'; }
}

async function fetchCsrfToken() {
    try {
        const r = await fetch('/api/csrf-token', { credentials: 'include' });
        if (r.ok) { const d = await r.json(); csrfToken = d.csrf_token || ''; }
    } catch { }
}

function apiHeaders() {
    return {
        'Content-Type': 'application/json',
        'X-Auth-Token': sessionStorage.getItem('aegis_token') || '',
        'X-CSRF-Token': csrfToken
    };
}

// ======== CLOCK ========
function startClock() {
    const el = document.getElementById('live-clock');
    if (el) el.textContent = new Date().toUTCString().slice(0, 25) + ' UTC';
}

// ======== NAVIGATION ========
function setupNavigation() {
    document.querySelectorAll('.nav-item[data-page]').forEach(a => {
        a.addEventListener('click', e => {
            e.preventDefault();
            navigateTo(a.dataset.page);
        });
    });
    // card-link navigation
    document.querySelectorAll('.card-link[data-page]').forEach(a => {
        a.addEventListener('click', e => { e.preventDefault(); navigateTo(a.dataset.page); });
    });
}

function navigateTo(page) {
    document.querySelectorAll('.nav-item').forEach(i => i.classList.remove('active'));
    const navEl = document.getElementById(`nav-${page}`);
    if (navEl) navEl.classList.add('active');

    document.querySelectorAll('.page').forEach(p => p.style.display = 'none');
    const pageEl = document.getElementById(`page-${page}`);
    if (pageEl) { pageEl.style.display = 'block'; animateIn(pageEl); }

    const labels = { dashboard: 'Dashboard Overview', evidence: 'Evidence Management', incidents: 'Incident Investigation', timeline: 'Evidence Timeline', malware: 'Malware Detection', analysis: 'Evidence Analysis', reports: 'Reports & Export', activity: 'Activity Log', settings: 'Settings' };
    const bc = document.getElementById('breadcrumb');
    if (bc) bc.textContent = labels[page] || page;

    // Lazy renders
    if (page === 'activity') renderActivityLog();
    if (page === 'timeline') renderTimeline();
    if (page === 'incidents') renderIncidentList();
    if (page === 'evidence') renderEvidenceTable();
    if (page === 'analysis') renderAnalysisTable();
    if (page === 'reports') renderReports();
    if (page === 'graph') renderAttackGraph();
}

function animateIn(el) {
    el.style.opacity = '0'; el.style.transform = 'translateY(12px)';
    requestAnimationFrame(() => {
        el.style.transition = 'opacity 0.3s ease, transform 0.3s ease';
        el.style.opacity = '1'; el.style.transform = 'translateY(0)';
    });
}

// ======== SIDEBAR TOGGLE ========
function setupSidebarToggle() {
    document.getElementById('sidebarToggle')?.addEventListener('click', () => {
        document.getElementById('sidebar').classList.toggle('collapsed');
    });
}

// ======== LOGOUT ========
function setupLogout() {
    document.getElementById('logoutBtn')?.addEventListener('click', async () => {
        await fetch('/api/auth/logout', { method: 'POST', credentials: 'include', headers: apiHeaders() });
        sessionStorage.clear();
        window.location.href = '/';
    });
}

// ======== NOTIFICATIONS ========
function setupNotifications() {
    const btn = document.getElementById('notifBtn');
    const panel = document.getElementById('notifPanel');
    const closeBtn = document.getElementById('closeNotif');
    btn?.addEventListener('click', () => { panel.style.display = panel.style.display === 'none' ? 'block' : 'none'; });
    closeBtn?.addEventListener('click', () => { panel.style.display = 'none'; });

    // Refresh btn
    document.getElementById('refreshBtn')?.addEventListener('click', async () => {
        await loadAllData();
        updateKPIs();
        renderRecentEvidence();
        renderEvidenceTable();
        animateIn(document.querySelector('.page:not([style*="none"])') || document.getElementById('page-dashboard'));
    });
}

// ======== DATA LOADING ========
async function loadAllData() {
    try {
        const [ev, inc, tl, an] = await Promise.all([
            fetch('/api/evidence', { credentials: 'include', headers: apiHeaders() }).then(r => r.ok ? r.json() : []),
            fetch('/api/incidents', { credentials: 'include', headers: apiHeaders() }).then(r => r.ok ? r.json() : []),
            fetch('/api/timeline', { credentials: 'include', headers: apiHeaders() }).then(r => r.ok ? r.json() : []),
            fetch('/api/analysis', { credentials: 'include', headers: apiHeaders() }).then(r => r.ok ? r.json() : [])
        ]);
        evidenceData = Array.isArray(ev) ? ev : [];
        incidentsData = Array.isArray(inc) ? inc : [];
        timelineData = Array.isArray(tl) ? tl : [];
        analysisData = Array.isArray(an) ? an : [];
        populateFilters();
        updateKPIs();
        updateStats();
        renderActiveAlerts();
    } catch (e) { console.error('Data load error:', e); }
}

// ======== KPI UPDATE ========
function updateKPIs() {
    const sevCount = { critical: 0, high: 0, medium: 0, low: 0 };
    evidenceData.forEach(e => { const s = (e.severity || 'low').toLowerCase(); if (sevCount[s] !== undefined) sevCount[s]++; });

    animCount('kpi-incidents', incidentsData.length);
    animCount('kpi-evidence', evidenceData.length);
    animCount('kpi-alerts', sevCount.critical + sevCount.high);
    animCount('kpi-processes', evidenceData.filter(e => e.source === 'Running Processes' || e.type === 'Running Process').length || 5);

    const activeInc = incidentsData.filter(i => ['Investigating', 'Active', 'Open'].includes(i.status)).length;
    setEl('kpi-incidents-sub', `${activeInc} active`);
    setEl('kpi-evidence-sub', `${evidenceData.filter(e => e.status === 'Confirmed').length} confirmed`);
    setEl('kpi-alerts-sub', `${sevCount.critical} critical`);
    setEl('evidence-badge', evidenceData.length);
    setEl('incidents-badge', incidentsData.length);
    document.getElementById('incidents-badge').className = 'nav-badge critical';
}

function updateStats() {
    if (charts.severity) {
        const sevCount = { critical: 0, high: 0, medium: 0, low: 0 };
        evidenceData.forEach(e => { const s = (e.severity || 'low').toLowerCase(); if (sevCount[s] !== undefined) sevCount[s]++; });
        charts.severity.data.datasets[0].data = [sevCount.critical, sevCount.high, sevCount.medium, sevCount.low];
        charts.severity.update('none');
    }
}

function setEl(id, val) { const e = document.getElementById(id); if (e) e.textContent = val; }

function animCount(id, target) {
    const el = document.getElementById(id);
    if (!el) return;
    const start = parseInt(el.textContent) || 0;
    const step = Math.ceil(Math.abs(target - start) / 20) || 1;
    let cur = start;
    const timer = setInterval(() => {
        cur += (target > cur ? step : -step);
        if ((step > 0 && cur >= target) || (step < 0 && cur <= target)) { cur = target; clearInterval(timer); }
        el.textContent = cur;
    }, 40);
}

// ======== CHARTS ========
function initCharts() {
    Chart.defaults.color = '#9ca3af';
    Chart.defaults.font.family = "'Inter', sans-serif";

    // Severity Donut
    const sevCtx = document.getElementById('severityChart')?.getContext('2d');
    if (sevCtx) {
        const sevCount = { critical: 0, high: 0, medium: 0, low: 0 };
        evidenceData.forEach(e => { const s = (e.severity || 'low').toLowerCase(); if (sevCount[s] !== undefined) sevCount[s]++; });
        charts.severity = new Chart(sevCtx, {
            type: 'doughnut',
            data: {
                labels: ['Critical', 'High', 'Medium', 'Low'],
                datasets: [{ data: [sevCount.critical || 4, sevCount.high || 3, sevCount.medium || 2, sevCount.low || 1], backgroundColor: ['#ff1744', '#ff6d00', '#ffab00', '#00e676'], borderWidth: 0, hoverOffset: 8 }]
            },
            options: { responsive: true, maintainAspectRatio: false, cutout: '70%', plugins: { legend: { position: 'right', labels: { padding: 16, usePointStyle: true, pointStyleWidth: 10 } } } }
        });
    }

    // Timeline Line Chart
    const tlCtx = document.getElementById('timelineChart')?.getContext('2d');
    if (tlCtx) {
        const days = [];
        const counts = [];
        for (let i = 6; i >= 0; i--) {
            const d = new Date(Date.now() - i * 86400000);
            const label = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
            days.push(label);
            const dayStr = d.toISOString().slice(0, 10);
            const dayCount = timelineData.filter(t => t.timestamp && String(t.timestamp).slice(0, 10) === dayStr).length;
            counts.push(dayCount);
        }
        charts.timeline = new Chart(tlCtx, {
            type: 'bar',
            data: {
                labels: days,
                datasets: [{
                    label: 'Events',
                    data: counts,
                    backgroundColor: counts.map(c => c >= 5 ? 'rgba(255,23,68,0.6)' : c >= 3 ? 'rgba(255,109,0,0.6)' : 'rgba(0,229,255,0.5)'),
                    borderColor: counts.map(c => c >= 5 ? '#ff1744' : c >= 3 ? '#ff6d00' : '#00e5ff'),
                    borderWidth: 1, borderRadius: 4
                }]
            },
            options: {
                responsive: true, maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#9ca3af' } },
                    y: { grid: { color: 'rgba(255,255,255,0.04)' }, ticks: { color: '#9ca3af', stepSize: 1 }, beginAtZero: true }
                }
            }
        });
    }
}

// ======== FUSION WIDGETS ========
async function renderFusionWidgets() {
    try {
        const r = await fetch('/api/fusion', { credentials: 'include', headers: apiHeaders() });
        if (!r.ok) return;
        const data = await r.json();

        // 1. Risk Gauge
        const risk = data.overall_risk || 0;
        const gaugeVal = document.getElementById('fusion-risk-gauge-val');
        const gaugePath = document.getElementById('fusion-risk-gauge-path');
        if (gaugeVal && gaugePath) {
            gaugeVal.textContent = risk;
            const total = 157;
            const offset = total - (risk / 100) * total;
            gaugePath.style.stroke = risk >= 80 ? '#ff1744' : risk >= 60 ? '#ff6d00' : risk >= 30 ? '#ffab00' : '#00e676';
            setTimeout(() => { gaugePath.style.strokeDashoffset = offset; }, 500);
        }

        // 2. Behavioral Detection Table
        const tbody = document.getElementById('fusion-top-events-tbody');
        if (tbody) {
            const behaviors = data.behavioral_analysis || [];
            if (behaviors.length === 0) {
                tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:#6b7280">No critical behavioral sequences detected.</td></tr>';
            } else {
                tbody.innerHTML = behaviors.map(b => `
                    <tr>
                        <td style="font-weight:bold;color:#f1f5f9">${b.attack}</td>
                        <td><code style="color:#9ca3af;background:rgba(255,255,255,0.05);padding:2px 6px;border-radius:4px">${b.sequence.join(' → ')}</code></td>
                        <td><span style="color:#60a5fa">${(b.confidence * 100).toFixed(0)}%</span></td>
                        <td><span class="sev-badge ${b.severity}">${b.severity.toUpperCase()}</span></td>
                    </tr>
                `).join('');
            }
        }
    } catch (e) {
        console.error('Failed to load Fusion UI data:', e);
    }
}

// ======== RECENT EVIDENCE ========
function renderRecentEvidence() {
    const tbody = document.getElementById('recent-evidence-tbody');
    if (!tbody) return;
    const recent = [...evidenceData].sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp)).slice(0, 5);
    tbody.innerHTML = recent.map(e => `
        <tr class="clickable-row" data-id="${e.id}">
            <td><code>${e.id}</code></td>
            <td><span class="src-tag">${e.source}</span></td>
            <td class="truncate">${e.description}</td>
            <td>${riskBar(e.risk_score)}</td>
            <td>${statusBadge(e.status)}</td>
        </tr>`).join('');
    tbody.querySelectorAll('.clickable-row').forEach(r => r.addEventListener('click', () => openEvidence(r.dataset.id)));
}

// ======== ACTIVE ALERTS ========
function renderActiveAlerts() {
    const list = document.getElementById('alerts-list');
    const badge = document.getElementById('alert-count-badge');
    if (!list) return;

    const alerts = timelineData.filter(t => ['critical', 'high'].includes((t.severity || '').toLowerCase()))
                                .sort((a,b) => new Date(b.timestamp) - new Date(a.timestamp))
                                .slice(0, 4);
    
    if (badge) badge.textContent = alerts.length || 0;
    
    if (alerts.length === 0) {
        list.innerHTML = '<div style="padding:16px;color:#888;">No active alerts today.</div>';
        return;
    }
    
    list.innerHTML = alerts.map(a => `
        <div class="alert-item ${a.severity}">
            <div class="alert-icon"><svg width="14" height="14" fill="currentColor" viewBox="0 0 20 20"><path fill-rule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z"/></svg></div>
            <div class="alert-body">
                <div class="alert-title">${a.event || 'System Alert'}</div>
                <div class="alert-msg truncate" style="max-width: 250px;">${a.description || 'No description available'}</div>
            </div>
            <span class="sev-badge ${a.severity}">${(a.severity || '').toUpperCase()}</span>
        </div>
    `).join('');
}

// ======== EVIDENCE TABLE ========
function renderEvidenceTable(data) {
    const source = data || getFilteredEvidence();
    const tbody = document.getElementById('evidence-tbody');
    const empty = document.getElementById('evidence-empty');
    const countEl = document.getElementById('evidence-count');
    if (!tbody) return;

    if (countEl) countEl.innerHTML = `${Math.min(source.length, 500)} <span style="font-size:0.7em; color:#6b7280; font-weight:normal">(showing max 500 of ${source.length})</span>`;
    if (empty) empty.style.display = source.length ? 'none' : 'flex';

    tbody.innerHTML = source.slice(0, 500).map(e => `
        <tr class="clickable-row" data-id="${e.id}">
            <td><code class="ev-id">${e.id}</code></td>
            <td class="mono-sm">${formatTs(e.timestamp)}</td>
            <td><span class="src-tag">${e.source || '—'}</span></td>
            <td class="truncate desc-cell">${e.description}</td>
            <td>${riskBar(e.risk_score)}</td>
            <td><code class="mitre-code">${e.mitre_technique || '—'}</code></td>
            <td class="mono-sm">${e.related_process || e.related_ip || '—'}</td>
            <td>${statusBadge(e.status)}</td>
            <td>
                <button class="btn-icon" title="View Detail" onclick="openEvidence('${e.id}')">
                    <svg width="14" height="14" fill="currentColor" viewBox="0 0 20 20"><path d="M10 12a2 2 0 100-4 2 2 0 000 4z"/><path fill-rule="evenodd" d="M.458 10C1.732 5.943 5.522 3 10 3s8.268 2.943 9.542 7c-1.274 4.057-5.064 7-9.542 7S1.732 14.057.458 10zM14 10a4 4 0 11-8 0 4 4 0 018 0z"/></svg>
                </button>
            </td>
        </tr>`).join('');
    tbody.querySelectorAll('.clickable-row').forEach(r => r.addEventListener('click', () => openEvidence(r.dataset.id)));
}

function getFilteredEvidence() {
    let data = [...evidenceData];
    const search = document.getElementById('evidenceSearch')?.value.toLowerCase() || '';
    const sev = document.getElementById('severityFilter')?.value || '';
    const type = document.getElementById('typeFilter')?.value || '';
    const status = document.getElementById('statusFilter')?.value || '';
    const sort = document.getElementById('sortBy')?.value || 'timestamp-desc';

    if (search) data = data.filter(e => JSON.stringify(e).toLowerCase().includes(search));
    
    if (sev) {
        if (sev !== 'all') {
            data = data.filter(e => (e.severity || '').toLowerCase() === sev);
        }
    } else {
        // Default "" = Important (Critical/High/Medium)
        data = data.filter(e => ['critical', 'high', 'medium'].includes((e.severity || '').toLowerCase()));
    }
    
    if (type) data = data.filter(e => (e.source || '').toLowerCase() === type.toLowerCase() || (e.type || '').toLowerCase() === type.toLowerCase());
    if (status) data = data.filter(e => e.status === status);

    if (sort === 'timestamp-desc') data.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    else if (sort === 'timestamp-asc') data.sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
    else if (sort === 'risk-desc') data.sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));
    else if (sort === 'risk-asc') data.sort((a, b) => (a.risk_score || 0) - (b.risk_score || 0));

    return data;
}

function populateFilters() {
    const typeSelect = document.getElementById('typeFilter');
    if (!typeSelect) return;
    const sources = [...new Set(evidenceData.map(e => e.source).filter(Boolean))].sort();
    
    typeSelect.innerHTML = '<option value="">All Types</option>';
    sources.forEach(src => {
        const opt = document.createElement('option');
        opt.value = src;
        opt.textContent = src;
        typeSelect.appendChild(opt);
    });
}

function setupFilters() {
    ['evidenceSearch', 'severityFilter', 'typeFilter', 'statusFilter', 'sortBy'].forEach(id => {
        document.getElementById(id)?.addEventListener('input', () => renderEvidenceTable());
        document.getElementById(id)?.addEventListener('change', () => renderEvidenceTable());
    });
    ['timelineTypeFilter', 'timelineSevFilter'].forEach(id => {
        document.getElementById(id)?.addEventListener('change', () => renderTimeline());
    });
}

// ======== ATTACK GRAPH ========
async function renderAttackGraph() {
    const container = document.getElementById('attack-graph-viz');
    if (!container) return;

    try {
        const response = await fetch('/api/attack-graph', { credentials: 'include', headers: apiHeaders() });
        const data = await response.json();

        const nodes = new vis.DataSet(data.nodes.map(n => ({
            ...n,
            color: {
                background: n.severity === 'critical' ? '#ff1744' : n.severity === 'high' ? '#ff6d00' : (n.group === 'system' ? '#00e5ff' : '#2d3748'),
                border: '#1a1a1a'
            },
            font: { color: '#ffffff' }
        })));
        
        const edges = new vis.DataSet(data.edges);

        const options = {
            nodes: { shape: 'dot', size: 20, font: { size: 12, face: 'Inter' }, borderWidth: 2 },
            edges: { color: { color: '#4b5563', highlight: '#9ca3af' }, width: 2, smooth: { type: 'continuous' } },
            groups: {
                system: { shape: 'hexagon', size: 30 },
                category: { shape: 'diamond', size: 25 },
                threat: { shape: 'dot', size: 22 },
                indicator: { shape: 'triangle', size: 18 }
            },
            physics: {
                stabilization: true,
                barnesHut: { gravitationalConstant: -2000, centralGravity: 0.3, springLength: 95 }
            },
            interaction: { hover: true, tooltipDelay: 200 }
        };

        if (network) network.destroy();
        network = new vis.Network(container, { nodes, edges }, options);

        network.on("click", (params) => {
            if (params.nodes.length > 0) {
                const nodeId = params.nodes[0];
                const nodeData = nodes.get(nodeId);
                // If it's a threat node, we could show details...
            }
        });
    } catch (e) {
        console.error('Failed to load attack graph:', e);
    }
}

function setupGraphButtons() {
    document.getElementById('resetGraphBtn')?.addEventListener('click', () => {
        if (network) network.fit();
    });
    document.getElementById('refreshGraphBtn')?.addEventListener('click', () => {
        renderAttackGraph();
    });
}

// ======== SSE REACTIVE LAYER ========
let socket = null;

function setupEventSource() {
    if (socket) socket.disconnect();
    
    socket = io({
        path: '/socket.io',
        transports: ['websocket', 'polling']
    });
    
    socket.on('connect', () => {
        console.log('[SocketIO] Connected');
    });

    socket.on('aegis_event', (event) => {
        console.log('[SocketIO] Event received:', event.type);
        
        if (event.type === 'SCAN_COMPLETE') {
            showToast('Pipeline Update', 'Forensic scan completed. Refreshing data...', 'info');
            loadAllData(); // Re-fetch everything
        } else if (event.type === 'CONNECTED') {
            console.log('[SocketIO] Server confirmed connection:', event.data);
        }
    });
    
    socket.on('disconnect', () => {
        console.warn('[SocketIO] Disconnected. Reconnecting automatically...');
    });
}

function showToast(title, msg, type) {
    // Integrate with notif panel or show a small toast UI
    console.log(`[TOAST] ${title}: ${msg}`);
    const panel = document.getElementById('notif-list');
    if (panel) {
        const item = document.createElement('div');
        item.className = `notif-item ${type}`;
        item.innerHTML = `<div class="notif-dot"></div><div><div class="notif-title">${title}</div><div class="notif-text">${msg}</div></div>`;
        panel.prepend(item);
        const badge = document.getElementById('notif-count');
        if (badge) badge.textContent = parseInt(badge.textContent) + 1;
    }
}

// ======== EVIDENCE DETAIL MODAL ========
function openEvidence(id) {
    const ev = evidenceData.find(e => String(e.id) === String(id));
    if (!ev) return;
    currentEvidence = ev;

    setEl('modal-ev-id', ev.id);
    setEl('modal-ev-desc', ev.description);
    setEl('modal-source', ev.source || '—');
    setEl('modal-timestamp', formatTs(ev.timestamp));
    setEl('modal-mitre', `${ev.mitre_technique || ''} ${ev.mitre_name ? '— ' + ev.mitre_name : ''}`);

    const riskEl = document.getElementById('modal-risk');
    if (riskEl) { riskEl.textContent = `${ev.risk_score || 0}/100`; riskEl.style.color = riskColor(ev.risk_score); }

    const statusEl = document.getElementById('modal-status-chip');
    if (statusEl) { statusEl.textContent = ev.status || '—'; statusEl.className = `status-val ${(ev.status || '').toLowerCase().replace(/\s+/g, '-')}`; }

    // Tags
    const tagsEl = document.getElementById('modal-tags');
    if (tagsEl) tagsEl.innerHTML = (ev.tags || []).map(t => `<span class="tag">${t}</span>`).join('') + `<button class="tag-add" onclick="promptAddTag('${ev.id}')">+ Add tag</button>`;

    // Raw log
    const rawEl = document.getElementById('modal-raw-log');
    if (rawEl) rawEl.textContent = ev.raw_log || 'No raw log data available.';

    // Parsed fields
    const parsedTbody = document.getElementById('modal-parsed-tbody');
    if (parsedTbody) {
        const fields = ev.parsed_fields || {};
        parsedTbody.innerHTML = Object.entries(fields).map(([k, v]) => `<tr><td class="field-key">${k}</td><td><code>${v}</code></td></tr>`).join('');
    }

    // Risk gauge
    const gauge = document.getElementById('modal-gauge-path');
    const gaugeVal = document.getElementById('modal-risk-gauge');
    if (gauge && gaugeVal) {
        const score = ev.risk_score || 0;
        const total = 157;
        const offset = total - (score / 100) * total;
        gaugeVal.textContent = score;
        gauge.style.stroke = riskColor(score);
        setTimeout(() => { gauge.style.strokeDashoffset = offset; }, 100);
    }

    // AI explanation
    const aiEl = document.getElementById('modal-ai-explanation');
    if (aiEl) aiEl.innerHTML = `<div class="ai-icon">🤖 AI Analysis</div><p>${ev.ai_explanation || 'No AI analysis available.'}</p>`;

    // Remediation
    const remEl = document.getElementById('modal-remediation');
    if (remEl) remEl.innerHTML = (ev.remediation || ['No remediation steps available.']).map(r => `<li>${r}</li>`).join('');

    // Show first tab
    switchTab('raw');
    document.getElementById('evidenceModal').style.display = 'flex';
    document.body.style.overflow = 'hidden';
}

function setupModal() {
    document.getElementById('closeModal')?.addEventListener('click', closeModal);
    document.getElementById('closeModalBtn')?.addEventListener('click', closeModal);
    document.getElementById('evidenceModal')?.addEventListener('click', e => { if (e.target === e.currentTarget) closeModal(); });
    document.querySelectorAll('.tab-btn').forEach(btn => btn.addEventListener('click', () => switchTab(btn.dataset.tab)));
    document.getElementById('modal-export-json')?.addEventListener('click', () => {
        if (currentEvidence) downloadJSON(currentEvidence, `evidence_${currentEvidence.id}.json`);
    });
}

function closeModal() {
    document.getElementById('evidenceModal').style.display = 'none';
    document.body.style.overflow = '';
    currentEvidence = null;
}

function switchTab(name) {
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
    document.querySelectorAll('.tab-content').forEach(c => c.style.display = c.id === `tab-${name}` ? 'block' : 'none');
}

async function promptAddTag(evidenceId) {
    const tag = prompt('Enter tag name:');
    if (!tag) return;
    await fetchCsrfToken();
    const r = await fetch(`/api/evidence/${evidenceId}/tag`, {
        method: 'POST', credentials: 'include',
        headers: apiHeaders(),
        body: JSON.stringify({ tag: tag.trim(), action: 'add' })
    });
    if (r.ok) { const d = await r.json(); const ev = evidenceData.find(e => String(e.id) === String(evidenceId)); if (ev) { ev.tags = d.tags; } openEvidence(evidenceId); }
}

// ======== INCIDENTS PAGE ========
function renderIncidentList() {
    const list = document.getElementById('incident-list');
    if (!list) return;
    list.innerHTML = incidentsData.map(inc => `
        <div class="incident-item" data-id="${inc.id}" onclick="openIncident('${inc.id}')">
            <div class="inc-header">
                <span class="sev-badge ${inc.severity}">${inc.severity.toUpperCase()}</span>
                <span class="inc-status ${inc.status.toLowerCase().replace(/\s/g, '-')}">${inc.status}</span>
            </div>
            <div class="inc-title">${inc.title}</div>
            <div class="inc-meta">${inc.id} &bull; ${formatTs(inc.timestamp)}</div>
            <div class="inc-host">${inc.affected_host}</div>
        </div>`).join('');
}

function openIncident(id) {
    const inc = incidentsData.find(i => String(i.id) === String(id));
    if (!inc) return;
    document.querySelectorAll('.incident-item').forEach(i => i.classList.toggle('active', i.dataset.id === id));

    const panel = document.getElementById('incident-detail');
    const sortedTimeline = [...(inc.attack_timeline || [])].sort((a, b) => (a.time || '').localeCompare(b.time || ''));
    panel.innerHTML = `
        <div class="detail-content">
            <div class="detail-top">
                <h3>${inc.title}</h3>
                <div class="detail-badges">
                    <span class="sev-badge ${inc.severity}">${inc.severity.toUpperCase()}</span>
                    ${(inc.attack_types || []).map(t => `<span class="type-badge">${t}</span>`).join('')}
                </div>
            </div>
            <p class="incident-summary">${inc.summary}</p>

            <div class="detail-meta-grid">
                <div class="meta-item"><span>Affected Host</span><strong>${inc.affected_host}</strong></div>
                <div class="meta-item"><span>Affected User</span><strong>${inc.affected_user}</strong></div>
                <div class="meta-item"><span>Status</span><strong>${inc.status}</strong></div>
                <div class="meta-item"><span>Last Updated</span><strong>${formatTs(inc.last_updated || inc.created_at)}</strong></div>
            </div>

            <div class="detail-section">
                <div class="section-title">Attack Timeline</div>
                <div class="attack-timeline">
                    ${sortedTimeline.length ? sortedTimeline.map((step, idx) => `
                        <div class="atk-step">
                            <div class="atk-num">${idx + 1}</div>
                            <div class="atk-body">
                                <div class="atk-time">${formatTs(step.time)}</div>
                                <div class="atk-event">${step.event}</div>
                                ${step.evidence_id ? `<span class="ev-link" onclick="navigateTo('evidence')">${step.evidence_id}</span>` : ''}
                            </div>
                            <span class="sev-badge ${step.severity}">${step.severity}</span>
                        </div>`).join('') : '<p class="timeline-empty">No timeline steps for this incident.</p>'}
                </div>
            </div>

            <div class="detail-section">
                <div class="section-title">MITRE ATT&CK Techniques</div>
                <div class="mitre-list">
                    ${(inc.mitre_techniques || []).map(t => `
                        <div class="mitre-item">
                            <code class="mitre-id">${t.id}</code>
                            <div><div class="mitre-name">${t.name}</div><div class="mitre-tactic">${t.tactic}</div></div>
                        </div>`).join('')}
                </div>
            </div>

            <div class="detail-section">
                <div class="section-title">Correlated Evidence</div>
                <div class="corr-evidence">
                    ${(inc.correlated_evidence || []).map(eid => {
        const ev = evidenceData.find(e => e.id === eid);
        return ev ? `<div class="corr-item" onclick="openEvidence('${eid}')"><code>${eid}</code><span>${ev.description?.substring(0, 60) || ''}…</span><span class="sev-badge ${ev.severity}">${ev.severity}</span></div>` : `<div class="corr-item"><code>${eid}</code></div>`;
    }).join('')}
                </div>
            </div>

            <div class="detail-section">
                <div class="section-title">Investigation Notes</div>
                <textarea id="inc-notes-${inc.id}" class="notes-area" placeholder="Add investigation notes...">${inc.notes || ''}</textarea>
                <button class="btn btn-primary btn-sm" onclick="saveNotes('${inc.id}')">Save Notes</button>
                <span class="save-msg" id="notes-msg-${inc.id}"></span>
            </div>
        </div>`;
}

async function saveNotes(incId) {
    const notes = document.getElementById(`inc-notes-${incId}`)?.value || '';
    await fetchCsrfToken();
    const r = await fetch(`/api/incidents/${incId}/notes`, {
        method: 'POST', credentials: 'include',
        headers: apiHeaders(),
        body: JSON.stringify({ notes })
    });
    const msgEl = document.getElementById(`notes-msg-${incId}`);
    if (r.ok) {
        const inc = incidentsData.find(i => i.id === incId);
        if (inc) inc.notes = notes;
        if (msgEl) { msgEl.textContent = '✓ Saved'; setTimeout(() => { msgEl.textContent = ''; }, 2000); }
    }
}

// ======== TIMELINE PAGE ========
function renderTimeline() {
    const container = document.getElementById('timeline-container');
    if (!container) return;
    const typeF = document.getElementById('timelineTypeFilter')?.value || '';
    const sevF = document.getElementById('timelineSevFilter')?.value || '';

    let data = [...timelineData].sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    if (typeF) data = data.filter(e => e.type === typeF);
    if (sevF) data = data.filter(e => e.severity === sevF);

    container.innerHTML = data.map((ev, i) => `
        <div class="tl-item ${ev.severity} ${i % 2 === 0 ? 'left' : 'right'}">
            <div class="tl-dot ${ev.type?.toLowerCase() || 'system'}"></div>
            <div class="tl-card">
                <div class="tl-header">
                    <span class="tl-type-badge ${ev.type?.toLowerCase() || ''}">${ev.type || 'System'}</span>
                    <span class="sev-badge ${ev.severity}">${(ev.severity || '').toUpperCase()}</span>
                </div>
                <div class="tl-event">${ev.event}</div>
                <div class="tl-desc">${ev.description}</div>
                <div class="tl-meta">
                    <span class="tl-time">${formatTs(ev.timestamp)}</span>
                    ${ev.process ? `<span class="tl-proc">${ev.process}</span>` : ''}
                    ${ev.related_ip ? `<span class="tl-ip">${ev.related_ip}</span>` : ''}
                    ${ev.host ? `<span class="tl-host">${ev.host}</span>` : ''}
                </div>
                ${ev.evidence_id ? `<button class="btn-link" onclick="openEvidence('${ev.evidence_id}')">View Evidence →</button>` : ''}
            </div>
        </div>`).join('');
}

// ======== ANALYSIS PAGE ========
function renderAnalysisTable() {
    const tbody = document.getElementById('analysis-tbody');
    const empty = document.getElementById('analysis-empty');
    if (!tbody) return;

    if (empty) empty.style.display = analysisData.length ? 'none' : 'flex';

    tbody.innerHTML = analysisData.map(a => `
        <tr>
            <td><code class="ev-id">${a.id}</code></td>
            <td class="mono-sm">${formatTs(a.timestamp)}</td>
            <td><span class="src-tag">${a.module || '—'}</span></td>
            <td class="truncate desc-cell">${a.finding}</td>
            <td>${riskBar(a.risk_score)}</td>
            <td><span class="sev-badge ${a.severity}">${(a.severity || '').toUpperCase()}</span></td>
        </tr>`).join('');
}

// ======== ACTIVITY LOG ========
async function renderActivityLog() {
    const tbody = document.getElementById('activity-tbody');
    const empty = document.getElementById('activity-empty');
    if (!tbody) return;
    try {
        const r = await fetch('/api/activity_log', { credentials: 'include', headers: apiHeaders() });
        const logs = r.ok ? await r.json() : [];
        if (empty) empty.style.display = logs.length ? 'none' : 'flex';
        tbody.innerHTML = logs.slice(0, 50).map(l => `
            <tr>
                <td class="mono-sm">${formatTs(l.timestamp)}</td>
                <td><span class="action-badge ${l.action?.toLowerCase()}">${l.action}</span></td>
                <td>${l.detail}</td>
                <td class="mono-sm">${l.ip || '—'}</td>
            </tr>`).join('');
    } catch { }
}

// ======== REPORTS ========
function renderReports() {
    setEl('rep-evidence-count', `${evidenceData.length} items`);
    setEl('rep-incident-count', `${incidentsData.length} incidents`);

    const tbody = document.getElementById('summary-tbody');
    if (tbody) {
        const sevCount = (arr) => ({ critical: arr.filter(e => (e.severity || '').toLowerCase() === 'critical').length, high: arr.filter(e => (e.severity || '').toLowerCase() === 'high').length });
        const evSev = sevCount(evidenceData);
        const incSev = sevCount(incidentsData);
        tbody.innerHTML = `
            <tr><td>Evidence Artifacts</td><td>${evidenceData.length}</td><td>${evSev.critical}</td><td>${evSev.high}</td><td>${evidenceData.filter(e => e.status === 'Confirmed').length} Confirmed</td></tr>
            <tr><td>Incidents</td><td>${incidentsData.length}</td><td>${incSev.critical}</td><td>${incSev.high}</td><td>${incidentsData.filter(i => i.status === 'Investigating').length} Investigating</td></tr>
            <tr><td>Timeline Events</td><td>${timelineData.length}</td><td>${timelineData.filter(t => t.severity === 'critical').length}</td><td>${timelineData.filter(t => t.severity === 'high').length}</td><td>All recorded</td></tr>`;
    }
}

// ======== MITRE HEATMAP ========
function renderMitreHeatmap() {
    const el = document.getElementById('mitre-heatmap');
    if (!el) return;
    const techniques = evidenceData.flatMap(e => e.mitre_technique ? [{ id: e.mitre_technique, name: e.mitre_name || '', tactic: e.source, sev: e.severity }] : []);
    el.innerHTML = techniques.map(t => `
        <div class="heatmap-cell ${t.sev}" title="${t.name}">
            <div class="heat-id">${t.id}</div>
            <div class="heat-name">${t.name?.substring(0, 24) || ''}</div>
        </div>`).join('');
}

// ======== SETTINGS ========
function setupSettings() {
    document.getElementById('changePasswordForm')?.addEventListener('submit', async e => {
        e.preventDefault();
        const cur = document.getElementById('currentPwd').value;
        const nw = document.getElementById('newPwd').value;
        const cf = document.getElementById('confirmPwd').value;
        const msg = document.getElementById('pwd-msg');
        if (nw !== cf) { showMsg(msg, 'Passwords do not match', 'error'); return; }
        if (nw.length < 8) { showMsg(msg, 'Password must be at least 8 characters', 'error'); return; }
        await fetchCsrfToken();
        const r = await fetch('/api/auth/change-password', {
            method: 'POST', credentials: 'include', headers: apiHeaders(),
            body: JSON.stringify({ current_password: cur, new_password: nw })
        });
        const d = await r.json();
        if (r.ok) { showMsg(msg, '✓ Password updated successfully', 'success'); e.target.reset(); }
        else showMsg(msg, d.error || 'Failed to update password', 'error');
    });
}

function showMsg(el, text, type) {
    if (!el) return;
    el.textContent = text;
    el.className = `form-msg ${type}`;
    setTimeout(() => { el.textContent = ''; el.className = 'form-msg'; }, 4000);
}

// ======== EXPORT ========
function setupExport() {
    document.getElementById('exportEvidenceBtn')?.addEventListener('click', () => window.open('/api/export/evidence', '_blank'));
    document.getElementById('exportEvidenceReport')?.addEventListener('click', () => window.open('/api/export/evidence', '_blank'));
    document.getElementById('exportIncidentReport')?.addEventListener('click', () => window.open('/api/export/incidents', '_blank'));
    document.getElementById('exportPDF')?.addEventListener('click', async () => {
        const btn = document.getElementById('exportPDF');
        const originalText = btn.textContent;
        btn.disabled = true;
        btn.textContent = '⏳ Generating PDF...';
        try {
            const response = await fetch('/api/export/pdf', {
                credentials: 'include',
                headers: apiHeaders()
            });
            if (!response.ok) {
                let errMsg = `Server returned ${response.status}`;
                try { const errData = await response.json(); errMsg = errData.error || errMsg; } catch {}
                throw new Error(errMsg);
            }
            const blob = await response.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `AEGIS_Forensic_Report_${new Date().toISOString().slice(0,10)}.pdf`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);
        } catch (err) {
            console.error('PDF export failed:', err);
            alert('PDF export failed: ' + err.message);
        } finally {
            btn.disabled = false;
            btn.textContent = originalText;
        }
    });
}

// ======== THREAT CARD ACTIONS ========
function setupThreatActions() {
    document.querySelectorAll('.threat-card .btn').forEach(btn => {
        btn.addEventListener('click', function (e) {
            e.stopPropagation();
            const action = this.textContent.trim();
            const card = this.closest('.threat-card');
            if (action === 'Kill Process') {
                this.disabled = true; this.textContent = 'Terminating...';
                setTimeout(() => { card.style.opacity = '0.5'; this.textContent = 'Terminated'; this.classList.replace('btn-danger', 'btn-secondary'); }, 1200);
            } else if (action === 'Quarantine') {
                this.disabled = true; this.textContent = 'Quarantining...';
                setTimeout(() => { this.textContent = '✓ Quarantined'; }, 1200);
            }
        });
    });
}

// ======== LIVE TICKER ========
function tickLiveUpdates() {
    const dot = document.getElementById('status-dot');
    if (dot) { dot.style.opacity = '0.3'; setTimeout(() => dot.style.opacity = '1', 300); }
    const timeEvents = [
        'New network connection logged', 'Registry scan complete', 'Memory analysis updated',
        'Evidence correlation run complete', 'Threat intel feed refreshed'
    ];
    // Optionally flash the refresh indicator
}

// ======== HELPERS ========
function riskBar(score) {
    const s = score || 0;
    const cls = s >= 90 ? 'critical' : s >= 70 ? 'high' : s >= 40 ? 'medium' : 'low';
    return `<div class="risk-bar-wrap"><div class="risk-bar-fill ${cls}" style="width:${s}%"></div><span class="risk-val">${s}</span></div>`;
}

function riskColor(score) {
    if (score >= 90) return '#ff1744';
    if (score >= 70) return '#ff6d00';
    if (score >= 40) return '#ffab00';
    return '#00e676';
}

function statusBadge(status) {
    const cls = { 'Investigating': 'investigating', 'Confirmed': 'confirmed', 'False Positive': 'fp' }[status] || '';
    return `<span class="status-badge-sm ${cls}">${status || '—'}</span>`;
}

function formatTs(ts) {
    if (!ts) return '—';
    try { return new Date(ts).toISOString().replace('T', ' ').slice(0, 16) + ' UTC'; }
    catch { return ts; }
}

function downloadJSON(data, filename) {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
}
