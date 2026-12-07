/* CryptoGuard Audit Frontend Logic */

const state = {
  overview: null,
  exchanges: [],
  selectedSlug: 'coindcx',
  charts: {
    overviewBar: null,
    roc: null,
    deltaGauge: null,
    detailPillar: null,
  },
};

function fmtUsd(val) {
  if (!val) return '$0';
  if (val >= 1e6) return `$${(val / 1e6).toFixed(2)}M`;
  if (val >= 1e3) return `$${(val / 1e3).toFixed(1)}K`;
  return `$${val.toFixed(0)}`;
}

async function apiJson(url, opts = {}) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

/* ---------------- Tab Navigation ---------------- */
function switchTab(tabName) {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('hidden', panel.id !== `tab-${tabName}`);
  });
}

document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

/* ---------------- Overview Tab ---------------- */
async function loadOverview() {
  const data = await apiJson('/api/analytics/overview');
  state.overview = data;
  state.exchanges = data.exchanges;

  // KPI cards
  document.getElementById('kpi-delta-cg').textContent = `${data.mean_Delta_CG_Scalar.toFixed(3)} / ${data.mean_Delta_CG_L2.toFixed(3)}`;
  document.getElementById('kpi-m-audit').textContent = data.M_audit.toFixed(4);
  document.getElementById('kpi-entropy-sub').textContent = `H(S|C)=${data.H_S_given_C_bits} / H(S)=${data.H_S_bits} bits`;
  const fcrDisplay = data.FCR.fcr_exact !== null ? `${data.FCR.fcr_exact.toFixed(2)}x` : `${data.FCR.fcr_smoothed.toFixed(2)}x (smooth)`;
  document.getElementById('kpi-fcr').textContent = fcrDisplay;
  document.getElementById('kpi-fcr-sub').textContent = `P(C=1|vuln)=${data.FCR.p_c_given_vuln} vs ${data.FCR.p_c_given_resil}`;
  document.getElementById('kpi-roc').textContent = `${data.roc.paper_auc ?? 'N/A'} vs ${data.roc.grounded_auc ?? 'N/A'}`;
  document.getElementById('kpi-loss').textContent = fmtUsd(data.total_verified_loss_usd);
  document.getElementById('kpi-incidents-sub').textContent = `${data.total_incidents} multi-source verified incidents`;

  renderOverviewBarChart(data.exchanges);
  renderRocChart(data.roc);
  renderOverviewTable(data.exchanges);
  populateExchangeSelectors(data.exchanges);
}

function renderOverviewBarChart(exchanges) {
  const ctx = document.getElementById('overviewBarChart');
  if (state.charts.overviewBar) state.charts.overviewBar.destroy();
  state.charts.overviewBar = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: exchanges.map((e) => e.name),
      datasets: [
        {
          label: 'Layer 1 Paper Score (S_comp)',
          data: exchanges.map((e) => e.S_comp),
          backgroundColor: 'rgba(59, 130, 246, 0.78)',
          borderColor: 'rgb(59, 130, 246)',
          borderWidth: 1,
          borderRadius: 4,
        },
        {
          label: 'Layer 2 Grounded Score (S_resil)',
          data: exchanges.map((e) => e.S_resil),
          backgroundColor: 'rgba(16, 185, 129, 0.78)',
          borderColor: 'rgb(16, 185, 129)',
          borderWidth: 1,
          borderRadius: 4,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: { min: 0, max: 105, grid: { color: '#1f2937' }, ticks: { color: '#9ca3af' } },
        x: { grid: { display: false }, ticks: { color: '#d1d5db' } },
      },
      plugins: { legend: { labels: { color: '#e5e7eb' } } },
    },
  });
}

function renderRocChart(roc) {
  const ctx = document.getElementById('rocChart');
  if (state.charts.roc) state.charts.roc.destroy();
  const paperPts = (roc.paper_curve || []).map((p) => ({ x: p.fpr, y: p.tpr }));
  const groundedPts = (roc.grounded_curve || []).map((p) => ({ x: p.fpr, y: p.tpr }));
  state.charts.roc = new Chart(ctx, {
    type: 'line',
    data: {
      datasets: [
        {
          label: `Grounded CBOM+BCMS (AUC=${roc.grounded_auc ?? '-'})`,
          data: groundedPts,
          borderColor: 'rgb(16, 185, 129)',
          backgroundColor: 'rgba(16, 185, 129, 0.2)',
          tension: 0,
          fill: false,
          pointRadius: 4,
        },
        {
          label: `Paper Checklist (AUC=${roc.paper_auc ?? '-'})`,
          data: paperPts,
          borderColor: 'rgb(244, 63, 94)',
          borderDash: [4, 4],
          tension: 0,
          fill: false,
          pointRadius: 4,
        },
        {
          label: 'Random Baseline (0.50)',
          data: [{ x: 0, y: 0 }, { x: 1, y: 1 }],
          borderColor: '#4b5563',
          borderDash: [2, 4],
          pointRadius: 0,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: { type: 'linear', min: 0, max: 1, title: { display: true, text: 'FPR', color: '#9ca3af' }, grid: { color: '#1f2937' }, ticks: { color: '#9ca3af' } },
        y: { min: 0, max: 1.05, title: { display: true, text: 'TPR', color: '#9ca3af' }, grid: { color: '#1f2937' }, ticks: { color: '#9ca3af' } },
      },
      plugins: { legend: { labels: { color: '#e5e7eb', boxWidth: 12, font: { size: 11 } } } },
    },
  });
}

function renderOverviewTable(exchanges) {
  const tbody = document.getElementById('overview-table-body');
  tbody.innerHTML = exchanges.map((ex) => {
    const gapPct = Math.min(100, Math.round(ex.Delta_CG_Scalar * 100));
    const liabBadge = ex.safe_harbor_active
      ? `<span class="px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-700/50 text-xs">${ex.liability_status}</span>`
      : `<span class="px-2 py-0.5 rounded bg-rose-950 text-rose-300 border border-rose-700/50 text-xs font-semibold">${ex.liability_status}</span>`;

    const zkpBadge = ex.zkp_verified === true
      ? `<span class="text-emerald-400 font-medium">PASS (+${ex.zkp_score_delta})</span>`
      : ex.zkp_verified === false
        ? `<span class="text-rose-400 font-medium">FAIL (${ex.zkp_score_delta})</span>`
        : `<span class="text-gray-500">Pending</span>`;

    const sunsetColor = ex.sunset_status.startsWith('REVOKED')
      ? 'text-rose-400'
      : ex.sunset_status.startsWith('WARN')
        ? 'text-amber-400'
        : 'text-emerald-400';

    return `
      <tr class="hover:bg-gray-900/70 cursor-pointer transition" data-slug="${ex.slug}">
        <td class="py-3 px-3">
          <div class="font-semibold text-white">${ex.name}</div>
          <div class="text-xs text-gray-400">${ex.legal_entity}</div>
        </td>
        <td class="py-3 px-3 font-mono text-blue-300">${ex.S_comp.toFixed(1)}</td>
        <td class="py-3 px-3 font-mono ${ex.S_resil < 75 ? 'text-rose-400 font-bold' : 'text-emerald-300'}">${ex.S_resil.toFixed(1)}</td>
        <td class="py-3 px-3 w-36">
          <div class="flex items-center gap-2">
            <div class="flex-1 h-2 bg-gray-800 rounded-full overflow-hidden">
              <div class="h-full bg-amber-400" style="width:${gapPct}%"></div>
            </div>
            <span class="font-mono text-xs text-amber-300">${ex.Delta_CG_Scalar.toFixed(2)}</span>
          </div>
        </td>
        <td class="py-3 px-3 text-xs">
          <div class="${sunsetColor} font-medium">${ex.tls_version || 'N/A'} (${ex.tech_crypto_score ?? '-'})</div>
          <div class="text-gray-500">${ex.sunset_status.replaceAll('_', ' ')}</div>
        </td>
        <td class="py-3 px-3 text-xs">${zkpBadge}</td>
        <td class="py-3 px-3">${liabBadge}</td>
      </tr>`;
  }).join('');

  tbody.querySelectorAll('tr').forEach((tr) => {
    tr.addEventListener('click', () => {
      state.selectedSlug = tr.dataset.slug;
      document.getElementById('detail-exchange-select').value = state.selectedSlug;
      switchTab('detail');
      loadExchangeDetail(state.selectedSlug);
    });
  });
}

function populateExchangeSelectors(exchanges) {
  const detailSel = document.getElementById('detail-exchange-select');
  const zkpSel = document.getElementById('zkp-exchange-select');
  const options = exchanges.map((e) => `<option value="${e.slug}">${e.name}</option>`).join('');
  detailSel.innerHTML = options;
  zkpSel.innerHTML = options;
  detailSel.value = state.selectedSlug;
}

/* ---------------- Exchange Detail Tab ---------------- */
async function loadExchangeDetail(slug) {
  state.selectedSlug = slug;
  const [detail, heatmap] = await Promise.all([
    apiJson(`/api/exchanges/${slug}`),
    apiJson('/api/layer2/bcms-heatmap'),
  ]);
  const s = detail.summary;

  document.getElementById('detail-scomp').textContent = s.S_comp.toFixed(1);
  document.getElementById('detail-sresil').textContent = s.S_resil.toFixed(1);
  document.getElementById('detail-delta-val').textContent = s.Delta_CG_Scalar.toFixed(3);
  document.getElementById('cbom-host-input').value = s.api_host;

  const badge = document.getElementById('detail-liability-badge');
  badge.textContent = s.liability_status;
  badge.className = s.safe_harbor_active
    ? 'text-xs font-semibold px-3 py-1.5 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-700/50'
    : 'text-xs font-semibold px-3 py-1.5 rounded-full bg-rose-950 text-rose-300 border border-rose-700/50';

  renderDeltaGauge(s.Delta_CG_Scalar);
  renderDetailPillarChart(s);
  renderRedFlags(detail.red_flags, s);
  renderCbomPanel(detail.latest_cbom);
  renderBcmsHeatmap(heatmap);
  renderIncidentTimeline(detail.incidents);
}

function renderDeltaGauge(deltaScalar) {
  const ctx = document.getElementById('deltaGaugeChart');
  if (state.charts.deltaGauge) state.charts.deltaGauge.destroy();
  const val = Math.min(1, Math.max(0, deltaScalar));
  state.charts.deltaGauge = new Chart(ctx, {
    type: 'doughnut',
    data: {
      datasets: [{
        data: [val, 1 - val],
        backgroundColor: [val > 0.3 ? '#f59e0b' : '#10b981', '#1f2937'],
        borderWidth: 0,
      }],
    },
    options: {
      rotation: -90,
      circumference: 180,
      cutout: '74%',
      plugins: { legend: { display: false }, tooltip: { enabled: false } },
    },
  });
}

function renderDetailPillarChart(s) {
  const ctx = document.getElementById('detailPillarChart');
  if (state.charts.detailPillar) state.charts.detailPillar.destroy();
  state.charts.detailPillar = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: ['P1 Legitimacy', 'P2 Op. Risk', 'P3 Liability', 'P4 Disclosure'],
      datasets: [
        {
          label: 'L1 Paper',
          data: [s.S_comp_P1, s.S_comp_P2, s.S_comp_P3, s.S_comp_P4],
          backgroundColor: 'rgba(59, 130, 246, 0.78)',
        },
        {
          label: 'L2 Grounded',
          data: [s.S_resil_P1, s.S_resil_P2, s.S_resil_P3, s.S_resil_P4],
          backgroundColor: 'rgba(16, 185, 129, 0.78)',
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: { min: 0, max: 105, grid: { color: '#1f2937' }, ticks: { color: '#9ca3af' } },
        x: { grid: { display: false }, ticks: { color: '#d1d5db', font: { size: 11 } } },
      },
      plugins: { legend: { labels: { color: '#e5e7eb' } } },
    },
  });
}

function renderRedFlags(flags, summary) {
  const box = document.getElementById('detail-red-flags');
  let html = '';
  if (!summary.safe_harbor_active && summary.revoking_bcms_controls.length) {
    html += `
      <div class="p-2.5 rounded-lg bg-rose-950/70 border border-rose-700/60 text-rose-200">
        <div class="font-bold">SAFE HARBOR REVOKED (Loss Attributable)</div>
        <div>Force Majeure disclaimer overridden due to Primary BCMS gaps: <strong>${summary.revoking_bcms_controls.join(', ')}</strong> (${summary.implicated_incidents.join(', ')})</div>
      </div>`;
  }
  if (!flags.length) {
    html += `<div class="text-gray-400">No adverse liability red flags recorded.</div>`;
  } else {
    html += flags.map((f) => {
      const cls = f.severity === 'CRITICAL' ? 'border-rose-700/60 bg-rose-950/40 text-rose-200' : 'border-amber-700/50 bg-amber-950/30 text-amber-200';
      return `<div class="p-2 rounded border ${cls}"><strong>[${f.severity}] ${f.criterion_id}</strong>: ${f.title}</div>`;
    }).join('');
  }
  box.innerHTML = html;
}

function renderCbomPanel(cbomData) {
  const cards = document.getElementById('cbom-summary-cards');
  const viewer = document.getElementById('cbom-json-viewer');
  if (!cbomData) {
    cards.innerHTML = '<div class="text-gray-400">No CBOM scan recorded yet.</div>';
    viewer.textContent = '';
    return;
  }
  cards.innerHTML = `
    <div class="bg-gray-950 border border-gray-800 rounded p-2.5"><div class="text-gray-400">TLS / KEX</div><div class="font-semibold text-white">${cbomData.tls_version} (${cbomData.key_exchange})</div></div>
    <div class="bg-gray-950 border border-gray-800 rounded p-2.5"><div class="text-gray-400">Cert Key</div><div class="font-semibold text-white">${cbomData.cert_algorithm}-${cbomData.cert_key_bits}</div></div>
    <div class="bg-gray-950 border border-gray-800 rounded p-2.5"><div class="text-gray-400">Tech Score</div><div class="font-semibold text-blue-400">${cbomData.tech_crypto_score}/100</div></div>
    <div class="bg-gray-950 border border-gray-800 rounded p-2.5"><div class="text-gray-400">PQC Status</div><div class="font-semibold ${cbomData.quantum_vulnerable ? 'text-amber-400' : 'text-emerald-400'}">${cbomData.quantum_vulnerable ? 'Quantum-Vulnerable' : 'PQC-Hybrid Ready'}</div></div>
    <div class="bg-gray-950 border border-gray-800 rounded p-2.5"><div class="text-gray-400">Mode / Headers</div><div class="font-semibold text-gray-200">${cbomData.scan_mode} | HSTS:${cbomData.hsts_enabled ? 'Y' : 'N'} CSP:${cbomData.csp_enabled ? 'Y' : 'N'}</div></div>
  `;
  viewer.textContent = JSON.stringify(cbomData.cbom, null, 2);
}

function renderBcmsHeatmap(rows) {
  const tbl = document.getElementById('bcms-heatmap-table');
  if (!rows.length) return;
  const exSlugs = Object.keys(rows[0].by_exchange);
  const headers = exSlugs.map((slug) => `<th class="py-2 px-2 text-center">${rows[0].by_exchange[slug].name}</th>`).join('');
  const body = rows.map((r) => {
    const cells = exSlugs.map((slug) => {
      const cell = r.by_exchange[slug];
      if (cell.status === 'P') {
        return `<td class="py-1.5 px-2 text-center"><span class="inline-block w-7 py-0.5 rounded bg-rose-600/80 text-white font-bold">P${cell.primary > 1 ? cell.primary : ''}</span></td>`;
      }
      if (cell.status === 'S') {
        return `<td class="py-1.5 px-2 text-center"><span class="inline-block w-7 py-0.5 rounded bg-amber-500/30 text-amber-300 border border-amber-500/40">S${cell.secondary > 1 ? cell.secondary : ''}</span></td>`;
      }
      return `<td class="py-1.5 px-2 text-center text-gray-600">-</td>`;
    }).join('');
    return `<tr class="border-t border-gray-800/70 hover:bg-gray-900/50">
      <td class="py-1.5 px-2 font-mono text-blue-300 whitespace-nowrap">${r.bcms_id}</td>
      <td class="py-1.5 px-2 text-gray-300">${r.description}</td>
      ${cells}
      <td class="py-1.5 px-2 text-center font-mono text-gray-400">${r.primary_count}/${r.total_implicated}</td>
    </tr>`;
  }).join('');

  tbl.innerHTML = `
    <thead><tr class="border-b border-gray-800 text-gray-400 uppercase"><th class="py-2 px-2">ID</th><th class="py-2 px-2">Control</th>${headers}<th class="py-2 px-2 text-center">P/Tot</th></tr></thead>
    <tbody>${body}</tbody>`;
}

function renderIncidentTimeline(incidents) {
  const box = document.getElementById('detail-incidents');
  if (!incidents.length) {
    box.innerHTML = '<div class="text-sm text-emerald-400 bg-emerald-950/30 border border-emerald-800/40 rounded-lg p-3">Zero verified 2024–2026 security or enforcement incidents recorded.</div>';
    return;
  }
  box.innerHTML = incidents.map((inc) => {
    const bcmsTags = inc.bcms_mappings.map((m) => {
      const cls = m.relevance === 'P' ? 'bg-rose-900/70 text-rose-200 border-rose-700' : 'bg-amber-900/40 text-amber-200 border-amber-700/50';
      return `<span class="px-1.5 py-0.5 rounded border text-[11px] ${cls}">${m.bcms_id} (${m.relevance})</span>`;
    }).join(' ');
    const srcLinks = inc.sources.map((s, idx) => `<a href="${s}" target="_blank" class="text-blue-400 hover:underline">[Source ${idx + 1}]</a>`).join(' ');
    return `
      <div class="bg-gray-950 border border-gray-800 rounded-lg p-3.5 space-y-1.5 text-xs">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <span class="font-bold text-white">${inc.incident_code} — ${inc.category}</span>
          <span class="text-gray-400">${inc.date} | Loss: <strong class="text-rose-300">${fmtUsd(inc.loss_usd_est)}</strong></span>
        </div>
        <p class="text-gray-300">${inc.primary_vector}</p>
        <p class="text-gray-400">Disclosure: ${inc.disclosure_behavior || 'N/A'}</p>
        <div class="flex flex-wrap gap-1 pt-1">${bcmsTags}</div>
        <div class="pt-1 text-[11px] text-gray-400">Verified Sources (${inc.sources.length}): ${srcLinks}</div>
      </div>`;
  }).join('');
}

document.getElementById('detail-exchange-select').addEventListener('change', (e) => {
  loadExchangeDetail(e.target.value);
});

document.getElementById('btn-run-cbom').addEventListener('click', async () => {
  const btn = document.getElementById('btn-run-cbom');
  const host = document.getElementById('cbom-host-input').value.trim();
  if (!host) return;
  btn.disabled = true;
  btn.textContent = 'Scanning...';
  try {
    const res = await apiJson('/api/layer2/scan-cbom', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ hostname: host, exchange_slug: state.selectedSlug, allow_simulated_fallback: true }),
    });
    renderCbomPanel(res);
    await loadOverview();
  } catch (err) {
    alert(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Run Live CBOM Scan';
  }
});

document.getElementById('incident-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const msgEl = document.getElementById('inc-form-msg');
  msgEl.textContent = 'Verifying sources...';
  const bcmsRaw = document.getElementById('inc-bcms').value.split(',').map((s) => s.trim()).filter(Boolean);
  try {
    const res = await apiJson('/api/layer2/incidents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        exchange_slug: state.selectedSlug,
        date: document.getElementById('inc-date').value.trim(),
        category: document.getElementById('inc-category').value.trim(),
        loss_usd_est: parseFloat(document.getElementById('inc-loss').value || '0'),
        primary_vector: document.getElementById('inc-vector').value.trim(),
        source_urls: [
          document.getElementById('inc-src1').value.trim(),
          document.getElementById('inc-src2').value.trim(),
        ],
        bcms_primary: bcmsRaw,
        p2_ded: 15,
      }),
    });
    msgEl.className = 'text-xs text-emerald-400';
    msgEl.textContent = res.message;
    await loadExchangeDetail(state.selectedSlug);
    await loadOverview();
  } catch (err) {
    msgEl.className = 'text-xs text-rose-400';
    msgEl.textContent = err.message;
  }
});

/* ---------------- Layer 1 T&C Analyzer Tab ---------------- */
document.getElementById('l1-sample-select').addEventListener('change', async (e) => {
  const slug = e.target.value;
  if (!slug) return;
  try {
    const data = await apiJson(`/api/layer1/samples/${slug}`);
    document.getElementById('l1-text-input').value = data.text;
  } catch (err) {
    alert(err.message);
  }
});

document.getElementById('l1-file-input').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  document.getElementById('l1-text-input').value = await file.text();
});

document.getElementById('btn-run-l1').addEventListener('click', async () => {
  const text = document.getElementById('l1-text-input').value.trim();
  const url = document.getElementById('l1-url-input').value.trim();
  const btn = document.getElementById('btn-run-l1');
  btn.disabled = true;
  btn.textContent = 'Analyzing...';
  try {
    const res = await apiJson('/api/layer1/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: text || null, url: url || null, source_label: url || 'Custom Policy Text' }),
    });
    renderLayer1Results(res);
  } catch (err) {
    alert(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Analyze 85 Criteria';
  }
});

function renderLayer1Results(res) {
  document.getElementById('l1-results-panel').classList.remove('hidden');
  document.getElementById('l1-score-cards').innerHTML = `
    <div class="card p-3"><div class="text-xs text-gray-400">Overall S<sub>comp</sub></div><div class="text-xl font-bold text-blue-400">${res.s_comp}</div></div>
    <div class="card p-3"><div class="text-xs text-gray-400">Statutory (53)</div><div class="text-xl font-bold text-white">${res.s_comp_statutory53}%</div></div>
    <div class="card p-3"><div class="text-xs text-gray-400">Practice (32)</div><div class="text-xl font-bold text-white">${res.s_comp_practice32}%</div></div>
    <div class="card p-3"><div class="text-xs text-gray-400">P1 Legitimacy</div><div class="text-xl font-bold text-emerald-400">${res.pillar_scores.P1}%</div></div>
    <div class="card p-3"><div class="text-xs text-gray-400">P2 Op. Risk</div><div class="text-xl font-bold text-amber-400">${res.pillar_scores.P2}%</div></div>
    <div class="card p-3"><div class="text-xs text-gray-400">P3 Liab / P4 Disc</div><div class="text-xl font-bold text-rose-400">${res.pillar_scores.P3}% / ${res.pillar_scores.P4}%</div></div>
  `;
  const flagsBox = document.getElementById('l1-red-flags');
  flagsBox.innerHTML = res.red_flags.length
    ? res.red_flags.map((f) => `<div class="p-2.5 rounded bg-rose-950/40 border border-rose-700/50 text-rose-200"><div class="font-bold">[${f.severity}] ${f.criterion_id} — ${f.title}</div><div class="text-gray-300 mt-1 italic">"${f.excerpt}"</div></div>`).join('')
    : '<div class="text-emerald-400">No critical adverse red flags matched in text.</div>';

  document.getElementById('l1-criteria-list').innerHTML = res.criteria_results.map((c) => {
    const badge = c.aligned ? '<span class="text-emerald-400 font-bold">✓</span>' : '<span class="text-rose-400 font-bold">✗</span>';
    return `<div class="flex items-center justify-between border-b border-gray-800/60 py-1"><span>${badge} <span class="font-mono text-gray-400">${c.criterion_id}</span> ${c.criterion_name}</span><span class="text-[11px] text-gray-500">${c.detection_method}</span></div>`;
  }).join('');
}

/* ---------------- Tier 2 ZKP Verifier Tab ---------------- */
const keyAgeSlider = document.getElementById('zkp-key-age');
const coldPctSlider = document.getElementById('zkp-cold-pct');
keyAgeSlider.addEventListener('input', () => { document.getElementById('lbl-key-age').textContent = keyAgeSlider.value; });
coldPctSlider.addEventListener('input', () => { document.getElementById('lbl-cold-pct').textContent = coldPctSlider.value; });

document.querySelectorAll('.zkp-preset').forEach((btn) => {
  btn.addEventListener('click', () => {
    const p = btn.dataset.preset;
    if (p === 'compliant') {
      keyAgeSlider.value = 95;
      coldPctSlider.value = 94.5;
      document.getElementById('zkp-sweep').checked = true;
      document.getElementById('zkp-pii').checked = true;
      document.getElementById('zkp-ebpf').checked = true;
      document.getElementById('zkp-tamper').checked = false;
    } else if (p === 'unocoin') {
      document.getElementById('zkp-exchange-select').value = 'unocoin';
      keyAgeSlider.value = 2920;
      coldPctSlider.value = 88.0;
      document.getElementById('zkp-sweep').checked = true;
      document.getElementById('zkp-pii').checked = true;
      document.getElementById('zkp-ebpf').checked = false;
      document.getElementById('zkp-tamper').checked = false;
    } else if (p === 'tamper') {
      keyAgeSlider.value = 95;
      coldPctSlider.value = 94.5;
      document.getElementById('zkp-sweep').checked = true;
      document.getElementById('zkp-pii').checked = true;
      document.getElementById('zkp-ebpf').checked = true;
      document.getElementById('zkp-tamper').checked = true;
    }
    document.getElementById('lbl-key-age').textContent = keyAgeSlider.value;
    document.getElementById('lbl-cold-pct').textContent = coldPctSlider.value;
  });
});

document.getElementById('btn-run-zkp').addEventListener('click', async () => {
  const btn = document.getElementById('btn-run-zkp');
  btn.disabled = true;
  btn.textContent = 'Proving & Verifying...';
  try {
    const res = await apiJson('/api/zkp/simulate?auto_verify=true&persist=true', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        exchange_slug: document.getElementById('zkp-exchange-select').value,
        scenario_label: 'interactive_demo',
        max_key_age_days: parseInt(keyAgeSlider.value, 10),
        cold_storage_pct: parseFloat(coldPctSlider.value),
        deposit_sweep_active: document.getElementById('zkp-sweep').checked,
        saas_pii_tokenized: document.getElementById('zkp-pii').checked,
        ebpf_tls13_enforced: document.getElementById('zkp-ebpf').checked,
        tamper_proof: document.getElementById('zkp-tamper').checked,
      }),
    });
    renderZkpResult(res);
    await loadOverview();
  } catch (err) {
    alert(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Generate & Verify ZKP';
  }
});

function renderZkpResult(res) {
  document.getElementById('zkp-result-panel').classList.remove('hidden');
  const v = res.verification;
  const badge = document.getElementById('zkp-verdict-badge');
  badge.textContent = v.verified ? 'ZKP VERIFIED (PASS)' : 'ZKP REJECTED (FAIL)';
  badge.className = v.verified
    ? 'px-3 py-1 rounded-full text-xs font-bold bg-emerald-950 text-emerald-300 border border-emerald-700'
    : 'px-3 py-1 rounded-full text-xs font-bold bg-rose-950 text-rose-300 border border-rose-700';

  const labels = {
    cbom_signature_valid: 'Internal CBOM HSM Attestation Signature',
    max_backup_key_age_days: 'PKCS#11 Backup Key Age <= 180 days (Range ZKP)',
    cold_storage_pct_x10: 'Cold-Storage Reserve Ratio >= 90.0% (Range ZKP)',
    deposit_sweep_active: 'Retired Deposit-Address Sweeper Active (Schnorr ZKP)',
    saas_pii_tokenized: 'Third-Party SaaS PII Tokenized (Schnorr ZKP)',
    ebpf_tls13_enforced: 'eBPF Internal mTLS 1.3 Enforced (Schnorr ZKP)',
  };
  document.getElementById('zkp-checks-list').innerHTML = Object.entries(v.checks).map(([k, ok]) => `
    <div class="flex items-center justify-between p-2 rounded border ${ok ? 'border-emerald-800/50 bg-emerald-950/30' : 'border-rose-800/50 bg-rose-950/40'}">
      <span>${labels[k] || k}</span>
      <span class="font-bold ${ok ? 'text-emerald-400' : 'text-rose-400'}">${ok ? 'PASS' : 'FAIL'}</span>
    </div>`).join('');

  const m = res.updated_exchange_metrics;
  document.getElementById('zkp-updated-score').textContent = m
    ? `${m.S_resil_zkp_adjusted} (base ${m.S_resil} ${v.grounded_score_delta >= 0 ? '+' : ''}${v.grounded_score_delta})`
    : '--';

  const preview = {
    agent_id: res.prover_bundle.agent_id,
    internal_cbom_signature: res.prover_bundle.internal_cbom_signature,
    internal_cbom: res.prover_bundle.internal_cbom,
    pedersen_commitments_sample: {
      max_backup_key_age_days: res.prover_bundle.commitments.max_backup_key_age_days.commitment,
      cold_storage_pct_x10: res.prover_bundle.commitments.cold_storage_pct_x10.commitment,
    },
  };
  document.getElementById('zkp-json-viewer').textContent = JSON.stringify(preview, null, 2);
}

document.getElementById('btn-refresh-overview').addEventListener('click', loadOverview);

// Initial Boot
(async () => {
  await loadOverview();
  await loadExchangeDetail(state.selectedSlug);
})();
