// VulnHunter Web — vanilla JS, no framework.

const els = {
  tabs: document.querySelectorAll('.tab'),
  panes: document.querySelectorAll('.tab-pane'),
  dropzone: document.getElementById('dropzone'),
  fileInput: document.getElementById('file-input'),
  zipzone: document.getElementById('zipzone'),
  zipInput: document.getElementById('zip-input'),
  pasteArea: document.getElementById('paste-area'),
  pasteFilename: document.getElementById('paste-filename'),
  btnPasteScan: document.getElementById('btn-paste-scan'),
  results: document.getElementById('results'),
  emptyState: document.getElementById('empty-state'),
  rTarget: document.getElementById('r-target'),
  rTotal: document.getElementById('r-total'),
  rCounts: document.getElementById('r-counts'),
  findingsList: document.getElementById('findings-list'),
  btnExplainAll: document.getElementById('btn-explain-all'),
  aiStatus: document.getElementById('ai-status'),
  toast: document.getElementById('toast'),
};

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}

function toast(msg, isError = false) {
  els.toast.textContent = msg;
  els.toast.classList.remove('hidden');
  els.toast.classList.toggle('err', isError);
  clearTimeout(toast._t);
  toast._t = setTimeout(() => els.toast.classList.add('hidden'), 3500);
}

// ---------------- Tabs ----------------
els.tabs.forEach(t => {
  t.addEventListener('click', () => {
    els.tabs.forEach(x => x.classList.remove('active'));
    els.panes.forEach(p => p.classList.remove('active'));
    t.classList.add('active');
    document.getElementById('pane-' + t.dataset.tab).classList.add('active');
  });
});

// ---------------- AI status ----------------
async function probeAi() {
  try {
    const r = await fetch('/healthz');
    const j = await r.json();
    if (j.ai_enabled) {
      els.aiStatus.textContent = 'online';
      els.aiStatus.classList.add('online');
    } else {
      els.aiStatus.textContent = 'offline (no API key)';
      els.aiStatus.classList.add('offline');
    }
  } catch {
    els.aiStatus.textContent = 'unreachable';
    els.aiStatus.classList.add('offline');
  }
}

// ---------------- File / drop handlers ----------------
function bindDropzone(zoneEl, inputEl, handler) {
  zoneEl.addEventListener('click', () => inputEl.click());
  inputEl.addEventListener('change', () => {
    if (inputEl.files.length) handler(inputEl.files[0]);
  });
  ['dragenter', 'dragover'].forEach(ev =>
    zoneEl.addEventListener(ev, e => { e.preventDefault(); zoneEl.classList.add('dragover'); })
  );
  ['dragleave', 'drop'].forEach(ev =>
    zoneEl.addEventListener(ev, e => { e.preventDefault(); zoneEl.classList.remove('dragover'); })
  );
  zoneEl.addEventListener('drop', e => {
    if (e.dataTransfer.files.length) handler(e.dataTransfer.files[0]);
  });
}

bindDropzone(els.dropzone, els.fileInput, async file => {
  if (!file.name.toLowerCase().endsWith('.py')) {
    toast('Only .py files are accepted.', true); return;
  }
  await scanFile(file);
});

bindDropzone(els.zipzone, els.zipInput, async file => {
  if (!file.name.toLowerCase().endsWith('.zip')) {
    toast('Expected a .zip file.', true); return;
  }
  await scanZip(file);
});

els.btnPasteScan.addEventListener('click', scanSnippet);

// ---------------- API calls ----------------
async function scanFile(file) {
  const fd = new FormData();
  fd.append('file', file);
  await runScan('/api/scan/file', { method: 'POST', body: fd }, file.name);
}

async function scanZip(file) {
  const fd = new FormData();
  fd.append('file', file);
  await runScan('/api/scan/zip', { method: 'POST', body: fd }, file.name);
}

async function scanSnippet() {
  const code = els.pasteArea.value;
  const filename = els.pasteFilename.value || 'snippet.py';
  if (!code.trim()) { toast('Paste some code first.', true); return; }
  await runScan('/api/scan/snippet', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ code, filename }),
  }, filename);
}

async function runScan(url, opts, label) {
  els.findingsList.innerHTML = `<div class="muted">Scanning ${escapeHtml(label)}…</div>`;
  els.results.classList.remove('hidden');
  els.emptyState.classList.add('hidden');
  els.rTarget.textContent = label;
  els.rTotal.textContent = '';
  els.rCounts.textContent = '';
  try {
    const r = await fetch(url, opts);
    if (!r.ok) {
      const txt = await r.text();
      let msg;
      try { msg = JSON.parse(txt).error || txt; } catch { msg = txt; }
      throw new Error(msg);
    }
    const j = await r.json();
    renderResults(j);
  } catch (e) {
    els.findingsList.innerHTML = `<div class="finding sev-high">
      <div class="f-msg">Scan failed: ${escapeHtml(e.message)}</div></div>`;
    toast(`Scan failed: ${e.message}`, true);
  }
}

// ---------------- Rendering ----------------
function renderResults(j) {
  els.rTarget.textContent = j.target;
  els.rTotal.textContent = j.total;
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  els.rCounts.innerHTML = order
    .filter(s => (j.summary[s] || 0) > 0)
    .map(s => `<span class="pill ${s}">${s.toUpperCase()} ${j.summary[s]}</span>`)
    .join('');

  if (!j.findings.length) {
    els.findingsList.innerHTML = `<div class="finding sev-info">
      <div class="f-msg">✅ No issues detected. Either the file is clean or it doesn't trigger any built-in rule.</div></div>`;
    return;
  }
  els.findingsList.innerHTML = j.findings.map(renderFinding).join('');

  // Wire up "Ask AI" buttons
  els.findingsList.querySelectorAll('.btn-explain').forEach(btn => {
    btn.addEventListener('click', () => explainFinding(parseInt(btn.dataset.idx, 10), j.findings[parseInt(btn.dataset.idx, 10)]));
  });
}

function renderFinding(f, idx) {
  const sev = f.severity;
  const cweUrl = f.cwe && f.cwe.startsWith('CWE-')
    ? `https://cwe.mitre.org/data/definitions/${f.cwe.replace('CWE-', '')}` : '#';
  return `
    <article class="finding sev-${sev}" data-idx="${idx}">
      <div class="f-head">
        <span class="pill ${sev}">${sev.toUpperCase()}</span>
        <span class="f-rule">${escapeHtml(f.rule_id)}</span>
        <span>${escapeHtml(f.rule_name)}</span>
        <span class="f-cwe"><a href="${cweUrl}" target="_blank" rel="noopener">${escapeHtml(f.cwe)}</a></span>
        <span class="f-loc">${escapeHtml(f.file)}:${f.line}</span>
      </div>
      <p class="f-msg">${escapeHtml(f.message)}</p>
      <div class="f-snippet"><pre>${escapeHtml(f.snippet)}</pre></div>
      ${f.fix_hint ? `<p class="f-hint"><strong>Fix hint:</strong> ${escapeHtml(f.fix_hint)}</p>` : ''}
      <div class="f-actions">
        <button class="btn-explain" data-idx="${idx}">✨ Explain &amp; suggest fix (AI)</button>
      </div>
      <div class="f-ai" id="ai-${idx}" style="display:none"></div>
    </article>
  `;
}

async function explainFinding(idx, finding, silent = false) {
  const btn = els.findingsList.querySelector(`.btn-explain[data-idx="${idx}"]`);
  const out = document.getElementById(`ai-${idx}`);
  if (!out) return;
  if (btn) { btn.disabled = true; btn.textContent = 'Thinking…'; }
  out.style.display = 'block';
  out.innerHTML = '<p class="muted">Asking AI…</p>';
  try {
    const r = await fetch('/api/explain', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(finding),
    });
    const j = await r.json();
    out.innerHTML = `
      <h4>AI Analysis</h4>
      <p>${escapeHtml(j.ai_explanation || '(empty)')}</p>
      ${j.ai_fix ? `<h4>Suggested fix</h4><pre>${escapeHtml(j.ai_fix)}</pre>` : ''}
    `;
  } catch (e) {
    out.innerHTML = `<p class="muted">AI request failed: ${escapeHtml(e.message)}</p>`;
    if (!silent) toast(`AI failed: ${e.message}`, true);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '✨ Re-ask AI'; }
  }
}

els.btnExplainAll.addEventListener('click', async () => {
  const cards = els.findingsList.querySelectorAll('.finding');
  els.btnExplainAll.disabled = true;
  els.btnExplainAll.textContent = 'Asking AI…';
  for (let i = 0; i < cards.length; i++) {
    const btn = cards[i].querySelector('.btn-explain');
    if (!btn) continue;
    const findingJson = JSON.parse(btn.dataset.json || 'null');
    if (findingJson) await explainFinding(i, findingJson, true);
  }
  els.btnExplainAll.disabled = false;
  els.btnExplainAll.textContent = '✨ Explain all with AI';
});

// Stash each finding's JSON on its button for the "explain all" loop.
function decorateFindingButtons(findings) {
  els.findingsList.querySelectorAll('.btn-explain').forEach((btn, i) => {
    btn.dataset.json = JSON.stringify(findings[i]);
  });
}

// Patch renderResults to also decorate buttons.
const _origRenderResults = renderResults;
renderResults = function (j) {
  _origRenderResults(j);
  decorateFindingButtons(j.findings);
};

// Boot
probeAi();
