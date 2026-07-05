/**
 * ScanStream — shared scan form + SSE/polling client for ReconSuite.
 *
 * Background-persistence: when a scan is launched, its scan_id is stored in
 * localStorage keyed by tool name.  On page load, if a scan is still running
 * for this tool, the results panel is automatically re-attached and streaming
 * resumes — so navigating away and back doesn't lose progress.
 *
 * Usage (in each tool template):
 *   ScanStream.init({
 *     formId:    'scan-form',
 *     submitUrl: '/subdomains/scan',
 *     tool:      'subdomain',
 *     renderRow: function(resultRow) { return '<td>...</td>'; }
 *   });
 */
const ScanStream = (function () {

  let _cfg = null;
  let _scanId = null;
  let _evtSource = null;
  let _pollTimer = null;
  let _resultCount = 0;

  // ── DOM refs (resolved lazily after init) ──────────────────────────
  function $id(id) { return document.getElementById(id); }

  // ── localStorage helpers ──────────────────────────────────────────
  function _storeKey(tool) { return 'reconsuite_active_scan_' + tool; }

  function _saveScanId(tool, scanId) {
    try { localStorage.setItem(_storeKey(tool), scanId); } catch(_) {}
  }

  function _loadScanId(tool) {
    try { return localStorage.getItem(_storeKey(tool)); } catch(_) { return null; }
  }

  function _clearScanId(tool) {
    try { localStorage.removeItem(_storeKey(tool)); } catch(_) {}
  }

  // ── Public init ───────────────────────────────────────────────────
  function init(cfg) {
    _cfg = cfg;
    const form = $id(cfg.formId);
    if (!form) return;
    form.addEventListener('submit', _handleSubmit);

    // Wire up the Stop Scan button
    const stopBtn = $id('stop-scan-btn');
    if (stopBtn) {
      stopBtn.addEventListener('click', _handleStop);
    }

    // Resume any scan that was running when the user navigated away
    _tryResume(cfg.tool);
  }

  // ── Stop scan ─────────────────────────────────────────────────────
  async function _handleStop() {
    if (!_scanId) return;
    const stopBtn = $id('stop-scan-btn');
    if (stopBtn) { stopBtn.disabled = true; stopBtn.textContent = 'Stopping…'; }

    try {
      const resp = await fetch(`/scan/${_scanId}/cancel`, {
        method: 'POST',
        headers: { 'X-Requested-With': 'XMLHttpRequest' },
      });
      // The SSE stream will emit a 'cancelled' event which handles cleanup.
      // If we're polling, handle it immediately.
      if (_pollTimer) {
        const json = await resp.json();
        clearInterval(_pollTimer);
        _pollTimer = null;
        _setSubmitting(false);
        _clearScanId(_cfg.tool);
        _onCancelled();
      }
    } catch (err) {
      if (stopBtn) { stopBtn.disabled = false; stopBtn.textContent = 'Stop Scan'; }
    }
  }

  // ── Resume on page load ───────────────────────────────────────────
  async function _tryResume(tool) {
    const savedId = _loadScanId(tool);
    if (!savedId) return;

    const scan = await _fetchStatus(savedId);
    if (!scan) { _clearScanId(tool); return; }

    if (scan.status === 'done' || scan.status === 'error' || scan.status === 'cancelled') {
      // Scan finished while away — show final state
      _scanId = savedId;
      _resultCount = 0;
      _startResults(scan.target);

      const body = $id('results-body');
      if (body) {
        (scan.results || []).forEach(r => _appendRowDirect(r));
      }

      if (scan.status === 'done')      _onComplete();
      else if (scan.status === 'cancelled') _onCancelled();
      else _onError(scan.error || 'Scan failed');

      _clearScanId(tool);
      return;
    }

    if (scan.status === 'running' || scan.status === 'pending') {
      // Still running — re-attach
      _scanId = savedId;
      _resultCount = 0;
      _startResults(scan.target);

      // Replay already-collected results
      const body = $id('results-body');
      if (body) {
        (scan.results || []).forEach(r => _appendRowDirect(r));
      }

      _showResumeBanner(scan.target, savedId, tool);
      _openStream(savedId);
    }
  }

  function _showResumeBanner(target, scanId, tool) {
    const form = $id(_cfg && _cfg.formId);
    if (!form) return;
    const existing = $id('resume-banner');
    if (existing) return;
    const div = document.createElement('div');
    div.id = 'resume-banner';
    div.className = 'alert alert-info';
    div.innerHTML = `
      <strong>Scan resumed</strong> — a ${tool} scan for
      <span class="mono">${_esc(target)}</span> was running in the background.
      Results are streaming below.
      <button onclick="ScanStream.detach()" class="btn btn-xs btn-ghost"
              style="margin-left:8px;vertical-align:middle;">Detach</button>
    `;
    form.insertAdjacentElement('beforebegin', div);
  }

  // ── Form submit ───────────────────────────────────────────────────
  async function _handleSubmit(e) {
    e.preventDefault();
    const form = e.target;

    const authBox = form.querySelector('[name="authorized"]');
    if (authBox && !authBox.checked) {
      _showFormError('You must confirm authorization before scanning.');
      return;
    }

    _clearFormError();
    _setSubmitting(true);

    const data = new FormData(form);

    ['passive','active','http_probe','udp','sV'].forEach(name => {
      const el = form.querySelector(`[name="${name}"]`);
      if (el && el.type === 'checkbox') {
        data.set(name, el.checked ? 'true' : 'false');
      }
    });

    try {
      const resp = await fetch(_cfg.submitUrl, {
        method: 'POST',
        body: data,
        headers: { 'X-Requested-With': 'XMLHttpRequest' },
      });
      const json = await resp.json();
      if (!resp.ok || json.error) {
        _showFormError(json.error || 'Server error — check the console.');
        _setSubmitting(false);
        return;
      }
      _scanId = json.scan_id;

      // Persist so we can resume if the user navigates away
      _saveScanId(_cfg.tool, _scanId);

      // Get target value for display
      const targetInput = form.querySelector('[name="domain"]') ||
                          form.querySelector('[name="url"]') ||
                          form.querySelector('[name="target"]');
      _startResults(targetInput ? targetInput.value : '');
      _openStream(_scanId);
    } catch (err) {
      _showFormError('Network error: ' + err.message);
      _setSubmitting(false);
    }
  }

  // ── Results panel setup ───────────────────────────────────────────
  function _startResults(targetValue) {
    _resultCount = 0;

    const panel   = $id('results-panel');
    const body    = $id('results-body');
    const target  = $id('results-target');
    const count   = $id('result-count');
    const pill    = $id('scan-status-pill');
    const txt     = $id('scan-status-text');
    const empty   = $id('empty-results');
    const ejson   = $id('export-json');
    const ecsv    = $id('export-csv');
    const stopBtn = $id('stop-scan-btn');

    if (panel)   { panel.style.display = 'block'; }
    if (body)    { body.innerHTML = ''; }
    if (empty)   { empty.classList.add('hidden'); }
    if (ejson)   { ejson.classList.add('hidden'); }
    if (ecsv)    { ecsv.classList.add('hidden'); }
    if (count)   { count.textContent = '0 found'; }
    if (txt)     { txt.textContent = 'running'; }
    if (pill)    { pill.className = 'status-pill status-running'; }
    if (target && targetValue) { target.textContent = targetValue; }
    if (stopBtn) { stopBtn.classList.remove('hidden'); stopBtn.disabled = false; stopBtn.textContent = 'Stop Scan'; }

    _setProgressBar(true);

    if (panel) panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  // ── Progress bar ──────────────────────────────────────────────────
  function _setProgressBar(visible) {
    const bar = $id('scan-progress-bar');
    if (!bar) return;
    if (visible) {
      bar.classList.remove('hidden');
    } else {
      bar.classList.add('hidden');
    }
  }

  // ── SSE stream ────────────────────────────────────────────────────
  function _openStream(scanId) {
    if (_evtSource) { _evtSource.close(); _evtSource = null; }
    if (_pollTimer) { clearInterval(_pollTimer); _pollTimer = null; }

    if (typeof EventSource === 'undefined') {
      _startPolling(scanId);
      return;
    }

    _evtSource = new EventSource(`/scan/${scanId}/stream`);

    _evtSource.addEventListener('result', function (e) {
      try { _appendRowDirect(JSON.parse(e.data)); } catch (_) {}
    });

    _evtSource.addEventListener('done', function () {
      _evtSource.close();
      _setSubmitting(false);
      _clearScanId(_cfg.tool);
      _onComplete();
    });

    _evtSource.addEventListener('cancelled', function () {
      _evtSource.close();
      _setSubmitting(false);
      _clearScanId(_cfg.tool);
      _onCancelled();
    });

    _evtSource.addEventListener('error', function (e) {
      let msg = 'Scan error';
      try { msg = JSON.parse(e.data).message || msg; } catch (_) {}
      _evtSource.close();
      _setSubmitting(false);
      _clearScanId(_cfg.tool);
      _onError(msg);
    });

    _evtSource.onerror = function () {
      if (_evtSource.readyState === EventSource.CLOSED) {
        _setSubmitting(false);
        _pollOnce(_scanId);
      }
    };
  }

  // ── Polling fallback ──────────────────────────────────────────────
  function _startPolling(scanId) {
    let lastCount = 0;
    _pollTimer = setInterval(async function () {
      const scan = await _fetchStatus(scanId);
      if (!scan) return;
      const rows = scan.results || [];
      for (let i = lastCount; i < rows.length; i++) _appendRowDirect(rows[i]);
      lastCount = rows.length;

      if (scan.status === 'done') {
        clearInterval(_pollTimer);
        _setSubmitting(false);
        _clearScanId(_cfg.tool);
        _onComplete();
      } else if (scan.status === 'cancelled') {
        clearInterval(_pollTimer);
        _setSubmitting(false);
        _clearScanId(_cfg.tool);
        _onCancelled();
      } else if (scan.status === 'error') {
        clearInterval(_pollTimer);
        _setSubmitting(false);
        _clearScanId(_cfg.tool);
        _onError(scan.error || 'Scan failed');
      }
    }, 1200);
  }

  async function _pollOnce(scanId) {
    const scan = await _fetchStatus(scanId);
    if (!scan) return;
    (scan.results || []).forEach(_appendRowDirect);
    if (scan.status === 'done')      { _clearScanId(_cfg.tool); _onComplete(); }
    if (scan.status === 'cancelled') { _clearScanId(_cfg.tool); _onCancelled(); }
    if (scan.status === 'error')     { _clearScanId(_cfg.tool); _onError(scan.error || 'Scan failed'); }
  }

  async function _fetchStatus(scanId) {
    try {
      const r = await fetch(`/scan/${scanId}/status`);
      if (!r.ok) return null;
      return await r.json();
    } catch (_) { return null; }
  }

  // ── Row rendering ─────────────────────────────────────────────────
  function _appendRowDirect(data) {
    const body = $id('results-body');
    if (!body) return;
    const tr = document.createElement('tr');
    try {
      tr.innerHTML = _cfg.renderRow(data);
    } catch (_) {
      tr.innerHTML = `<td colspan="10" class="muted">Render error</td>`;
    }
    body.appendChild(tr);
    _resultCount++;
    const count = $id('result-count');
    if (count) {
      const label = _cfg.tool === 'portscan' ? 'ports' : 'found';
      count.textContent = `${_resultCount} ${label}`;
    }
  }

  // ── State helpers ─────────────────────────────────────────────────
  function _onComplete() {
    _updatePill('done', 'done');
    _setProgressBar(false);
    _hideStopBtn();
    const empty = $id('empty-results');
    if (empty && _resultCount === 0) empty.classList.remove('hidden');
    _showExports();
  }

  function _onCancelled() {
    _updatePill('cancelled', 'stopped');
    _setProgressBar(false);
    _hideStopBtn();
    const empty = $id('empty-results');
    if (empty && _resultCount === 0) empty.classList.remove('hidden');
    if (_resultCount > 0) _showExports();
  }

  function _onError(msg) {
    _updatePill('error', 'error');
    _setProgressBar(false);
    _hideStopBtn();
    _showFormError(msg);
  }

  function _hideStopBtn() {
    const stopBtn = $id('stop-scan-btn');
    if (stopBtn) stopBtn.classList.add('hidden');
  }

  function _updatePill(statusClass, text) {
    const pill = $id('scan-status-pill');
    const txt  = $id('scan-status-text');
    if (pill) pill.className = `status-pill status-${statusClass}`;
    if (txt)  txt.textContent = text;
  }

  function _showExports() {
    if (!_scanId) return;
    const ejson = $id('export-json');
    const ecsv  = $id('export-csv');
    if (ejson) { ejson.href = `/scan/${_scanId}/export/json`; ejson.classList.remove('hidden'); }
    if (ecsv)  { ecsv.href  = `/scan/${_scanId}/export/csv`;  ecsv.classList.remove('hidden'); }
  }

  function _setSubmitting(loading) {
    const btn     = $id('submit-btn');
    const btnText = btn && btn.querySelector('.btn-text');
    const spinner = btn && btn.querySelector('.btn-spinner');
    if (!btn) return;
    btn.disabled = loading;
    if (btnText) btnText.textContent = loading ? 'Scanning…' : 'Start Scan';
    if (spinner) spinner.classList.toggle('hidden', !loading);
  }

  function _showFormError(msg) {
    let el = $id('form-error-banner');
    if (!el) {
      el = document.createElement('div');
      el.id = 'form-error-banner';
      el.className = 'alert alert-error';
      const form = $id(_cfg && _cfg.formId);
      if (form) form.insertAdjacentElement('beforebegin', el);
    }
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  function _clearFormError() {
    const el = $id('form-error-banner');
    if (el) el.classList.add('hidden');
  }

  function _esc(s) {
    const d = document.createElement('div');
    d.textContent = String(s);
    return d.innerHTML;
  }

  // ── Public API ────────────────────────────────────────────────────
  // detach() lets the user manually disconnect from a resumed background scan
  function detach() {
    if (_evtSource)  { _evtSource.close(); _evtSource = null; }
    if (_pollTimer)  { clearInterval(_pollTimer); _pollTimer = null; }
    if (_cfg)        { _clearScanId(_cfg.tool); }
    const banner = $id('resume-banner');
    if (banner) banner.remove();
    _updatePill('done', 'detached');
    _setProgressBar(false);
    _hideStopBtn();
    _setSubmitting(false);
  }

  return { init, detach };

})();
