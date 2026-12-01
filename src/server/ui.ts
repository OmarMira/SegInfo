/**
 * Single-page UI served by the local scan server.
 *
 * Everything is inline (no build step, no CDN) and the CSP in `app.ts` only
 * allows same-origin API calls. All dynamic values are inserted with
 * `textContent`, never `innerHTML`.
 */
export const UI_HTML = `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SegInfo Secure Scan</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0b1020;
    --panel: #121a2e;
    --panel-2: #182241;
    --border: #26314f;
    --text: #e6ebf5;
    --muted: #93a0bd;
    --accent: #5b8cff;
    --error: #ff5c7a;
    --warning: #ffb020;
    --note: #4cc9f0;
    --ok: #35d07f;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: radial-gradient(1200px 600px at 10% -10%, #17224a 0%, var(--bg) 55%);
    color: var(--text);
    font: 15px/1.5 ui-sans-serif, system-ui, "Segoe UI", Roboto, sans-serif;
    min-height: 100vh;
  }
  main { max-width: 1080px; margin: 0 auto; padding: 32px 20px 64px; }
  header h1 { font-size: 24px; margin: 0 0 4px; letter-spacing: -0.02em; }
  header p { margin: 0 0 24px; color: var(--muted); }
  .card {
    background: linear-gradient(180deg, var(--panel) 0%, var(--panel-2) 100%);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px;
  }
  form.scan-form {
    display: grid;
    grid-template-columns: minmax(180px, 230px) minmax(0, 1fr) auto;
    gap: 16px;
    align-items: end;
  }
  .field { display: flex; flex-direction: column; gap: 8px; min-width: 0; }
  .field > label {
    display: block;
    font-size: 12px;
    font-weight: 600;
    line-height: 1.2;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    margin: 0;
  }
  select, input, button {
    font: inherit;
    border-radius: 10px;
    border: 1px solid var(--border);
    background: #0d1428;
    color: var(--text);
    padding: 10px 12px;
    min-height: 42px;
  }
  select:focus, input:focus, button:focus { outline: 2px solid var(--accent); outline-offset: 1px; }
  button {
    background: var(--accent);
    border-color: transparent;
    color: #071026;
    font-weight: 650;
    cursor: pointer;
    padding-inline: 20px;
  }
  button:disabled { opacity: 0.6; cursor: progress; }
  .hint { grid-column: 1 / -1; margin: 0; color: var(--muted); font-size: 13px; }
  .picker { display: flex; gap: 8px; align-items: center; min-width: 0; }
  .picker input { flex: 1 1 auto; min-width: 0; }
  .picker button { flex: 0 0 auto; width: auto; padding-inline: 14px; }
  .field-submit { min-width: 0; }
  .actions { display: flex; gap: 8px; align-items: stretch; }
  .actions button { width: auto; }
  @media (max-width: 760px) {
    form.scan-form { grid-template-columns: 1fr; gap: 12px; }
    .actions { width: 100%; }
    .actions button { flex: 1 1 0; }
  }
  button.secondary { background: #1b2544; color: var(--text); border-color: var(--border); }
  .modal { position: fixed; inset: 0; background: rgba(4, 8, 18, 0.72); display: flex; align-items: center; justify-content: center; padding: 20px; z-index: 10; }
  .modal[hidden] { display: none; }
  .modal-card { width: min(640px, 100%); max-height: 82vh; display: flex; flex-direction: column; background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 16px; gap: 10px; }
  .modal-card header { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .modal-card header strong { font-size: 16px; }
  .modal-card header button { background: transparent; color: var(--muted); border-color: transparent; min-height: 32px; padding: 0 10px; width: auto; }
  .crumbs { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12.5px; color: var(--accent); word-break: break-all; min-height: 18px; }
  .dir-list { overflow: auto; border: 1px solid var(--border); border-radius: 10px; padding: 6px; min-height: 180px; flex: 1; display: flex; flex-direction: column; gap: 2px; }
  .dir-item { background: transparent; border-color: transparent; text-align: left; color: var(--text); font-weight: 500; padding: 8px 10px; min-height: 36px; }
  .dir-item:hover { background: rgba(91, 140, 255, 0.12); }
  .modal-card footer { display: flex; gap: 10px; align-items: center; justify-content: flex-end; }
  .modal-card footer span { margin-right: auto; color: var(--error); font-size: 13px; }
  #status { margin: 18px 0 8px; min-height: 22px; color: var(--muted); }
  #status.error { color: var(--error); }
  .summary { display: flex; flex-wrap: wrap; gap: 10px; margin: 10px 0 18px; }
  .chip { border: 1px solid var(--border); border-radius: 999px; padding: 5px 12px; font-size: 13px; color: var(--muted); }
  .chip b { color: var(--text); margin-left: 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); font-weight: 600; }
  tbody tr { cursor: pointer; }
  tbody tr:hover { background: rgba(91, 140, 255, 0.06); }
  .badge { display: inline-block; border-radius: 6px; padding: 2px 8px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; }
  .badge.error { background: rgba(255, 92, 122, 0.16); color: var(--error); }
  .badge.warning { background: rgba(255, 176, 32, 0.16); color: var(--warning); }
  .badge.note { background: rgba(76, 201, 240, 0.16); color: var(--note); }
  .badge.none { background: rgba(147, 160, 189, 0.16); color: var(--muted); }
  .badge.confirmed { background: rgba(53, 208, 127, 0.16); color: var(--ok); }
  .badge.review { background: rgba(255, 176, 32, 0.16); color: var(--warning); }
  .badge.likely-example { background: rgba(147, 160, 189, 0.16); color: var(--muted); }
  .why { color: var(--muted); font-size: 12.5px; display: block; margin-top: 3px; }
  .rule { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12.5px; color: var(--accent); }
  .loc { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12.5px; color: var(--muted); word-break: break-all; }
  .details { background: #0a1124; }
  .details pre { margin: 0; white-space: pre-wrap; word-break: break-word; color: var(--muted); font-size: 12.5px; }
  .notice { margin: 8px 0; padding: 10px 12px; border-radius: 10px; border: 1px solid var(--border); color: var(--muted); font-size: 13.5px; }
  .empty { padding: 28px 8px; text-align: center; color: var(--muted); }
  .results-hint { margin: 0 0 10px; color: var(--muted); font-size: 13px; }
  .results-hint[hidden] { display: none; }
  .prov { margin: 0 0 16px; }
  .prov h2 { margin: 0 0 10px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }
  .prov dl { margin: 0; display: grid; grid-template-columns: minmax(150px, max-content) 1fr; gap: 6px 14px; font-size: 13px; }
  .prov dt { color: var(--muted); }
  .prov dd { margin: 0; word-break: break-word; }
  .section-title { margin: 22px 0 6px; font-size: 16px; }
  .pkg-name { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 13px; }
  .pkg-meta { color: var(--muted); font-size: 12px; display: block; margin-top: 3px; }
  .sca-fix { color: var(--text); font-size: 12.5px; }
  .tip {
    position: fixed;
    z-index: 20;
    width: max-content;
    max-width: 380px;
    background: #0a1124;
    border: 1px solid #33446e;
    border-radius: 12px;
    padding: 12px 14px;
    font-size: 13px;
    line-height: 1.45;
    color: var(--text);
    box-shadow: 0 16px 38px rgba(0, 0, 0, 0.55);
    pointer-events: none;
  }
  .tip[hidden] { display: none; }
  .tip-head { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
  .tip-rule { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; color: var(--accent); }
  .tip-title { margin: 10px 0 3px; font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.07em; color: var(--muted); }
  .tip p { margin: 0; }
  .tip ul { margin: 3px 0 0; padding-left: 16px; color: var(--muted); }
  .tip li { margin: 2px 0; }
  .tip .tip-next { margin-top: 6px; color: var(--warning); }
  .tip .tip-fix {
    padding: 8px 10px;
    border-left: 3px solid var(--ok);
    background: rgba(53, 208, 127, 0.09);
    border-radius: 0 8px 8px 0;
    color: var(--text);
  }
  .tip .tip-foot { margin-top: 8px; color: var(--muted); font-size: 12px; }
  .dashboard {
    background: linear-gradient(180deg, var(--panel) 0%, var(--panel-2) 100%);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 18px;
    margin: 18px 0;
  }
  .dashboard[hidden] { display: none; }
  .dashboard h2 { margin: 0 0 14px; font-size: 14px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .severity-bars { display: flex; flex-direction: column; gap: 8px; margin-bottom: 14px; }
  .severity-row { display: grid; grid-template-columns: 100px 1fr 96px; gap: 10px; align-items: center; font-size: 13px; }
  .severity-label { color: var(--muted); text-align: right; }
  .severity-bar-bg { background: #0a1124; border: 1px solid var(--border); border-radius: 6px; height: 20px; overflow: hidden; }
  .severity-bar-fill { height: 100%; border-radius: 5px; transition: width 0.4s ease; min-width: 0; }
  .severity-bar-fill.critical { background: linear-gradient(90deg, #ff2d55, #ff5c7a); }
  .severity-bar-fill.high { background: linear-gradient(90deg, #ff6b35, #ff9f43); }
  .severity-bar-fill.medium { background: linear-gradient(90deg, #ffb020, #ffd166); }
  .severity-bar-fill.low { background: linear-gradient(90deg, #4cc9f0, #7bdff2); }
  .severity-bar-fill.info { background: linear-gradient(90deg, #6c7a9c, #93a0bd); }
  .severity-count { color: var(--text); font-weight: 600; text-align: right; }
  .severity-row.dimmed { opacity: 0.25; }
  .severity-row.dimmed .severity-label,
  .severity-row.dimmed .severity-count { color: var(--muted); }
  .module-health { display: flex; flex-wrap: wrap; gap: 8px; }
  .module-chip { display: inline-flex; align-items: center; gap: 6px; background: #0a1124; border: 1px solid var(--border); border-radius: 8px; padding: 6px 12px; font-size: 12px; }
  .module-chip .dot { width: 8px; height: 8px; border-radius: 50%; }
  .module-chip.clean .dot { background: var(--ok); }
  .module-chip.findings .dot { background: var(--warning); }
  .module-chip.skipped .dot { background: var(--muted); }
  .module-chip.failed .dot { background: var(--error); }
  .dashboard-note { margin-top: 12px; padding: 8px 12px; background: rgba(91,140,255,0.08); border: 1px solid rgba(91,140,255,0.2); border-radius: 8px; font-size: 12px; color: var(--muted); line-height: 1.4; }
  .spinner-container {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    bottom: 0;
    background: rgba(0,0,0,0.4);
    display: flex;
    align-items: center;
    justify-content: center;
    z-index: 1000;
    opacity: 0;
    visibility: hidden;
    transition: opacity 0.3s ease, visibility 0.3s ease;
  }
  .spinner-container.active {
    opacity: 1;
    visibility: visible;
  }
  .spinner {
    width: 50px;
    height: 50px;
    border: 4px solid var(--muted);
    border-top: 4px solid var(--primary);
    border-radius: 50%;
    animation: spin 1s linear infinite;
  }
  @keyframes spin {
    to { transform: rotate(360deg); }
  }
  .spinner-text {
    margin-left: 20px;
    color: var(--text);
    font-size: 14px;
    white-space: nowrap;
  }
  .dashboard-filters { display: flex; gap: 8px; margin-bottom: 14px; flex-wrap: wrap; }
  .dashboard-filter { 
    display: inline-block; 
    padding: 6px 14px; 
    border: 1px solid var(--border); 
    border-radius: 20px; 
    cursor: pointer; 
    font-size: 12px; 
    color: var(--muted); 
    background: #0a1124;
    transition: all 0.2s ease;
    user-select: none;
    outline: none;
  }
  .dashboard-filter:hover { 
    background: rgba(91,140,255,0.15); 
    color: var(--text); 
    border-color: rgba(91,140,255,0.4); 
  }
  .dashboard-filter.active { 
    background: rgba(91,140,255,0.25); 
    color: var(--text); 
    border-color: var(--accent); 
    font-weight: 600; 
  }
  .dashboard-filter:focus-visible {
    box-shadow: 0 0 0 2px rgba(91,140,255,0.5);
  }
  .dashboard-filter-high.active { background: rgba(255,43,85,0.3); border-color: #ff2d55; }
  .dashboard-filter-medium.active { background: rgba(255,176,32,0.3); border-color: #ffb020; }
  .dashboard-filter-low.active { background: rgba(76,201,240,0.3); border-color: #4cc9f0; }
  .dashboard-filter-all.active { background: rgba(91,140,255,0.3); border-color: var(--accent); }
</style>
</head>
<body>
<main>
  <header>
    <h1>SegInfo Secure Scan</h1>
    <p>Escáner local: secretos, dependencias, IaC y cabeceras de URLs en vivo. Se ejecuta solo en tu máquina.</p>
  </header>

  <section class="card">
    <form id="scan-form" class="scan-form">
      <div class="field">
        <label for="mode">Modo</label>
        <select id="mode">
          <option value="all">Todos los módulos</option>
          <option value="leakscan">Secretos (leakscan)</option>
          <option value="sca">Dependencias (SCA)</option>
          <option value="iac">Infraestructura como código (Terraform / K8s)</option>
          <option value="sast">Código fuente (SAST)</option>
          <option value="repo">Repositorio Git (clonar y escanear)</option>
          <option value="web">URL en vivo (web)</option>
        </select>
      </div>
      <div class="field">
        <label for="target">Objetivo</label>
        <div class="picker">
          <input id="target" type="text" autocomplete="off" spellcheck="false" placeholder="Ruta de la carpeta (vacío = carpeta actual)" />
          <button id="browse" class="secondary" type="button">Examinar…</button>
        </div>
      </div>
      <div class="field field-submit">
        <div class="actions">
          <button id="run" type="submit">Escanear</button>
          <button id="clear" class="secondary" type="button">Limpiar</button>
        </div>
      </div>
      <p class="hint" id="hint">Carpeta a escanear. Déjalo vacío para escanear la carpeta de trabajo del servidor.</p>
    </form>
  </section>

  <div class="spinner-container" id="spinner-container">
    <div class="spinner"></div>
    <span class="spinner-text">Analizando...</span>
  </div>

  <div id="status" role="status" aria-live="polite"></div>
  <div class="summary" id="summary"></div>
  <div id="dashboard-container" class="dashboard" hidden>
    <h2>Dashboard de severidad</h2>
    <div class="dashboard-filters">
      <span class="dashboard-filter dashboard-filter-high" role="button" aria-pressed="false" tabindex="0">Alto</span>
      <span class="dashboard-filter dashboard-filter-medium" role="button" aria-pressed="false" tabindex="0">Medio</span>
      <span class="dashboard-filter dashboard-filter-low" role="button" aria-pressed="false" tabindex="0">Bajo</span>
      <span class="dashboard-filter dashboard-filter-all" role="button" aria-pressed="true" tabindex="0">Mostrar todos</span>
    </div>
    <div id="severity-bars" class="severity-bars"></div>
    <div id="module-health" class="module-health"></div>
    <div id="dashboard-note" class="dashboard-note"></div>
  </div>
  <p class="results-hint" id="results-hint" hidden>Pasa el cursor sobre un hallazgo (o enfócalo con Tab) para ver por qué se marcó.</p>
  <div id="results"></div>

  <div id="report-actions" class="actions" hidden>
    <button id="print-report" class="secondary" type="button">Imprimir</button>
    <button id="export-csv" class="secondary" type="button">Exportar CSV</button>
    <button id="export-json" class="secondary" type="button">Exportar JSON</button>
  </div>
</main>

<div id="tip" class="tip" hidden></div>

<div id="browser" class="modal" hidden>
  <div class="modal-card" role="dialog" aria-modal="true" aria-label="Elegir una carpeta">
    <header>
      <strong>Elegir una carpeta</strong>
      <button type="button" id="browser-close" aria-label="Cerrar">&#10005;</button>
    </header>
    <div class="crumbs" id="browser-path"></div>
    <div class="dir-list" id="browser-list"></div>
    <footer>
      <span id="browser-error"></span>
      <button type="button" id="browser-up" class="secondary">Subir</button>
      <button type="button" id="browser-choose">Usar esta carpeta</button>
    </footer>
  </div>
</div>

<script>
(function () {
  var form = document.getElementById('scan-form');
  var modeSelect = document.getElementById('mode');
  var targetInput = document.getElementById('target');
  var runButton = document.getElementById('run');
  var clearButton = document.getElementById('clear');
  var hint = document.getElementById('hint');
  var status = document.getElementById('status');
  var summary = document.getElementById('summary');
  var results = document.getElementById('results');
  var tableHint = document.getElementById('results-hint');
  var tip = document.getElementById('tip');
  var scanController = null;
  var currentFilter = null; // null = todos, 'high', 'medium', 'low'
  var lastScanData = null; // store full scan data for re-rendering

  function updateFilterUI() {
    var filterHigh = document.querySelector('.dashboard-filter-high');
    var filterMedium = document.querySelector('.dashboard-filter-medium');
    var filterLow = document.querySelector('.dashboard-filter-low');
    var filterAll = document.querySelector('.dashboard-filter-all');
    if (!filterHigh || !filterMedium || !filterLow || !filterAll) return;

    var isHigh = currentFilter === 'high';
    var isMedium = currentFilter === 'medium';
    var isLow = currentFilter === 'low';
    var isAll = currentFilter === null;

    filterHigh.setAttribute('aria-pressed', isHigh);
    filterMedium.setAttribute('aria-pressed', isMedium);
    filterLow.setAttribute('aria-pressed', isLow);
    filterAll.setAttribute('aria-pressed', isAll);

    filterHigh.classList.toggle('active', isHigh);
    filterMedium.classList.toggle('active', isMedium);
    filterLow.classList.toggle('active', isLow);
    filterAll.classList.toggle('active', isAll);
  }

  var HINTS = {
    all: 'Carpeta a escanear. Déjalo vacío para escanear la carpeta de trabajo del servidor.',
    leakscan: 'Carpeta (o archivo/patrón glob) donde buscar secretos, incluido el historial de git.',
    sca: 'Carpeta que contenga package-lock.json o requirements.txt.',
    iac: 'Carpeta (o archivo/patrón glob) con manifiestos de Terraform o Kubernetes.',
    sast: 'Carpeta (o archivo/patrón glob) con código JavaScript/TypeScript o Python.',
    repo: 'Repositorio público de GitHub/GitLab/Bitbucket: owner/repo o https://github.com/owner/repo. Se clona en una carpeta temporal que se borra al terminar.',
    web: 'URL completa a analizar, por ejemplo https://example.com (escanea solo sitios propios o autorizados).'
  };

  var BUCKET_LABELS = {
    confirmed: 'Confirmado',
    review: 'Revisar',
    'likely-example': 'Probable ejemplo'
  };

  var LEVEL_LABELS = {
    error: 'Error',
    warning: 'Advertencia',
    note: 'Nota',
    none: 'Informativo'
  };

  modeSelect.addEventListener('change', function () {
    var mode = modeSelect.value;
    hint.textContent = HINTS[mode] || '';
    var isUrl = mode === 'web';
    targetInput.placeholder = isUrl
      ? 'https://example.com'
      : mode === 'repo'
        ? 'owner/repo o https://github.com/owner/repo'
        : 'Ruta de la carpeta (vacío = carpeta actual)';
    syncBrowseVisibility();
  });

  var browseButton = document.getElementById('browse');
  var modal = document.getElementById('browser');
  var modalPath = document.getElementById('browser-path');
  var modalList = document.getElementById('browser-list');
  var modalError = document.getElementById('browser-error');
  var modalClose = document.getElementById('browser-close');
  var modalUp = document.getElementById('browser-up');
  var modalChoose = document.getElementById('browser-choose');
  var browsing = null;

  function syncBrowseVisibility() {
    browseButton.hidden = modeSelect.value === 'web' || modeSelect.value === 'repo';
  }

  function loadDirectory(dirPath) {
    modalError.textContent = '';
    var query = dirPath ? '?path=' + encodeURIComponent(dirPath) : '';
    fetch('/api/browse' + query)
      .then(function (response) {
        return response.json().then(function (body) { return { ok: response.ok, body: body }; });
      })
      .then(function (result) {
        if (!result.ok) {
          throw new Error(result.body && result.body.error ? result.body.error : 'No se pudo abrir la carpeta');
        }
        browsing = result.body;
        renderDirectories();
      })
      .catch(function (error) {
        modalError.textContent = error && error.message ? error.message : String(error);
      });
  }

  function renderDirectories() {
    modalPath.textContent = browsing.path || 'Unidades';
    modalList.textContent = '';
    if (browsing.entries.length === 0) {
      modalList.appendChild(el('div', 'notice', 'No hay subcarpetas.'));
    }
    browsing.entries.forEach(function (entry) {
      var button = el('button', 'dir-item', '\\uD83D\\uDCC1  ' + entry.name);
      button.type = 'button';
      button.addEventListener('click', function () { loadDirectory(entry.path); });
      modalList.appendChild(button);
    });
    modalUp.disabled = !browsing.path;
    modalChoose.disabled = !browsing.path;
  }

  function openBrowser() {
    modal.hidden = false;
    loadDirectory(targetInput.value.trim() || null);
  }

  browseButton.addEventListener('click', openBrowser);
  modalClose.addEventListener('click', function () { modal.hidden = true; });
  modal.addEventListener('click', function (event) { if (event.target === modal) modal.hidden = true; });
  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && !modal.hidden) modal.hidden = true;
  });
  modalUp.addEventListener('click', function () {
    if (!browsing) return;
    loadDirectory(browsing.parent || null);
  });
  modalChoose.addEventListener('click', function () {
    if (!browsing || !browsing.path) return;
    targetInput.value = browsing.path;
    modal.hidden = true;
  });
  syncBrowseVisibility();

  clearButton.addEventListener('click', function () {
    if (scanController) {
      scanController.abort();
      scanController = null;
    }
    form.reset();
    modeSelect.value = 'all';
    hint.textContent = HINTS.all;
    targetInput.placeholder = 'Ruta de la carpeta (vacío = carpeta actual)';
    syncBrowseVisibility();
    summary.textContent = '';
    results.textContent = '';
    document.getElementById('dashboard-container').hidden = true;
    document.getElementById('report-actions').hidden = true;
    tableHint.hidden = true;
    setStatus('', false);
    hideTip();
    modal.hidden = true;
    browsing = null;
    modalPath.textContent = '';
    modalList.textContent = '';
    modalError.textContent = '';
    runButton.disabled = false;
    targetInput.focus();
  });

  window.addEventListener('scroll', hideTip, true);
  window.addEventListener('resize', hideTip);

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setStatus(message, isError) {
    status.textContent = message || '';
    status.className = isError ? 'error' : '';
  }

  function renderSummary(data) {
    summary.textContent = '';
    var triage = data.triage ? data.triage.summary : null;
    var chips = triage
      ? [
          ['Confirmados', triage.confirmed],
          ['Por revisar', triage.review],
          ['Probables ejemplos', triage.likelyExample],
          ['Total', triage.total],
          ['Tiempo', data.elapsedMs + ' ms']
        ]
      : [['Hallazgos', data.findings.length], ['Tiempo', data.elapsedMs + ' ms']];
    if (data.sca) {
      chips.push(['Paquetes SCA', data.sca.summary.packages]);
      chips.push(['Avisos SCA', data.sca.summary.advisories]);
      chips.push(['Ocurrencias SCA', data.sca.summary.occurrences]);
    }
    chips.forEach(function (pair) {
      var chip = el('span', 'chip', pair[0]);
      chip.appendChild(el('b', '', pair[1]));
      summary.appendChild(chip);
    });
  }

  function renderDashboard(data) {
    var container = document.getElementById('dashboard-container');
    var bars = document.getElementById('severity-bars');
    var mods = document.getElementById('module-health');
    var note = document.getElementById('dashboard-note');
    var dashboard = data.dashboard;

    if (!dashboard) { container.hidden = true; return; }
    container.hidden = false;
    bars.textContent = '';
    mods.textContent = '';

    // Store scan data for filter re-rendering
    lastScanData = data;

    // Filter UI elements (global scope)
    var filterHigh = document.querySelector('.dashboard-filter-high');
    var filterMedium = document.querySelector('.dashboard-filter-medium');
    var filterLow = document.querySelector('.dashboard-filter-low');
    var filterAll = document.querySelector('.dashboard-filter-all');

    updateFilterUI();

    bars.textContent = '';
    mods.textContent = '';
    var total = dashboard.totalFindings;
    dashboard.severity.forEach(function (slice) {
      if (slice.count === 0) return;
      var row = el('div', 'severity-row');
      // Dim bars that don't match current filter
      if (currentFilter !== null && slice.key !== currentFilter) {
        row.classList.add('dimmed');
      }
      row.appendChild(el('span', 'severity-label', slice.label));
      var bg = el('div', 'severity-bar-bg');
      var fill = el('div', 'severity-bar-fill ' + slice.key);
      fill.style.width = (total > 0 ? (slice.count / total) * 100 : 0) + '%';
      bg.appendChild(fill);
      row.appendChild(bg);
      row.appendChild(el('span', 'severity-count', slice.count + ' (' + slice.percent + '%)'));
      bars.appendChild(row);
    });
    if (bars.textContent === '') {
      bars.appendChild(el('div', 'severity-row', 'Sin hallazgos.'));
    }

    // Attach filter click listeners (only once per render, avoid duplicates)
    var filters = [filterHigh, filterMedium, filterLow, filterAll];
    filters.forEach(function (fl) {
      fl.removeEventListener('click', onFilterClick);
      fl.removeEventListener('keydown', onFilterKey);
      fl.addEventListener('click', onFilterClick);
      fl.addEventListener('keydown', onFilterKey);
    });

    function onFilterClick(event) {
      if (event.currentTarget === filterAll) {
        currentFilter = null;
      } else if (event.currentTarget === filterHigh) {
        currentFilter = 'high';
      } else if (event.currentTarget === filterMedium) {
        currentFilter = 'medium';
      } else if (event.currentTarget === filterLow) {
        currentFilter = 'low';
      }
      updateFilterUI();
      // Re-render findings table with new filter
      rerenderTableWithFilter();
    }

    function onFilterKey(event) {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        onFilterClick(event);
      }
    }

    function rerenderTableWithFilter() {
      if (!lastScanData) return;
      // Re-render dashboard bars with new filter
      renderDashboard(lastScanData);
      var groups = lastScanData.triage ? lastScanData.triage.groups : [];
      var otherGroups = groups.filter(function (group) {
        return !group.ruleId || group.ruleId.indexOf('sca/') !== 0;
      });
      // Clear existing table
      results.textContent = '';
      // Re-render notices
      renderNotices(lastScanData);
      // Re-render provenance
      renderProvenance(lastScanData.provenance);
      // Re-render SCA
      renderSca(lastScanData.sca);
      // Re-render groups (this will apply the currentFilter)
      if (otherGroups.length > 0) {
        renderGroups(otherGroups);
        tableHint.hidden = false;
      } else if (!lastScanData.sca) {
        results.appendChild(el('div', 'empty', 'No se encontraron hallazgos en este objetivo.'));
      }
    }

    // Attach filter click listeners
    var filters = [filterHigh, filterMedium, filterLow, filterAll];
    filters.forEach(function (fl) {
      fl.removeEventListener('click', onFilterClick);
      fl.removeEventListener('keydown', onFilterKey);
      fl.addEventListener('click', onFilterClick);
      fl.addEventListener('keydown', onFilterKey);
    });
    (dashboard.modules || []).forEach(function (m) {
      var chip = el('div', 'module-chip ' + m.status);
      chip.appendChild(el('span', 'dot'));
      chip.appendChild(document.createTextNode(m.module + (m.findings > 0 ? ' (' + m.findings + ')' : '')));
      mods.appendChild(chip);
    });
    if (dashboard.note) note.textContent = dashboard.note;
  }

  function renderNotices(data) {
    results.textContent = '';
    data.skipped.forEach(function (s) {
      results.appendChild(el('div', 'notice', s.module + ' omitido: ' + s.reason));
    });
    data.failures.forEach(function (f) {
      results.appendChild(el('div', 'notice', f.module + ' falló: ' + f.message));
    });
  }

  function renderProvenance(prov) {
    if (!prov) return;
    var box = el('section', 'card prov');
    box.appendChild(el('h2', '', 'Procedencia del escaneo'));
    var dl = el('dl');
    function row(label, value) {
      if (value === null || value === undefined || value === '') return;
      dl.appendChild(el('dt', '', label));
      dl.appendChild(el('dd', '', value));
    }
    var origins = {
      'repository-clone': 'Repositorio clonado en una copia temporal (se borra al terminar)',
      'local-path': 'Ruta local escaneada en este equipo',
      'remote-url': 'URL en vivo'
    };
    row('Origen', origins[prov.origin] || prov.origin);
    row('Fuente', prov.source);
    if (prov.requestedRef) row('Ref solicitada', prov.requestedRef);
    row('Rama / ref', prov.ref);
    row('Commit', prov.commit ? prov.commit.slice(0, 12) : null);
    if (prov.dirty === true) row('Estado del checkout', 'Con cambios sin commitear');
    else if (prov.dirty === false) row('Estado del checkout', 'Sin cambios sin commitear');
    row('Escaneado', prov.scannedAt);
    var scope = prov.scope || {};
    row('Contenido actual', scope.workingTree ? 'Recorrido completo de archivos' : 'No se recorrió');
    var hist = scope.history;
    if (!hist) {
      row('Historial de git', scope.gitHistory ? 'Analizado' : 'No analizado');
    } else if (!hist.attempted) {
      row('Historial de git', 'No solicitado');
    } else if (!hist.gitRepository) {
      row('Historial de git', 'No aplica: el objetivo no es un repositorio git');
    } else {
      var text = hist.commitsScanned + ' commit(s) inspeccionado(s)';
      if (hist.shallow === true) text += ' · clon superficial: historial incompleto';
      if (hist.truncated) text += ' · se alcanzó el límite de commits';
      if (hist.error) text += ' · error: ' + hist.error;
      row('Historial de git', text);
    }
    if (scope.manifests && scope.manifests.length > 0) {
      row('Manifiestos SCA', scope.manifests.join(', '));
    }
    var vd = prov.vulnerabilityData;
    if (vd) {
      var vdText = vd.source;
      vdText += vd.latestAdvisoryUpdate
        ? ' · aviso modificado más reciente: ' + vd.latestAdvisoryUpdate
        : ' · los avisos consultados no publican fecha de modificación';
      row('Datos de vulnerabilidades', vdText);
    }
    box.appendChild(dl);
    results.appendChild(box);
  }

  function scaTipGroup(pkg) {
    var first = pkg.locations && pkg.locations.length ? pkg.locations[0] : { file: '', line: 1 };
    return {
      bucket: pkg.bucket,
      ruleId: pkg.key,
      why: pkg.why,
      message: '',
      evidence: [
        'Paquete: ' + pkg.name + '@' + pkg.version + ' (' + pkg.ecosystem + ')',
        'Avisos: ' + pkg.advisories.map(function (a) { return a.vulnerabilityId; }).join(', '),
        'Introducida por: ' + (pkg.introducedBy.length ? pkg.introducedBy.join(', ') : '—'),
        'Rutas: ' + (pkg.paths.length ? pkg.paths.join(' | ') : '—'),
        'Ubicaciones: ' + pkg.locations.map(function (l) { return l.file + ':' + l.line; }).join(', ')
      ],
      fix: pkg.fix,
      reason: pkg.direct === false ? 'Dependencia transitiva' : pkg.direct === true ? 'Dependencia directa' : 'Directness desconocida',
      nextStep: pkg.direct === false
        ? 'Actualizá el paquete que la introduce; no la instales directamente.'
        : 'Revisá si el paquete se usa y es alcanzable en producción.',
      file: first.file,
      lines: [first.line],
      count: pkg.occurrenceCount
    };
  }

  function renderSca(sca) {
    if (!sca) return;
    results.appendChild(el('h2', 'section-title', 'Dependencias vulnerables (agrupadas por paquete)'));
    var s = sca.summary;
    var line = s.packages + ' paquete(s) · ' + s.advisories + ' aviso(s) distinto(s) · ' +
      s.occurrences + ' ocurrencia(s) · ' + s.directPackages + ' directo(s), ' +
      s.transitivePackages + ' transitivo(s)';
    if (s.devPackages > 0) line += ', ' + s.devPackages + ' solo de desarrollo';
    if (s.unknownDirectness > 0) line += ', ' + s.unknownDirectness + ' sin determinar';
    results.appendChild(el('p', 'results-hint', line));

    if (s.unclassified > 0) {
      results.appendChild(el('div', 'notice', s.unclassified + ' hallazgo(s) SCA sin datos de paquete: permanecen en la tabla general.'));
    }
    if (sca.packages.length === 0) {
      results.appendChild(el('div', 'notice', 'El módulo SCA se ejecutó y no encontró dependencias vulnerables en los manifiestos.'));
      return;
    }

    var table = el('table');
    var thead = el('thead');
    var headRow = el('tr');
    ['Paquete', 'Tipo', 'Avisos', 'Severidad', 'Introducción', 'Corrección'].forEach(function (label) {
      headRow.appendChild(el('th', '', label));
    });
    thead.appendChild(headRow);
    table.appendChild(thead);
    var tbody = el('tbody');

    // Helper: map SCA level to filter key
    function scaLevelToFilterKey(level) {
      if (level === 'error') return 'high';
      if (level === 'warning') return 'medium';
      if (level === 'note') return 'low';
      return null; // 'none' or unknown - not filterable
    }

    sca.packages.forEach(function (pkg) {
      // Apply filter: skip packages that don't match currentFilter
      if (currentFilter !== null) {
        var pkgFilterKey = scaLevelToFilterKey(pkg.level || 'none');
        if (pkgFilterKey !== currentFilter) {
          return; // Skip this package
        }
      }
      var row = el('tr');
      var pkgCell = row.appendChild(el('td'));
      pkgCell.appendChild(el('span', 'pkg-name', pkg.name + '@' + pkg.version));
      pkgCell.appendChild(el('span', 'pkg-meta', pkg.ecosystem));

      var typeCell = row.appendChild(el('td'));
      typeCell.appendChild(document.createTextNode(
        pkg.direct === true ? 'Directa' : pkg.direct === false ? 'Transitiva' : 'Sin determinar'
      ));
      if (pkg.dev === true) typeCell.appendChild(el('span', 'pkg-meta', 'solo desarrollo'));
      else if (pkg.dev === false) typeCell.appendChild(el('span', 'pkg-meta', 'producción'));

      row.appendChild(el('td')).appendChild(document.createTextNode(String(pkg.advisoryCount)));

      var sevCell = row.appendChild(el('td'));
      var level = pkg.level || 'none';
      sevCell.appendChild(el('span', 'badge ' + level, LEVEL_LABELS[level] || level));
      sevCell.appendChild(el('span', 'pkg-meta', pkg.severity));

      var introCell = row.appendChild(el('td'));
      introCell.appendChild(document.createTextNode(pkg.introducedBy.length ? pkg.introducedBy.join(', ') : '—'));
      if (pkg.paths.length > 0) {
        var pathText = pkg.paths[0];
        if (pkg.pathsTruncated) {
          pathText += ' (mostrando ' + pkg.paths.length + ' de ' + (pkg.pathsTotal === null ? 'más' : pkg.pathsTotal) + ')';
        }
        introCell.appendChild(el('span', 'pkg-meta', pathText));
      }

      var fixCell = row.appendChild(el('td'));
      fixCell.appendChild(el('span', 'sca-fix', pkg.fixTarget ? 'Actualizar a ' + pkg.fixTarget : 'Sin versión corregida publicada'));

      row.tabIndex = 0;
      var tipGroup = scaTipGroup(pkg);
      row.addEventListener('mouseenter', function (event) {
        showTip(tipGroup, event.clientX, event.clientY);
      });
      row.addEventListener('mousemove', function (event) {
        placeTip(event.clientX, event.clientY);
      });
      row.addEventListener('mouseleave', hideTip);
      row.addEventListener('focus', function () {
        var rect = row.getBoundingClientRect();
        showTip(tipGroup, rect.left, rect.bottom);
      });
      row.addEventListener('blur', hideTip);

      var detailsRow = el('tr', 'details');
      detailsRow.hidden = true;
      var cell = el('td');
      cell.colSpan = 6;
      cell.appendChild(el('pre', '', JSON.stringify(pkg, null, 2)));
      detailsRow.appendChild(cell);
      row.addEventListener('click', function () {
        hideTip();
        detailsRow.hidden = !detailsRow.hidden;
      });

      tbody.appendChild(row);
      tbody.appendChild(detailsRow);
    });

    table.appendChild(tbody);
    // If filter resulted in empty table, show message instead
    if (tbody.children.length === 0 && currentFilter !== null) {
      results.appendChild(el('div', 'notice', 'No hay dependencias vulnerables de esta severidad en el filtro actual.'));
    } else {
      results.appendChild(table);
    }
  }

  function hideTip() {
    tip.hidden = true;
    tip.textContent = '';
  }

  function placeTip(x, y) {
    var pad = 12;
    var box = tip.getBoundingClientRect();
    var left = x + 16;
    var top = y + 18;
    if (left + box.width + pad > window.innerWidth) left = x - box.width - 16;
    if (top + box.height + pad > window.innerHeight) top = y - box.height - 18;
    tip.style.left = Math.max(pad, left) + 'px';
    tip.style.top = Math.max(pad, top) + 'px';
  }

  function showTip(group, x, y) {
    tip.textContent = '';

    var head = el('div', 'tip-head');
    head.appendChild(el('span', 'badge ' + group.bucket, BUCKET_LABELS[group.bucket] || group.bucket));
    head.appendChild(el('span', 'tip-rule', group.ruleId));
    tip.appendChild(head);

    tip.appendChild(el('div', 'tip-title', 'Por qué se marcó'));
    tip.appendChild(el('p', '', group.why || group.message || ''));

    if (group.evidence && group.evidence.length > 0) {
      tip.appendChild(
        el(
          'div',
          'tip-title',
          group.count > 1 ? 'Evidencia (primera coincidencia)' : 'Evidencia',
        ),
      );
      var list = el('ul');
      group.evidence.forEach(function (line) {
        list.appendChild(el('li', '', line));
      });
      tip.appendChild(list);
    }

    if (group.fix) {
      tip.appendChild(el('div', 'tip-title', 'Cómo solucionarlo'));
      tip.appendChild(el('p', 'tip-fix', group.fix));
    }

    tip.appendChild(el('div', 'tip-title', 'Categoría de triaje'));
    tip.appendChild(el('p', '', group.reason || ''));
    tip.appendChild(el('p', 'tip-next', group.nextStep || ''));

    tip.appendChild(el('div', 'tip-title', 'Ubicación'));
    tip.appendChild(
      el(
        'p',
        '',
        group.file + ':' + group.lines[0] +
          (group.count > 1 ? ' (+' + (group.count - 1) + ' línea(s) más)' : ''),
      ),
    );

    tip.appendChild(el('div', 'tip-foot', 'Haz clic en la fila para ver el detalle completo.'));
    tip.hidden = false;
    placeTip(x, y);
  }

  function renderGroups(groups) {
    var table = el('table');
    var thead = el('thead');
    var headRow = el('tr');
    ['Triaje', 'Nivel', 'Regla', 'Ubicación', 'Problema'].forEach(function (label) {
      headRow.appendChild(el('th', '', label));
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    var tbody = el('tbody');
    groups.forEach(function (group) {
      // Determine severity key
      var severityKey;
      if (group.bucket === 'confirmed' || group.bucket === 'review') {
        severityKey = 'high';
      } else if (group.bucket === 'likely-example') {
        severityKey = 'medium';
      } else {
        severityKey = 'low';
      }
      // Apply filter: only show groups matching currentFilter
      if (currentFilter !== null && severityKey !== currentFilter) {
        return; // Skip this group (don't add to tbody)
      }
      var row = el('tr');
      row.setAttribute('data-severity', severityKey);
      row.appendChild(el('td')).appendChild(
        el('span', 'badge ' + group.bucket, BUCKET_LABELS[group.bucket] || group.bucket),
      );

      var levelCell = row.appendChild(el('td'));
      var level = group.level || 'none';
      levelCell.appendChild(el('span', 'badge ' + level, LEVEL_LABELS[level] || level));

      row.appendChild(el('td')).appendChild(el('span', 'rule', group.ruleId));

      var where = group.file + ':' + group.lines[0] + (group.count > 1 ? '  x' + group.count : '');
      row.appendChild(el('td')).appendChild(el('span', 'loc', where));

      var problem = row.appendChild(el('td'));
      problem.appendChild(document.createTextNode(group.message || ''));

      row.tabIndex = 0;
      row.addEventListener('mouseenter', function (event) {
        showTip(group, event.clientX, event.clientY);
      });
      row.addEventListener('mousemove', function (event) {
        placeTip(event.clientX, event.clientY);
      });
      row.addEventListener('mouseleave', hideTip);
      row.addEventListener('focus', function () {
        var rect = row.getBoundingClientRect();
        showTip(group, rect.left, rect.bottom);
      });
      row.addEventListener('blur', hideTip);

      var detailsRow = el('tr', 'details');
      detailsRow.hidden = true;
      var cell = el('td');
      cell.colSpan = 5;
      cell.appendChild(el('pre', '', JSON.stringify({
        triage: group.bucket,
        reason: group.reason,
        ruleId: group.ruleId,
        level: group.level,
        file: group.file,
        lines: group.lines,
        occurrences: group.count,
        message: group.message
      }, null, 2)));
      detailsRow.appendChild(cell);

      row.addEventListener('click', function () {
        hideTip();
        detailsRow.hidden = !detailsRow.hidden;
      });
      tbody.appendChild(row);
      tbody.appendChild(detailsRow);
    });
    table.appendChild(tbody);
    // If filter resulted in empty table, show message instead
    if (tbody.children.length === 0 && currentFilter !== null) {
      results.appendChild(el('div', 'notice', 'No hay hallazgos de esta severidad en la tabla de triaje. Los hallazgos SCA se muestran en la tabla de dependencias.'));
    } else {
      results.appendChild(table);
    }
  }

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    var mode = modeSelect.value;
    var target = targetInput.value.trim();
    if ((mode === 'web' || mode === 'repo') && !target) {
      setStatus(
        mode === 'web'
          ? 'Introduce una URL para analizar.'
          : 'Introduce un repositorio: owner/repo o su URL.',
        true,
      );
      return;
    }

    // Show spinner and hide previous results
    document.getElementById('spinner-container').classList.add('active');
    document.getElementById('dashboard-container').hidden = true;
    document.getElementById('report-actions').hidden = true;
    summary.textContent = '';
    results.textContent = '';
    tableHint.hidden = true;
    hideTip();
    if (scanController) scanController.abort();
    var controller = new AbortController();
    scanController = controller;
    runButton.disabled = true;

    fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mode: mode, target: target }),
      signal: controller.signal
    })
      .then(function (response) {
        return response.json().then(function (body) { return { ok: response.ok, body: body }; });
      })
      .then(function (result) {
        if (scanController !== controller) return;
        if (!result.ok) throw new Error(result.body && result.body.error ? result.body.error : 'El escaneo falló');
        var data = result.body;
        // Hide spinner and show results
        document.getElementById('spinner-container').classList.remove('active');
        document.getElementById('dashboard-container').hidden = false;
        document.getElementById('report-actions').hidden = false;
        summary.textContent = '';
        results.textContent = '';
        tableHint.hidden = false;
        // ... rest of existing code continues below
        var groups = data.triage ? data.triage.groups : [];
        var otherGroups = groups.filter(function (group) {
          return !group.ruleId || group.ruleId.indexOf('sca/') !== 0;
        });
        renderSummary(data);
        renderDashboard(data);
        renderNotices(data);
        renderProvenance(data.provenance);
        renderSca(data.sca);
        // Reset filter when starting a new scan
        currentFilter = null;
        updateFilterUI();

        if (otherGroups.length > 0) {
          renderGroups(otherGroups);
          tableHint.hidden = false;
        } else if (!data.sca) {
          results.appendChild(el('div', 'empty', 'No se encontraron hallazgos en este objetivo.'));
        }
        setStatus('Escaneado ' + data.target + ' en ' + data.elapsedMs + ' ms', false);
        document.getElementById('report-actions').hidden = false;
      })
      .catch(function (error) {
        if (error && error.name === 'AbortError') return;
        if (scanController !== controller) return;
        document.getElementById('spinner-container').classList.remove('active');
        setStatus(error && error.message ? error.message : String(error), true);
      })
      .then(function () {
        runButton.disabled = false;
        scanController = null;
      });
  });

  function downloadText(filename, content, mime) {
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  document.getElementById('print-report').addEventListener('click', function () {
    window.print();
  });

  document.getElementById('export-csv').addEventListener('click', function () {
    fetch('/api/report-csv')
      .then(function (r) {
        if (!r.ok) throw new Error('Error ' + r.status);
        return r.text();
      })
      .then(function (t) { downloadText('seginfo-informe.csv', t, 'text/csv;charset=utf-8'); })
      .catch(function (e) { setStatus(e.message, true); });
  });

  document.getElementById('export-json').addEventListener('click', function () {
    fetch('/api/report-json')
      .then(function (r) {
        if (!r.ok) throw new Error('Error ' + r.status);
        return r.text();
      })
      .then(function (t) { downloadText('seginfo-informe.json', t, 'application/json;charset=utf-8'); })
      .catch(function (e) { setStatus(e.message, true); });
  });
})();
</script>
</body>
</html>`;
