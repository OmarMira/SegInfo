import type { Finding, SarifLevel } from './sarif.js';
import {
  SEVERITY_LABELS,
  severityFromLevel,
  severityFromSca,
  type Dashboard,
  type SeverityKey,
} from './dashboard.js';
import type { ScaPackage, ScaView } from '../triage/sca-packages.js';
import { BUCKET_ADVICE, type TriageBucket, type TriageSummary } from '../triage/triage.js';
import type { Provenance } from '../server/provenance.js';

/**
 * Standalone report generation (HTML, CSV, JSON).
 *
 * The report is built server-side so the browser never re-implements the
 * renderer, and the HTML is script-free: it is safe to open, print or attach.
 * Every dynamic value is escaped; CSV cells are quoted and guarded against
 * spreadsheet formula injection.
 */

export type ReportFormat = 'html' | 'csv' | 'json';

export interface ReportTriageGroup {
  key: string;
  ruleId: string;
  file: string;
  message: string;
  level: SarifLevel;
  bucket: TriageBucket;
  reason: string;
  why: string;
  evidence: string[];
  fix: string;
  nextStep: string;
  count: number;
  lines: number[];
}

/** The subset of the scan response the report renders (structurally compatible). */
export interface ReportScan {
  mode: string;
  target: string;
  elapsedMs: number;
  findings: Finding[];
  skipped: { module: string; reason: string }[];
  failures: { module: string; message: string }[];
  triage: { summary: TriageSummary; groups: ReportTriageGroup[] };
  sca?: ScaView;
  provenance: Provenance;
  dashboard: Dashboard;
}

const BUCKET_LABELS: Record<TriageBucket, string> = {
  confirmed: 'Confirmado',
  review: 'Revisar',
  'likely-example': 'Probable ejemplo',
};

const STATUS_LABELS: Record<string, string> = {
  clean: 'Sin hallazgos',
  findings: 'Con hallazgos',
  skipped: 'Omitido',
  failed: 'Falló',
};

const ORIGIN_LABELS: Record<string, string> = {
  'repository-clone': 'Repositorio clonado en una copia temporal (se borra al terminar)',
  'local-path': 'Ruta local escaneada en este equipo',
  'remote-url': 'URL en vivo',
};

export const REPORT_DISCLAIMER =
  'Los hallazgos son indicios que requieren revisión humana: una coincidencia de patrón no ' +
  'prueba explotación, y un aviso de dependencia no prueba que el código vulnerable sea ' +
  'alcanzable. La marca KEV (CISA) indica explotación conocida en el mundo real y se cuenta ' +
  'aparte; no cambia la severidad publicada del aviso. Sin hallazgos no significa que el ' +
  'sistema sea seguro: los módulos solo reportan los problemas que sus reglas detectan.';

function escapeHtml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function text(value: unknown): string {
  return value === null || value === undefined ? '' : String(value);
}

function stringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string')
    : [];
}

function numberList(value: unknown): number[] {
  return Array.isArray(value)
    ? value.filter((item): item is number => typeof item === 'number')
    : [];
}

function badge(key: SeverityKey): string {
  return `<span class="badge ${key}">${escapeHtml(SEVERITY_LABELS[key])}</span>`;
}

function bucketBadge(bucket: TriageBucket): string {
  return `<span class="badge bucket-${escapeHtml(bucket)}">${escapeHtml(
    BUCKET_LABELS[bucket] ?? bucket,
  )}</span>`;
}

function directLabel(direct: boolean | null): string {
  if (direct === true) return 'Directa';
  if (direct === false) return 'Transitiva';
  return 'Directness desconocida';
}

function devLabel(dev: boolean | null): string {
  if (dev === true) return 'solo desarrollo';
  if (dev === false) return 'producción';
  return 'entorno desconocido';
}

/** Groups the package view does not represent, so no SCA finding disappears. */
function orphanScaGroups(scan: ReportScan): ReportTriageGroup[] {
  const represented = new Set<string>();
  for (const pkg of scan.sca?.packages ?? []) {
    for (const advisory of pkg.advisories) represented.add(advisory.ruleId);
  }
  return (scan.triage?.groups ?? []).filter(
    (group) => group.ruleId.startsWith('sca/') && !represented.has(group.ruleId),
  );
}

function otherGroups(scan: ReportScan): ReportTriageGroup[] {
  return (scan.triage?.groups ?? []).filter((group) => !group.ruleId.startsWith('sca/'));
}

function historyText(history: NonNullable<Provenance['scope']['history']>): string {
  if (!history.attempted) return 'No solicitado';
  if (!history.gitRepository) return 'No aplica: el objetivo no es un repositorio git';
  let value = `${history.commitsScanned} commit(s) inspeccionado(s)`;
  if (history.shallow === true) value += ' · clon superficial: historial incompleto';
  if (history.truncated) value += ' · se alcanzó el límite de commits';
  if (history.error) value += ` · error: ${history.error}`;
  return value;
}

function provenanceRows(scan: ReportScan): Array<[string, string]> {
  const prov = scan.provenance;
  const rows: Array<[string, string]> = [];
  const push = (label: string, value: unknown): void => {
    const rendered = text(value);
    if (rendered !== '') rows.push([label, rendered]);
  };

  push('Origen', ORIGIN_LABELS[prov.origin] ?? prov.origin);
  push('Fuente', prov.source);
  push('Ref solicitada', prov.requestedRef);
  push('Rama / ref', prov.ref);
  push('Commit', prov.commit ? prov.commit.slice(0, 12) : null);
  if (prov.dirty === true) push('Estado del checkout', 'Con cambios sin commitear');
  else if (prov.dirty === false) push('Estado del checkout', 'Sin cambios sin commitear');
  push('Escaneado', prov.scannedAt);

  const scope = prov.scope;
  if (scope) {
    push('Contenido actual', scope.workingTree ? 'Recorrido completo de archivos' : 'No se recorrió');
    if (!scope.history) {
      push('Historial de git', scope.gitHistory ? 'Analizado' : 'No analizado');
    } else {
      push('Historial de git', historyText(scope.history));
    }
    if (scope.manifests && scope.manifests.length > 0) {
      push('Manifiestos SCA', scope.manifests.join(', '));
    }
  }

  const vulnerabilityData = prov.vulnerabilityData;
  if (vulnerabilityData) {
    let value = vulnerabilityData.source;
    value += vulnerabilityData.latestAdvisoryUpdate
      ? ` · aviso modificado más reciente: ${vulnerabilityData.latestAdvisoryUpdate}`
      : ' · los avisos consultados no publican fecha de modificación';
    push('Datos de vulnerabilidades', value);
  }
  return rows;
}

function renderDefinitionList(rows: Array<[string, string]>): string {
  if (rows.length === 0) return '';
  const body = rows
    .map(
      ([label, value]) =>
        `<dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd>`,
    )
    .join('');
  return `<dl>${body}</dl>`;
}

function renderSeverityBar(scan: ReportScan): string {
  const dash = scan.dashboard;
  if (dash.totalFindings === 0) {
    return '<div class="sevbar"><span class="seg empty"></span></div>';
  }
  const segments = dash.severity
    .filter((slice) => slice.count > 0)
    .map((slice) => {
      const width = (slice.count / dash.totalFindings) * 100;
      return (
        `<span class="seg ${slice.key}" style="width:${width.toFixed(3)}%" ` +
        `title="${escapeHtml(`${slice.label}: ${slice.count}`)}"></span>`
      );
    })
    .join('');
  return `<div class="sevbar">${segments}</div>`;
}

function renderDashboard(scan: ReportScan): string {
  const dash = scan.dashboard;
  const severityRows = dash.severity
    .map(
      (slice) =>
        `<tr><td>${badge(slice.key)}</td><td>${slice.count}</td><td>${slice.percent}%</td></tr>`,
    )
    .join('');

  const moduleRows = dash.modules
    .map((module) => {
      const status = STATUS_LABELS[module.status] ?? module.status;
      const className = module.status === 'clean' ? 'ok' : module.status;
      const detail =
        module.status === 'findings'
          ? `${module.findings} hallazgo(s)`
          : module.detail
            ? module.detail
            : '';
      return (
        `<tr><td class="mono">${escapeHtml(module.module)}</td>` +
        `<td><span class="status ${className}">${escapeHtml(status)}</span></td>` +
        `<td>${escapeHtml(detail)}</td></tr>`
      );
    })
    .join('');

  const sca = dash.sca
    ? `<p class="meta">SCA: ${dash.sca.packages} paquete(s) · ${dash.sca.advisories} aviso(s) ` +
      `distinto(s) · ${dash.sca.occurrences} ocurrencia(s) · ${dash.sca.direct} directo(s) · ` +
      `${dash.sca.transitive} transitivo(s) · ${dash.sca.dev} de desarrollo</p>`
    : '';

  return `<section class="block">
<h2>Resumen por severidad</h2>
<p class="lead">${dash.totalFindings} hallazgo(s) · ${dash.cleanModules} módulo(s) sin hallazgos</p>
${renderSeverityBar(scan)}
<table class="tight">
<thead><tr><th>Severidad</th><th>Hallazgos</th><th>Porcentaje</th></tr></thead>
<tbody>${severityRows}</tbody>
</table>
<h3>Estado de los módulos</h3>
<table class="tight">
<thead><tr><th>Módulo</th><th>Estado</th><th>Detalle</th></tr></thead>
<tbody>${moduleRows}</tbody>
</table>
${sca}
<p class="note">${escapeHtml(dash.note)}</p>
</section>`;
}

function renderTriage(scan: ReportScan): string {
  const summary = scan.triage?.summary;
  if (!summary) return '';
  const rows = (
    [
      ['confirmed', summary.confirmed],
      ['review', summary.review],
      ['likely-example', summary.likelyExample],
    ] as Array<[TriageBucket, number]>
  )
    .map(
      ([bucket, count]) =>
        `<tr><td>${bucketBadge(bucket)}</td><td>${count}</td>` +
        `<td>${escapeHtml(BUCKET_ADVICE[bucket])}</td></tr>`,
    )
    .join('');
  return `<section class="block">
<h2>Triaje</h2>
<p class="meta">Total: ${summary.total} · Confirmados: ${summary.confirmed} · Por revisar: ${summary.review} · Probables ejemplos: ${summary.likelyExample}</p>
<table class="tight">
<thead><tr><th>Categoría</th><th>Hallazgos</th><th>Qué hacer</th></tr></thead>
<tbody>${rows}</tbody>
</table>
</section>`;
}

function renderAdvisoryRows(pkg: ScaPackage): string {
  return pkg.advisories
    .map((advisory) => {
      const severity = severityFromSca(advisory.severity, advisory.level);
      const date = advisory.advisoryModified ?? advisory.advisoryPublished ?? '—';
      const locations =
        advisory.locations.length > 0
          ? advisory.locations.map((item) => `${item.file}:${item.line}`).join(', ')
          : '—';
      return (
        `<tr><td class="mono">${escapeHtml(advisory.vulnerabilityId)}</td>` +
        `<td>${badge(severity)} <span class="mono">${escapeHtml(advisory.severity)}</span></td>` +
        `<td>${escapeHtml(advisory.level)}</td>` +
        `<td>${advisory.kev ? 'Sí' : 'No'}</td>` +
        `<td>${escapeHtml(advisory.fixedIn.length > 0 ? advisory.fixedIn.join(', ') : '—')}</td>` +
        `<td>${escapeHtml(date)}</td>` +
        `<td class="mono">${escapeHtml(locations)}</td>` +
        `<td>${advisory.occurrences}</td></tr>`
      );
    })
    .join('');
}

function renderPackage(pkg: ScaPackage): string {
  const severity = severityFromSca(pkg.severity, pkg.level);
  const paths = pkg.paths.length > 0 ? pkg.paths.join(' | ') : '—';
  const pathsNote =
    pkg.pathsTruncated && pkg.pathsTotal !== null
      ? ` (mostrando ${pkg.paths.length} de ${pkg.pathsTotal})`
      : '';
  const locations =
    pkg.locations.length > 0
      ? pkg.locations.map((item) => `${item.file}:${item.line}`).join(', ')
      : '—';
  return `<article class="item">
<h3><span class="mono">${escapeHtml(pkg.name)}@${escapeHtml(pkg.version)}</span> ${badge(severity)} ${bucketBadge(pkg.bucket)}</h3>
<p class="meta">${escapeHtml(pkg.ecosystem)} · ${escapeHtml(directLabel(pkg.direct))} · ${escapeHtml(devLabel(pkg.dev))} · ${pkg.advisoryCount} aviso(s) · ${pkg.occurrenceCount} ocurrencia(s)</p>
${renderDefinitionList([
  ['Avisos', pkg.advisories.map((advisory) => advisory.vulnerabilityId).join(', ')],
  ['Introducida por', pkg.introducedBy.length > 0 ? pkg.introducedBy.join(', ') : '—'],
  ['Rutas', paths + pathsNote],
  ['Ubicaciones', locations],
  ['Versión corregida', pkg.fixTarget ?? 'Sin versión corregida publicada'],
])}
<p><b>Por qué:</b> ${escapeHtml(pkg.why)}</p>
<p><b>Cómo solucionarlo:</b> ${escapeHtml(pkg.fix)}</p>
<table class="tight">
<thead><tr><th>Aviso</th><th>Severidad</th><th>Nivel SARIF</th><th>KEV</th><th>Corregido en</th><th>Fecha del aviso</th><th>Ubicaciones</th><th>Ocurrencias</th></tr></thead>
<tbody>${renderAdvisoryRows(pkg)}</tbody>
</table>
</article>`;
}

function renderSca(scan: ReportScan): string {
  const sca = scan.sca;
  if (!sca) return '';
  if (sca.packages.length === 0) {
    return `<section class="block"><h2>Dependencias vulnerables (agrupadas por paquete)</h2>
<p class="note">El módulo SCA se ejecutó y no encontró dependencias vulnerables en los manifiestos.</p></section>`;
  }
  const unclassified =
    sca.summary.unclassified > 0
      ? `<p class="note">${sca.summary.unclassified} hallazgo(s) SCA sin datos de paquete: se listan aparte, nunca se descartan.</p>`
      : '';
  return `<section class="block">
<h2>Dependencias vulnerables (agrupadas por paquete)</h2>
<p class="meta">${sca.summary.packages} paquete(s) · ${sca.summary.advisories} aviso(s) distinto(s) · ${sca.summary.occurrences} ocurrencia(s) · ${sca.summary.directPackages} directo(s), ${sca.summary.transitivePackages} transitivo(s)</p>
${unclassified}
${sca.packages.map(renderPackage).join('\n')}
</section>`;
}

function renderGroup(group: ReportTriageGroup): string {
  const severity = severityFromLevel(group.level);
  const lines = numberList(group.lines);
  const location = `${text(group.file)}:${lines.length > 0 ? lines.join(', ') : '—'}`;
  const evidence = stringList(group.evidence);
  const evidenceHtml =
    evidence.length > 0
      ? `<p><b>Evidencia:</b></p><ul>${evidence
          .map((item) => `<li>${escapeHtml(item)}</li>`)
          .join('')}</ul>`
      : '';
  return `<article class="item">
<h3>${badge(severity)} <span class="mono">${escapeHtml(group.ruleId)}</span> ${bucketBadge(group.bucket)}</h3>
<p class="meta mono">${escapeHtml(location)} · ${group.count} ocurrencia(s)</p>
<p>${escapeHtml(group.message)}</p>
<p><b>Por qué se marcó:</b> ${escapeHtml(group.why)}</p>
${evidenceHtml}
<p><b>Cómo solucionarlo:</b> ${escapeHtml(group.fix)}</p>
<p><b>Categoría de triaje:</b> ${escapeHtml(group.reason)}</p>
<p><b>Siguiente paso:</b> ${escapeHtml(group.nextStep)}</p>
</article>`;
}

function renderFindings(scan: ReportScan): string {
  const groups = otherGroups(scan);
  const orphans = orphanScaGroups(scan);
  const all = [...groups, ...orphans];
  if (all.length === 0) {
    if ((scan.findings?.length ?? 0) === 0) {
      return '<section class="block"><h2>Hallazgos</h2><p class="note">No se encontraron hallazgos en este objetivo.</p></section>';
    }
    return '';
  }
  return `<section class="block">
<h2>Hallazgos detallados (${all.length} grupo(s))</h2>
${all.map(renderGroup).join('\n')}
</section>`;
}

const REPORT_STYLE = `
:root { color-scheme: light; }
* { box-sizing: border-box; }
body {
  margin: 0 auto;
  padding: 28px 22px 48px;
  max-width: 1000px;
  background: #ffffff;
  color: #1a2233;
  font: 14px/1.55 ui-sans-serif, system-ui, "Segoe UI", Roboto, sans-serif;
}
h1 { margin: 0 0 6px; font-size: 24px; letter-spacing: -0.02em; }
h2 { margin: 0 0 10px; font-size: 18px; }
h3 { margin: 0 0 8px; font-size: 15px; }
p { margin: 6px 0; }
.meta { color: #5a6780; font-size: 12.5px; }
.lead { font-size: 15px; font-weight: 600; }
.note { color: #5a6780; font-size: 12.5px; }
.mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12.5px; word-break: break-word; }
header.report-head { border-bottom: 2px solid #1a2233; padding-bottom: 12px; margin-bottom: 18px; }
section.block { margin: 0 0 22px; }
article.item { border: 1px solid #d8deea; border-radius: 10px; padding: 12px 14px; margin: 0 0 12px; break-inside: avoid; }
dl { display: grid; grid-template-columns: minmax(140px, max-content) 1fr; gap: 4px 14px; margin: 8px 0; font-size: 13px; }
dt { color: #5a6780; }
dd { margin: 0; word-break: break-word; }
table { width: 100%; border-collapse: collapse; margin: 8px 0; font-size: 12.5px; }
th, td { border: 1px solid #d8deea; padding: 5px 7px; text-align: left; vertical-align: top; }
th { background: #f2f5fb; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #44506a; }
table.tight td, table.tight th { padding: 4px 6px; }
ul { margin: 4px 0; padding-left: 18px; }
li { margin: 2px 0; }
.badge { display: inline-block; border-radius: 6px; padding: 1px 7px; font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; }
.badge.critical { background: #ffe1e8; color: #a30021; }
.badge.high { background: #ffe8dc; color: #a33500; }
.badge.medium { background: #fff3d1; color: #7d5200; }
.badge.low { background: #ddf5fc; color: #005b72; }
.badge.info { background: #edf0f6; color: #46536b; }
.badge.bucket-confirmed { background: #dcf7e7; color: #0d6b39; }
.badge.bucket-review { background: #fff3d1; color: #7d5200; }
.badge.bucket-likely-example { background: #edf0f6; color: #46536b; }
.status { font-weight: 700; }
.status.ok { color: #0d7a42; }
.status.findings { color: #a33500; }
.status.skipped { color: #5a6780; }
.status.failed { color: #b00020; }
.sevbar { display: flex; width: 100%; height: 16px; border-radius: 999px; overflow: hidden; background: #eef1f7; border: 1px solid #d8deea; margin: 10px 0 14px; }
.seg { display: block; height: 100%; }
.seg.empty { flex: 1 1 auto; background: #9fe3bb; }
.seg.critical { background: #c81e45; }
.seg.high { background: #e8590c; }
.seg.medium { background: #e8a300; }
.seg.low { background: #0a93ad; }
.seg.info { background: #8b9bbd; }
footer.foot { border-top: 1px solid #d8deea; margin-top: 24px; padding-top: 12px; color: #5a6780; font-size: 12px; }
@page { size: A4; margin: 14mm; }
@media print {
  body { padding: 0; max-width: none; font-size: 11.5px; }
  article.item { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
  table { break-inside: auto; }
  tr { break-inside: avoid; }
}
`;

/** Self-contained, script-free, print-ready HTML report. */
export function buildReportHtml(scan: ReportScan): string {
  const provRows = provenanceRows(scan);
  const title = `Informe SegInfo — ${text(scan.target) || 'escaneo'}`;
  return `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)}</title>
<style>${REPORT_STYLE}</style>
</head>
<body>
<header class="report-head">
<h1>Informe de seguridad — SegInfo Secure Scan</h1>
<p class="meta">Modo <b>${escapeHtml(scan.mode)}</b> · Objetivo <b>${escapeHtml(scan.target)}</b> · ${escapeHtml(scan.elapsedMs)} ms</p>
<p class="meta">Escaneado: ${escapeHtml(scan.provenance?.scannedAt ?? '')}</p>
</header>
<section class="block">
<h2>Procedencia del escaneo</h2>
${renderDefinitionList(provRows)}
</section>
${renderDashboard(scan)}
${renderTriage(scan)}
${renderSca(scan)}
${renderFindings(scan)}
<footer class="foot">
<p>${escapeHtml(REPORT_DISCLAIMER)}</p>
<p>Informe generado por SegInfo Secure Scan. Los porcentajes se calculan sobre los hallazgos del informe, no sobre comprobaciones.</p>
</footer>
</body>
</html>`;
}

const CSV_COLUMNS = [
  'tipo',
  'seccion',
  'nivel',
  'severidad',
  'triaje',
  'regla',
  'archivo',
  'linea',
  'ocurrencias',
  'mensaje',
  'paquete',
  'version',
  'ecosistema',
  'directo',
  'dev',
  'avisos',
  'correccion',
  'por_que',
  'evidencia',
] as const;

type CsvRow = Partial<Record<(typeof CSV_COLUMNS)[number], string | number>>;

function csvCell(value: string | number | undefined): string {
  let rendered = value === undefined || value === null ? '' : String(value);
  // Spreadsheet formula injection: never let a finding start a formula.
  if (/^[=+\-@\t\r]/.test(rendered)) rendered = `'${rendered}`;
  if (/[",\r\n]/.test(rendered)) rendered = `"${rendered.replace(/"/g, '""')}"`;
  return rendered;
}

function csvRows(scan: ReportScan): CsvRow[] {
  const rows: CsvRow[] = [];

  for (const slice of scan.dashboard.severity) {
    rows.push({
      tipo: 'resumen',
      seccion: 'severidad',
      nivel: slice.label,
      ocurrencias: slice.count,
      mensaje: `${slice.percent}%`,
    });
  }
  for (const module of scan.dashboard.modules) {
    rows.push({
      tipo: 'resumen',
      seccion: 'modulo',
      regla: module.module,
      nivel: STATUS_LABELS[module.status] ?? module.status,
      ocurrencias: module.findings,
      mensaje: module.detail ?? '',
    });
  }

  for (const pkg of scan.sca?.packages ?? []) {
    const severity = severityFromSca(pkg.severity, pkg.level);
    rows.push({
      tipo: 'paquete',
      seccion: 'sca',
      nivel: SEVERITY_LABELS[severity],
      severidad: pkg.severity,
      triaje: pkg.bucket,
      regla: pkg.key,
      archivo: pkg.locations.map((item) => item.file).join(' '),
      linea: pkg.locations.map((item) => item.line).join(' '),
      ocurrencias: pkg.occurrenceCount,
      mensaje: pkg.advisories.map((advisory) => advisory.vulnerabilityId).join(' '),
      paquete: pkg.name,
      version: pkg.version,
      ecosistema: pkg.ecosystem,
      directo: directLabel(pkg.direct),
      dev: pkg.dev === true ? 'si' : pkg.dev === false ? 'no' : 'desconocido',
      avisos: pkg.advisoryCount,
      correccion: pkg.fix,
      por_que: pkg.why,
      evidencia: [...pkg.introducedBy, ...pkg.paths].join(' | '),
    });
  }

  for (const group of [...otherGroups(scan), ...orphanScaGroups(scan)]) {
    rows.push({
      tipo: 'hallazgo',
      seccion: 'hallazgo',
      nivel: SEVERITY_LABELS[severityFromLevel(group.level)],
      severidad: group.level,
      triaje: group.bucket,
      regla: group.ruleId,
      archivo: group.file,
      linea: numberList(group.lines).join(' '),
      ocurrencias: group.count,
      mensaje: group.message,
      correccion: group.fix,
      por_que: group.why,
      evidencia: stringList(group.evidence).join(' | '),
    });
  }

  return rows;
}

/** UTF-8 CSV (with BOM for Excel) of the summary plus every actionable row. */
export function buildReportCsv(scan: ReportScan): string {
  const lines = [CSV_COLUMNS.join(',')];
  for (const row of csvRows(scan)) {
    lines.push(CSV_COLUMNS.map((column) => csvCell(row[column])).join(','));
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

/** Machine-readable report: metadata plus the full scan payload. */
export function buildReportJson(scan: ReportScan): string {
  return JSON.stringify(
    {
      report: {
        tool: 'seginfo-secure-scan',
        schemaVersion: 1,
        generatedAt: new Date().toISOString(),
        disclaimer: REPORT_DISCLAIMER,
      },
      scan,
    },
    null,
    2,
  );
}

/** Deterministic, filesystem-safe attachment name. */
export function reportFilename(format: ReportFormat, scan: ReportScan): string {
  const stamp =
    text(scan.provenance?.scannedAt)
      .replace(/[^0-9]/g, '')
      .slice(0, 14) || 'escaneo';
  return `seginfo-informe-${stamp}.${format}`;
}
