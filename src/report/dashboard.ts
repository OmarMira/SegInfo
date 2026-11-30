import type { Finding, SarifLevel } from './sarif.js';
import type { ScaView } from '../triage/sca-packages.js';

/**
 * Severity dashboard: percentages over findings plus module health.
 *
 * The engines only emit findings, never positive checks, so this module never
 * pretends to measure "checks passed". Percentages are computed over findings
 * and the green part is a module-level statement: a module ran and produced
 * zero findings after the ignore filter.
 */

export type SeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_KEYS: readonly SeverityKey[] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
];

export const SEVERITY_LABELS: Record<SeverityKey, string> = {
  critical: 'Crítico',
  high: 'Alto',
  medium: 'Medio',
  low: 'Bajo',
  info: 'Informativo',
};

export type ModuleStatus = 'clean' | 'findings' | 'skipped' | 'failed';

export interface ModuleHealth {
  module: string;
  status: ModuleStatus;
  /** Findings this module contributed to the report. */
  findings: number;
  /** Skip/failure reason, `null` when the module ran. */
  detail: string | null;
}

export interface SeveritySlice {
  key: SeverityKey;
  label: string;
  count: number;
  /** Share of `totalFindings`, rounded to one decimal. */
  percent: number;
}

export interface DashboardSca {
  packages: number;
  advisories: number;
  occurrences: number;
  direct: number;
  transitive: number;
  unknownDirectness: number;
  dev: number;
}

export interface Dashboard {
  totalFindings: number;
  severity: SeveritySlice[];
  modules: ModuleHealth[];
  /** Modules that ran and produced zero findings. */
  cleanModules: number;
  /** SCA rollup, present only when the SCA module ran. */
  sca: DashboardSca | null;
  /** Honest explanation of what the percentages and the green mean. */
  note: string;
}

export const DASHBOARD_NOTE =
  'Los porcentajes se calculan sobre los hallazgos, no sobre comprobaciones: los motores solo ' +
  'reportan problemas, así que no existe un porcentaje de comprobaciones superadas. ' +
  '«Sin hallazgos» significa que el módulo se ejecutó y no aportó hallazgos al informe; ' +
  'no prueba que los controles estén bien.';

const LEVEL_SEVERITY: Record<SarifLevel, SeverityKey> = {
  error: 'high',
  warning: 'medium',
  note: 'low',
  none: 'info',
};

/** OSV `database_specific.severity` values, mapped without inventing detail. */
const OSV_SEVERITY: Record<string, SeverityKey> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MODERATE: 'medium',
  MEDIUM: 'medium',
  LOW: 'low',
};

/** SARIF level alone cannot tell critical from high, so `error` is `Alto`. */
export function severityFromLevel(level: SarifLevel): SeverityKey {
  return LEVEL_SEVERITY[level] ?? 'info';
}

/** SCA uses the published severity first and falls back to the SARIF level. */
export function severityFromSca(severity: string, level: SarifLevel): SeverityKey {
  const mapped = OSV_SEVERITY[severity.trim().toUpperCase()];
  return mapped ?? severityFromLevel(level);
}

export function severityOf(finding: Finding): SeverityKey {
  if (finding.ruleId.startsWith('sca/')) {
    const raw = finding.properties?.severity;
    if (typeof raw === 'string') return severityFromSca(raw, finding.level);
  }
  return severityFromLevel(finding.level);
}

export interface DashboardInput {
  findings: Finding[];
  /**
   * Enabled module ids. When omitted, the module list is derived from the
   * findings, skips and failures, so a report built from a posted scan is
   * still internally consistent.
   */
  modules?: string[];
  skipped?: { module: string; reason: string }[];
  failures?: { module: string; message: string }[];
  sca?: ScaView | null;
}

function moduleOf(ruleId: string): string {
  const index = ruleId.indexOf('/');
  return index > 0 ? ruleId.slice(0, index) : ruleId;
}

function orderedModules(input: DashboardInput, perModule: Map<string, number>): string[] {
  if (input.modules && input.modules.length > 0) return [...input.modules];
  const derived = new Set<string>([
    ...perModule.keys(),
    ...(input.skipped ?? []).map((entry) => entry.module),
    ...(input.failures ?? []).map((entry) => entry.module),
  ]);
  return [...derived].sort();
}

/** Builds the severity percentages and the module health list. */
export function buildDashboard(input: DashboardInput): Dashboard {
  const findings = input.findings;
  const skipped = input.skipped ?? [];
  const failures = input.failures ?? [];

  const counts: Record<SeverityKey, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const perModule = new Map<string, number>();
  for (const finding of findings) {
    counts[severityOf(finding)] += 1;
    const module = moduleOf(finding.ruleId);
    perModule.set(module, (perModule.get(module) ?? 0) + 1);
  }

  const total = findings.length;
  const severity: SeveritySlice[] = SEVERITY_KEYS.map((key) => ({
    key,
    label: SEVERITY_LABELS[key],
    count: counts[key],
    percent: total === 0 ? 0 : Math.round((counts[key] / total) * 1000) / 10,
  }));

  const modules: ModuleHealth[] = orderedModules(input, perModule).map((module) => {
    const failure = failures.find((entry) => entry.module === module);
    if (failure) {
      return { module, status: 'failed', findings: 0, detail: failure.message };
    }
    const skip = skipped.find((entry) => entry.module === module);
    if (skip) {
      return { module, status: 'skipped', findings: 0, detail: skip.reason };
    }
    const count = perModule.get(module) ?? 0;
    return {
      module,
      status: count > 0 ? 'findings' : 'clean',
      findings: count,
      detail: null,
    };
  });

  return {
    totalFindings: total,
    severity,
    modules,
    cleanModules: modules.filter((entry) => entry.status === 'clean').length,
    sca: input.sca
      ? {
          packages: input.sca.summary.packages,
          advisories: input.sca.summary.advisories,
          occurrences: input.sca.summary.occurrences,
          direct: input.sca.summary.directPackages,
          transitive: input.sca.summary.transitivePackages,
          unknownDirectness: input.sca.summary.unknownDirectness,
          dev: input.sca.summary.devPackages,
        }
      : null,
    note: DASHBOARD_NOTE,
  };
}
