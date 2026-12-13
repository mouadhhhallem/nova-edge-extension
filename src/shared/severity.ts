import type { Severity } from './types.ts'

export type DotTone = 'safe' | 'caution' | 'danger' | 'unknown'

export function toneForSeverity(severity: Severity): DotTone {
  switch (severity) {
    case 'safe':
      return 'safe'
    case 'suspicious':
      return 'caution'
    case 'threat':
      return 'danger'
    case 'unknown':
      return 'unknown'
  }
}

export function labelForSeverity(severity: Severity): string {
  switch (severity) {
    case 'safe':
      return 'Safe — No threat detected'
    case 'suspicious':
      return 'Suspicious — Caution advised'
    case 'threat':
      return 'Dangerous — Access blocked'
    case 'unknown':
      return 'Not scanned or incomplete'
  }
}

export function shortBadgeForSeverity(severity: Severity): string {
  switch (severity) {
    case 'safe':
      return 'Safe'
    case 'suspicious':
      return 'Suspicious'
    case 'threat':
      return 'Dangerous'
    case 'unknown':
      return 'Unknown'
  }
}

export function severityRank(severity: Severity): number {
  switch (severity) {
    case 'unknown':
      return 0
    case 'safe':
      return 1
    case 'suspicious':
      return 2
    case 'threat':
      return 3
  }
}
