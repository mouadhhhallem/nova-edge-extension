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
      return 'No known threat detected'
    case 'suspicious':
      return 'Caution'
    case 'threat':
      return 'High-confidence threat'
    case 'unknown':
      return 'Not scanned or incomplete'
  }
}
