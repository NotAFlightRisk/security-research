import type { Listing, Severity } from './types.ts';

export type Signals = Pick<Listing, 'cve' | 'severity' | 'published' | 'downloads' | 'stars'>;

const severity: Record<Severity, number> = { critical: 2, high: 1, medium: 0, low: 0 };

/** Which power of ten a count is in, so 38m and 94m downloads count as equally popular */
const magnitude = (count?: number) => (count ? Math.floor(Math.log10(count)) : -1);

/** What makes a report worth seeing first, most important first */
export const relevance: ((report: Signals) => number)[] = [
  ({ cve }) => (cve ? 1 : 0),
  ({ downloads }) => magnitude(downloads),
  (report) => severity[report.severity],
  ({ stars }) => magnitude(stars),
  ({ published }) => Date.parse(published)
];

/** Highest first, with each factor only deciding when the ones before it are level */
export function rank<Report>(reports: Report[], factors: ((report: Report) => number)[]) {
  return reports
    .map((report) => ({ report, key: factors.map((factor) => factor(report)) }))
    .toSorted((a, b) => {
      const i = a.key.findIndex((value, at) => value !== b.key[at]);
      return i === -1 ? 0 : b.key[i] - a.key[i];
    })
    .map(({ report }) => report);
}
