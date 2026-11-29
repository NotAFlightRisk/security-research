import type { Card, Severity } from './types.ts';

export type Signals = Pick<Card, 'cve' | 'severity' | 'published'> & {
  /** A week's worth, where the registry says */
  downloads?: number;
  stars?: number;
};

const severity: Record<Severity, number> = { critical: 2, high: 1, medium: 0, low: 0 };

/** Which power of ten a count is in, so 38m and 94m downloads count as equally popular */
const magnitude = (count?: number) => (count ? Math.floor(Math.log10(count)) : -1);

/** What makes a report worth seeing first, most important first */
const factors: ((report: Signals) => number)[] = [
  ({ cve }) => (cve ? 1 : 0),
  ({ downloads }) => magnitude(downloads),
  (report) => severity[report.severity],
  ({ stars }) => magnitude(stars),
  ({ published }) => Date.parse(published)
];

/** Most relevant first, with each factor only deciding when the ones before it are level */
export function byRelevance<Report extends Signals>(reports: Report[]) {
  return reports
    .map((report) => ({ report, key: factors.map((factor) => factor(report)) }))
    .toSorted((a, b) => {
      const i = a.key.findIndex((value, at) => value !== b.key[at]);
      return i === -1 ? 0 : b.key[i] - a.key[i];
    })
    .map(({ report }) => report);
}
