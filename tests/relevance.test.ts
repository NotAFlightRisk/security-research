import { describe, expect, it } from 'vitest';
import { rank, relevance, type Signals } from '#lib/relevance.ts';

const report = (name: string, signals: Partial<Signals> = {}) => ({
  name,
  severity: 'medium' as const,
  published: '2026-10-01',
  ...signals
});
const names = (reports: ReturnType<typeof report>[]) =>
  rank(reports, relevance).map(({ name }) => name);

describe('relevance', () => {
  it('puts a CVE ahead of everything else', () => {
    expect(
      names([
        report('popular', { downloads: 9e8, stars: 9e4, severity: 'critical' }),
        report('cve', { cve: 'CVE-2026-1' })
      ])
    ).toEqual(['cve', 'popular']);
  });

  it('goes by downloads, then severity, then stars, then newest', () => {
    expect(
      names([
        report('newest', { published: '2026-11-01' }),
        report('starred', { stars: 5000 }),
        report('high', { severity: 'high' }),
        report('critical', { severity: 'critical' }),
        report('downloaded', { downloads: 10 })
      ])
    ).toEqual(['downloaded', 'critical', 'high', 'starred', 'newest']);
  });

  it('compares downloads and stars by order of magnitude, so the next factor can decide', () => {
    expect(
      names([
        report('94m, few stars', { downloads: 94e6, stars: 9 }),
        report('38m, many stars', { downloads: 38e6, stars: 22000 }),
        report('218m', { downloads: 218e6 })
      ])
    ).toEqual(['218m', '38m, many stars', '94m, few stars']);
  });
});
