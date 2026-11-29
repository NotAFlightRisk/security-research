import { describe, expect, it } from 'vitest';
import { problems, reports } from '#lib/server/reports.ts';
import type { Frontmatter } from '#lib/types.ts';

const good: Frontmatter = {
  title: 'Something breaks',
  summary: 'It breaks when you poke it.',
  ghsa: 'GHSA-w2f6-j622-j3mg',
  repo: 'owner/repo',
  severity: 'high',
  cwes: ['CWE-79'],
  ecosystem: 'npm',
  packages: [{ name: 'thing', affected: '< 1.2.3', patched: '1.2.3' }],
  fixes: ['https://github.com/owner/repo/pull/1'],
  credits: [{ login: 'NotAFlightRisk', role: 'reporter' }],
  timeline: [{ date: '2026-08-14', event: 'published' }],
  links: []
};

describe('report files', () => {
  it('all load, with unique slugs and advisories', async () => {
    const all = await reports();
    expect(all.length).toBeGreaterThan(0);
    expect(new Set(all.map(({ ghsa }) => ghsa)).size).toBe(all.length);
  });

  it('come newest first', async () => {
    const dates = (await reports()).map(({ published }) => published);
    expect(dates).toEqual(dates.toSorted().reverse());
  });
});

describe('problems', () => {
  it('passes a complete report', () => {
    expect(problems(good)).toEqual([]);
  });

  it('catches the mistakes a hand-written file makes', () => {
    const found = problems({
      ...good,
      ghsa: 'GHSA-0000-0000-0000',
      cwes: ['CWE-99999'],
      packages: [{ name: 'thing', affected: '< 2', patched: 2.1 as unknown as string }],
      timeline: [{ date: '14/08/2026', event: 'reported' }]
    });
    expect(found).toEqual([
      `ghsa "GHSA-0000-0000-0000" isn't one`,
      "CWE-99999 isn't in src/lib/cwes.ts",
      "quote thing's patched version",
      `timeline date "14/08/2026" isn't a real YYYY-MM-DD that's been`,
      'needs a published date'
    ]);
  });

  it('turns away days that never happened or have yet to', () => {
    const found = problems({
      ...good,
      timeline: [
        { date: '2026-02-30', event: 'reported' },
        { date: '2999-01-01', event: 'published' }
      ]
    });
    expect(found).toEqual([
      `timeline date "2026-02-30" isn't a real YYYY-MM-DD that's been`,
      `timeline date "2999-01-01" isn't a real YYYY-MM-DD that's been`
    ]);
  });

  it('says so when a list is written as a single value', () => {
    expect(problems({ ...good, cwes: 'CWE-79' as unknown as string[] })).toEqual([
      'cwes should be a list',
      'needs at least one CWE'
    ]);
  });

  it('wants a CVSS vector and its score together', () => {
    expect(problems({ ...good, cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N' })).toEqual([
      'cvss and score come as a pair'
    ]);
  });
});
