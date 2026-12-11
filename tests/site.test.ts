import { describe, expect, it } from 'vitest';
import { chronological, highlights } from '#lib/site.ts';
import type { Moment } from '#lib/types.ts';

describe('chronological', () => {
  it('puts the oldest first and a busy day in the order things happen', () => {
    const timeline: Moment[] = [
      { date: '2026-09-02', event: 'published' },
      { date: '2026-09-02', event: 'released', note: '1.2.3' },
      { date: '2026-09-01', event: 'triaged' },
      { date: '2026-09-02', event: 'patched' },
      { date: '2026-09-01', event: 'reported' }
    ];
    expect(chronological(timeline).map(({ event }) => event)).toEqual([
      'reported',
      'triaged',
      'patched',
      'released',
      'published'
    ]);
  });
});

describe('highlights', () => {
  const day = '2026-09-01';

  it('shows the release rather than the merge, and skips the database review', () => {
    const shown = highlights([
      { date: day, event: 'reported' },
      { date: day, event: 'patched' },
      { date: day, event: 'released', note: '1.2.3' },
      { date: day, event: 'published' },
      { date: day, event: 'reviewed' }
    ]);
    expect(shown.map(({ event }) => event)).toEqual(['reported', 'released', 'published']);
  });

  it('falls back to the merge when the fix never got a release', () => {
    const shown = highlights([
      { date: day, event: 'patched' },
      { date: day, event: 'published' }
    ]);
    expect(shown.map(({ event }) => event)).toEqual(['patched', 'published']);
  });
});
