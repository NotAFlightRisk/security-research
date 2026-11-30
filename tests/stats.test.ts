import { describe, expect, it } from 'vitest';
import { bySpeed, byWeek, median, top, withMetric } from '#lib/stats.ts';

describe('median', () => {
  it('takes the middle value, or the mean of the middle two', () => {
    expect(median([9, 1, 4])).toBe(4);
    expect(median([1, 2, 3, 10])).toBe(2.5);
  });
});

describe('bySpeed', () => {
  it('counts each fix in the first length of time it fits', () => {
    expect(bySpeed([0, 1, 2, 7, 8, 30, 31, 400])).toEqual([
      { name: 'Same day', count: 1 },
      { name: 'Next day', count: 1 },
      { name: 'Within a week', count: 2 },
      { name: 'Within a month', count: 2 },
      { name: 'Longer', count: 2 }
    ]);
  });
});

describe('byWeek', () => {
  it('counts by Monday, fills quiet weeks and names the month where one starts', () => {
    expect(byWeek(['2026-09-30', '2026-09-14', '2026-09-16', '2026-10-06'])).toEqual([
      { week: '2026-09-14', count: 2, month: 'Sept' },
      { week: '2026-09-21', count: 0, month: undefined },
      { week: '2026-09-28', count: 1, month: undefined },
      { week: '2026-10-05', count: 1, month: 'Oct' }
    ]);
  });
});

describe('top', () => {
  const rows = [5, 4, 3, 2, 1].map((count) => ({ name: `${count}`, count }));

  it('folds everything past the first few into one row', () => {
    expect(top(rows, 2, { name: 'rest' })).toEqual([
      rows[0],
      rows[1],
      { name: 'rest', count: 6, rest: true }
    ]);
  });

  it('leaves a lone row as it is rather than folding it', () => {
    expect(top(rows, 4, { name: 'rest' })).toEqual(rows);
  });
});

describe('withMetric', () => {
  it('matches whole metrics in 3.1 and 4.0 vectors', () => {
    const vectors = [
      'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:A/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N',
      'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H'
    ];
    expect(withMetric(vectors, 'AV:N')).toBe(2);
    expect(withMetric(vectors, 'PR:N')).toBe(2);
    expect(withMetric(vectors, 'UI:N')).toBe(1);
  });
});
