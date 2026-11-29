import { describe, expect, it } from 'vitest';
import { find, fromParams, narrowing, toParams, type Query } from '#lib/finder.ts';
import type { Listing } from '#lib/types.ts';

const report = (slug: string, fields: Partial<Listing> = {}): Listing => ({
  slug,
  title: slug,
  summary: '',
  ghsa: `GHSA-${slug}`,
  repo: `someone/${slug}`,
  severity: 'medium',
  published: '2026-10-01',
  kind: 'xss',
  ecosystem: 'npm',
  ...fields
});

const reports = [
  report('fast-uri', { kind: 'redos', severity: 'high', cve: 'CVE-2026-1', downloads: 2e8 }),
  report('strnum', { kind: 'redos', downloads: 9e7, published: '2026-11-01' }),
  report('wexflow', { kind: 'path-traversal', ecosystem: 'self-hosted', severity: 'critical' }),
  report('soupsieve', { ecosystem: 'pypi', summary: 'Naïve selector parsing', stars: 300 })
];

const query = (fields: Partial<Query> = {}) => ({
  ...fromParams(new URLSearchParams()),
  ...fields
});
const shown = (fields: Partial<Query>) =>
  find(reports, query(fields)).shown.map(({ slug }) => slug);
const counts = (fields: Partial<Query>, facet: 'kind' | 'severity' | 'ecosystem' | 'cve') =>
  Object.fromEntries(
    find(reports, query(fields)).options[facet].map(({ key, count }) => [key, count])
  );

describe('find', () => {
  it('starts with everything, most relevant first', () => {
    expect(shown({})).toEqual(['fast-uri', 'strnum', 'wexflow', 'soupsieve']);
  });

  it('searches every word, ignoring case and accents', () => {
    expect(shown({ q: 'NAIVE pypi' })).toEqual(['soupsieve']);
    expect(shown({ q: 'cve-2026-1' })).toEqual(['fast-uri']);
    expect(shown({ q: 'regular expression' })).toEqual(['fast-uri', 'strnum']);
    expect(shown({ q: 'redos nope' })).toEqual([]);
  });

  it('keeps any picked key within a facet, and only what every facet allows', () => {
    expect(shown({ severity: ['high', 'critical'] })).toEqual(['fast-uri', 'wexflow']);
    expect(shown({ severity: ['high', 'critical'], kind: ['redos'] })).toEqual(['fast-uri']);
    expect(shown({ cve: ['no'], ecosystem: ['npm'] })).toEqual(['strnum']);
  });

  it('counts what each choice would leave, given the other facets and the search', () => {
    expect(counts({ kind: ['redos'] }, 'kind')).toEqual({ redos: 2, xss: 1, 'path-traversal': 1 });
    expect(counts({ kind: ['redos'] }, 'severity')).toEqual({ critical: 0, high: 1, medium: 1 });
    expect(counts({ q: 'someone/s' }, 'ecosystem')).toEqual({ npm: 1, pypi: 1, 'self-hosted': 0 });
  });

  it('offers what the reports have, most common first, plus anything picked', () => {
    const options = (fields: Partial<Query>) =>
      find(reports, query(fields)).options.kind.map(({ key }) => key);
    expect(options({})).toEqual(['redos', 'xss', 'path-traversal']);
    expect(options({ kind: ['csrf'] })).toEqual(['redos', 'xss', 'path-traversal', 'csrf']);
  });

  it('sorts other ways too', () => {
    expect(shown({ sort: 'newest' })).toEqual(['strnum', 'fast-uri', 'wexflow', 'soupsieve']);
    expect(shown({ sort: 'severity' })).toEqual(['wexflow', 'fast-uri', 'strnum', 'soupsieve']);
    expect(shown({ sort: 'downloads' })).toEqual(['fast-uri', 'strnum', 'wexflow', 'soupsieve']);
    expect(shown({ sort: 'stars' })[0]).toBe('soupsieve');
  });
});

describe('params', () => {
  it('round trip, leaving out whatever is still the default', () => {
    const picked = query({ q: ' xss ', sort: 'newest', kind: ['xss', 'ssrf'], cve: ['yes'] });
    const params = toParams(picked);
    expect(params.toString()).toBe('q=xss&sort=newest&cve=yes&kind=xss&kind=ssrf');
    expect(fromParams(params)).toEqual({ ...picked, q: 'xss' });
    expect(toParams(query()).size).toBe(0);
  });

  it('drop anything they do not know', () => {
    const params = new URLSearchParams(
      'sort=constructor&kind=toString&kind=xss&kind=xss&cve=maybe'
    );
    expect(fromParams(params)).toEqual(query({ kind: ['xss'] }));
  });
});

describe('narrowing', () => {
  it('counts a search and each picked key', () => {
    expect(narrowing(query({ q: '  ', sort: 'oldest' }))).toBe(0);
    expect(narrowing(query({ q: 'x', kind: ['xss', 'ssrf'], cve: ['yes'] }))).toBe(4);
  });
});
