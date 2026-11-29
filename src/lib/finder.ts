import { ecosystems, type EcosystemKey } from './ecosystems.ts';
import { kinds, type KindKey } from './kinds.ts';
import { rank, relevance } from './relevance.ts';
import { severities, type Card, type Listing } from './types.ts';

type Factor = (report: Listing) => number;

const published: Factor = (report) => Date.parse(report.published);

/** Ways to order the list, each a list of factors that go highest first */
export const sorts = {
  relevance: { label: 'Most relevant', by: relevance },
  newest: { label: 'Newest', by: [published] },
  oldest: { label: 'Oldest', by: [(report) => -published(report)] },
  severity: {
    label: 'Most severe',
    by: [(report) => severities.indexOf(report.severity), (report) => report.score ?? 0, published]
  },
  downloads: { label: 'Most downloaded', by: [(report) => report.downloads ?? -1, published] },
  stars: { label: 'Most starred', by: [(report) => report.stars ?? -1, published] }
} satisfies Record<string, { label: string; by: Factor[] }>;

export type SortKey = keyof typeof sorts;

const isSort = (key: string): key is SortKey => Object.hasOwn(sorts, key);

type Facet<Key extends string = string> = {
  label: string;
  /** Every key it can have, in the order they're offered unless that goes by count */
  keys: readonly Key[];
  byCount?: boolean;
  // methods rather than properties, so a facet of narrower keys still passes as one of strings
  of(report: Card): Key;
  name(key: Key): string;
  title?(key: Key): string;
};

const facet = <Key extends string>(spec: Facet<Key>) => spec;

/** The ways the list can be narrowed, where a report has one key of each */
export const facets = {
  severity: facet({
    label: 'Severity',
    keys: severities.toReversed(),
    of: (report) => report.severity,
    name: (key) => key[0].toUpperCase() + key.slice(1)
  }),
  cve: facet({
    label: 'CVE',
    keys: ['yes', 'no'],
    of: (report) => (report.cve ? 'yes' : 'no'),
    name: (key) => (key === 'yes' ? 'Has a CVE' : 'No CVE')
  }),
  kind: facet({
    label: 'Kind',
    keys: Object.keys(kinds) as KindKey[],
    byCount: true,
    of: (report) => report.kind,
    name: (key) => kinds[key].short,
    title: (key) => kinds[key].name
  }),
  ecosystem: facet({
    label: 'Ecosystem',
    keys: Object.keys(ecosystems) as EcosystemKey[],
    byCount: true,
    of: (report) => report.ecosystem,
    name: (key) => ecosystems[key].name
  })
};

type FacetKey = keyof typeof facets;
type Choice<F extends FacetKey> = (typeof facets)[F]['keys'][number];

const facetKeys = Object.keys(facets) as FacetKey[];

export type Query = { q: string; sort: SortKey } & { [F in FacetKey]: Choice<F>[] };

export type Option<Key extends string = string> = {
  key: Key;
  name: string;
  title?: string;
  /** How many reports there'd be with this picked too */
  count: number;
};

const fold = (text: string) => text.normalize('NFKD').replace(/\p{M}/gu, '').toLowerCase();

const searchable = ({ title, summary, repo, cve, ghsa, kind, ecosystem }: Card) =>
  fold(
    [
      title,
      summary,
      repo,
      cve,
      ghsa,
      kinds[kind].name,
      kinds[kind].short,
      ecosystems[ecosystem].name
    ]
      .filter(Boolean)
      .join(' ')
  );

/** Whether a report has one of the keys picked in every facet, leaving one out if asked */
function allows(query: Query, report: Card, skip?: FacetKey) {
  return facetKeys.every((key) => {
    const picked: string[] = query[key];
    return key === skip || !picked.length || picked.includes(facets[key].of(report));
  });
}

const tally = (keys: string[]) =>
  keys.reduce(
    (counts, key) => counts.set(key, (counts.get(key) ?? 0) + 1),
    new Map<string, number>()
  );

/** A facet's keys that any report has (or that are picked, so they can be unpicked), with live counts */
function options(key: FacetKey, all: Card[], found: Card[], query: Query): Option[] {
  const spec: Facet = facets[key];
  const picked: string[] = query[key];
  const everywhere = tally(all.map(spec.of));
  const here = tally(found.filter((report) => allows(query, report, key)).map(spec.of));
  const offered = spec.keys.filter((choice) => everywhere.has(choice) || picked.includes(choice));
  const ordered = spec.byCount
    ? offered.toSorted((a, b) => (everywhere.get(b) ?? 0) - (everywhere.get(a) ?? 0))
    : offered;
  return ordered.map((choice) => ({
    key: choice,
    name: spec.name(choice),
    title: spec.title?.(choice),
    count: here.get(choice) ?? 0
  }));
}

/** The reports a query leaves in its order, and what each choice it offers would leave */
export function find<Report extends Listing>(reports: Report[], query: Query) {
  const terms = fold(query.q).split(/\s+/).filter(Boolean);
  const found = reports.filter((report) => {
    const text = searchable(report);
    return terms.every((term) => text.includes(term));
  });
  return {
    shown: rank(
      found.filter((report) => allows(query, report)),
      sorts[query.sort].by
    ),
    options: Object.fromEntries(
      facetKeys.map((key) => [key, options(key, reports, found, query)])
    ) as { [F in FacetKey]: Option<Choice<F>>[] }
  };
}

/** How many things are narrowing the list */
export const narrowing = (query: Query) =>
  Number(Boolean(query.q.trim())) + facetKeys.reduce((sum, key) => sum + query[key].length, 0);

export function toParams(query: Query) {
  const params = new URLSearchParams();
  if (query.q.trim()) params.set('q', query.q.trim());
  if (query.sort !== 'relevance') params.set('sort', query.sort);
  for (const key of facetKeys) for (const choice of query[key]) params.append(key, choice);
  return params;
}

/** Reads a query back, keeping only what it understands, so a mangled link still works */
export function fromParams(params: Pick<URLSearchParams, 'get' | 'getAll'>): Query {
  const sort = params.get('sort') ?? '';
  const picked = <F extends FacetKey>(key: F) =>
    (facets[key].keys as readonly Choice<F>[]).filter((choice) =>
      params.getAll(key).includes(choice)
    );
  return {
    q: params.get('q') ?? '',
    sort: isSort(sort) ? sort : 'relevance',
    severity: picked('severity'),
    cve: picked('cve'),
    kind: picked('kind'),
    ecosystem: picked('ecosystem')
  };
}
