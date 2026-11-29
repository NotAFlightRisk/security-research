import { byEcosystem, byKind, byProject } from '#lib/server/catalogue.ts';
import { downloads } from '#lib/server/downloads.ts';
import { repoStats } from '#lib/server/github.ts';
import { reports } from '#lib/server/reports.ts';
import { daysToFix, ecosystemPath, reportPath, site } from '#lib/site.ts';
import { bySpeed, byWeek, median, top, withMetric } from '#lib/stats.ts';
import { severities } from '#lib/types.ts';

export async function load() {
  const all = await reports();
  const [kinds, ecosystems, projects] = await Promise.all([byKind(), byEcosystem(), byProject()]);
  const repos = await Promise.all(projects.map(({ repo }) => repoStats(repo)));

  // the package each report's page already looked up, one at a time so no registry gets a burst
  const wanted = new Map(
    all.map(({ slug, ecosystem, packages: [first] }) => [
      `${ecosystem} ${first.name}`,
      { slug, ecosystem, name: first.name }
    ])
  );
  const popular = [];
  for (const { slug, ecosystem, name } of wanted.values()) {
    const found = await downloads(ecosystem, name);
    if (found?.period === 'week')
      popular.push({ name, count: found.count, href: reportPath(slug) });
  }

  const fixes = all.map(({ timeline }) => daysToFix(timeline)).filter((days) => days !== undefined);
  const vectors = all.flatMap(({ cvss }) => (cvss ? [cvss] : []));
  const people = new Set(
    all.flatMap(({ credits }) => credits.map(({ login }) => login.toLowerCase()))
  );
  people.delete(site.owner.toLowerCase());

  const languages = [...Map.groupBy(repos, ({ language }) => language ?? 'Unknown')]
    .map(([name, list]) => ({ name, count: list.length }))
    .toSorted((a, b) => b.count - a.count || a.name.localeCompare(b.name));

  return {
    figures: [
      { label: 'Reports', value: all.length },
      { label: 'CVEs', value: all.filter(({ cve }) => cve).length },
      { label: 'Projects', value: projects.length },
      { label: 'Ecosystems', value: ecosystems.length },
      { label: 'Different CWEs', value: new Set(all.flatMap(({ cwes }) => cwes)).size },
      { label: 'People credited', value: people.size },
      { label: 'GitHub stars', value: repos.reduce((sum, { stars }) => sum + stars, 0) },
      { label: 'Weekly downloads', value: popular.reduce((sum, { count }) => sum + count, 0) }
    ],
    weeks: byWeek(all.map(({ published }) => published)),
    fixes: {
      median: median(fixes),
      slowest: Math.max(...fixes),
      withinWeek: fixes.filter((days) => days <= 7).length / fixes.length,
      speeds: bySpeed(fixes)
    },
    severities: severities.map((severity) => ({
      name: severity,
      count: all.filter((report) => report.severity === severity).length
    })),
    exploits: {
      scored: vectors.length,
      rows: [
        { name: 'Over the network', count: withMetric(vectors, 'AV:N') },
        { name: 'With no login', count: withMetric(vectors, 'PR:N') },
        { name: 'Without anyone clicking', count: withMetric(vectors, 'UI:N') }
      ]
    },
    kinds: top(
      kinds.map(({ key, name, count }) => ({ key, name, count, href: `/cwe#${key}` })),
      9,
      { key: undefined, name: 'Everything else', href: '/cwe' }
    ),
    ecosystems: ecosystems.map(({ key, name, reports }) => ({
      key,
      name,
      count: reports.length,
      href: ecosystemPath(key)
    })),
    popular: popular.toSorted((a, b) => b.count - a.count).slice(0, 8),
    languages: top(languages, 7, { name: 'Everything else' }),
    meta: {
      title: 'Stats',
      description:
        "How many vulnerabilities I've reported, how bad they were, where they were, and how quickly they got fixed."
    },
    crumbs: [
      { name: 'Security', href: '/' },
      { name: 'Stats', href: '/stats' }
    ]
  };
}
