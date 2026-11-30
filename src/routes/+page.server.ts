import { byEcosystem, byKind, card } from '#lib/server/catalogue.ts';
import { weeklyDownloads } from '#lib/server/downloads.ts';
import { repoStats } from '#lib/server/github.ts';
import { reports } from '#lib/server/reports.ts';
import { site } from '#lib/site.ts';

export async function load() {
  const all = await reports();
  const [kinds, ecosystems, weekly, repos] = await Promise.all([
    byKind(),
    byEcosystem(),
    weeklyDownloads(
      all.map(({ ecosystem, packages: [first] }) => ({ ecosystem, name: first.name }))
    ),
    Promise.all(all.map(({ repo }) => repoStats(repo)))
  ]);

  return {
    // what the list can be sorted by goes along too, and the page puts them in order
    reports: all.map((report, i) => ({
      ...card(report),
      downloads: weekly[i],
      stars: repos[i].stars
    })),
    kinds,
    ecosystems: ecosystems.map(({ key, name, reports }) => ({ key, name, count: reports.length })),
    meta: { title: site.name, description: site.description }
  };
}
