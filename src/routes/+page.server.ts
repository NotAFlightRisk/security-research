import { byEcosystem, byKind, byProject, card } from '#lib/server/catalogue.ts';
import { reports } from '#lib/server/reports.ts';
import { daysToFix, site } from '#lib/site.ts';

const median = (values: number[]) => {
  const sorted = values.toSorted((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
};

export async function load() {
  const all = await reports();
  const [kinds, ecosystems, projects] = await Promise.all([byKind(), byEcosystem(), byProject()]);

  return {
    reports: all.map(card),
    kinds,
    ecosystems: ecosystems.map(({ key, name, reports }) => ({ key, name, count: reports.length })),
    stats: [
      { label: 'Reports', value: all.length },
      { label: 'CVEs', value: all.filter(({ cve }) => cve).length },
      { label: 'Projects', value: projects.length },
      { label: 'Ecosystems', value: ecosystems.length },
      {
        label: 'Median days to a fix',
        value: median(
          all.map(({ timeline }) => daysToFix(timeline)).filter((days) => days !== undefined)
        )
      }
    ],
    meta: { title: site.name, description: site.description }
  };
}
