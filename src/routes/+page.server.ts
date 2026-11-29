import { byEcosystem, byKind, card } from '#lib/server/catalogue.ts';
import { reports } from '#lib/server/reports.ts';
import { site } from '#lib/site.ts';

export async function load() {
  const all = await reports();
  const [kinds, ecosystems] = await Promise.all([byKind(), byEcosystem()]);

  return {
    reports: all.map(card),
    kinds,
    ecosystems: ecosystems.map(({ key, name, reports }) => ({ key, name, count: reports.length })),
    meta: { title: site.name, description: site.description }
  };
}
