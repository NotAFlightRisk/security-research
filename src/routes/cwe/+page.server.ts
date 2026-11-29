import { kinds, type KindKey } from '#lib/kinds.ts';
import { byCwe } from '#lib/server/catalogue.ts';

export async function load() {
  const all = await byCwe();
  const groups = Map.groupBy(all, ({ kind }) => kind);

  return {
    groups: [...groups].map(([key, list]) => ({
      key: key as KindKey,
      ...kinds[key],
      cwes: list.map(({ id, name, reports }) => ({ id, name, count: reports.length }))
    })),
    meta: {
      title: 'Weaknesses',
      description: 'Every CWE my published security reports fall under, grouped by the type of bug.'
    },
    crumbs: [
      { name: 'Security', href: '/' },
      { name: 'Weaknesses', href: '/cwe' }
    ]
  };
}
