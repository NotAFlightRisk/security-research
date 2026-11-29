import { error } from '@sveltejs/kit';
import { kinds } from '#lib/kinds.ts';
import { byCwe } from '#lib/server/catalogue.ts';
import { cwePath } from '#lib/site.ts';

export const entries = async () => (await byCwe()).map(({ id }) => ({ id: id.slice(4) }));

export async function load({ params }) {
  const cwe = (await byCwe()).find(({ id }) => id === `CWE-${params.id}`);
  if (!cwe) error(404, 'None of my reports are filed under that CWE');

  return {
    cwe,
    kind: { key: cwe.kind, name: kinds[cwe.kind].name },
    meta: { title: `${cwe.id}: ${cwe.name}`, description: cwe.about },
    crumbs: [
      { name: 'Security', href: '/' },
      { name: 'Weaknesses', href: '/cwe' },
      { name: cwe.id, href: cwePath(cwe.id) }
    ]
  };
}
