import { error } from '@sveltejs/kit';
import { byEcosystem } from '#lib/server/catalogue.ts';
import { ecosystemPath } from '#lib/site.ts';

export const entries = async () => (await byEcosystem()).map(({ key }) => ({ key }));

export async function load({ params }) {
  const ecosystem = (await byEcosystem()).find(({ key }) => key === params.key);
  if (!ecosystem) error(404, 'None of my reports are in that ecosystem');

  return {
    ecosystem,
    meta: {
      title: `${ecosystem.name} security reports`,
      description: `${ecosystem.about} These are the vulnerabilities I've reported in them.`
    },
    crumbs: [
      { name: 'Security', href: '/' },
      { name: 'Ecosystems', href: '/ecosystems' },
      { name: ecosystem.name, href: ecosystemPath(ecosystem.key) }
    ]
  };
}
