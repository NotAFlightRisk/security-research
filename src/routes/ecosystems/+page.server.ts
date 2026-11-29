import { byEcosystem } from '#lib/server/catalogue.ts';

export async function load() {
  return {
    ecosystems: (await byEcosystem()).map(({ key, name, about, reports }) => ({
      key,
      name,
      about,
      count: reports.length
    })),
    meta: {
      title: 'Ecosystems',
      description:
        'My published security reports, by the package registry or platform they ship on.'
    },
    crumbs: [
      { name: 'Security', href: '/' },
      { name: 'Ecosystems', href: '/ecosystems' }
    ]
  };
}
