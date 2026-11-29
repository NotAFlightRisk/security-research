import { summary } from '#lib/server/api.ts';
import { reports } from '#lib/server/reports.ts';

export async function load() {
  const [newest] = await reports();
  return {
    example: JSON.stringify(summary(newest), null, 2),
    slug: newest.slug,
    meta: {
      title: 'API',
      description:
        'Every published report as JSON, free to use from any site, plus an RSS feed for readers.'
    },
    crumbs: [
      { name: 'Security', href: '/' },
      { name: 'API', href: '/api' }
    ]
  };
}
