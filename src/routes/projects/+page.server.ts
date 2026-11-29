import { byProject } from '#lib/server/catalogue.ts';
import { repoStats } from '#lib/server/github.ts';

export async function load() {
  const projects = await byProject();

  return {
    projects: (
      await Promise.all(
        projects.map(async ({ repo, reports }) => ({
          repo,
          count: reports.length,
          description: (await repoStats(repo)).description
        }))
      )
    ).toSorted((a, b) => a.repo.localeCompare(b.repo, 'en', { sensitivity: 'base' })),
    meta: {
      title: 'Affected projects',
      description: "Every open source project I've reported a published vulnerability to."
    },
    crumbs: [
      { name: 'Security', href: '/' },
      { name: 'Affected projects', href: '/projects' }
    ]
  };
}
