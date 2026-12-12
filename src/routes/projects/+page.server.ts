import { byProject } from '#lib/server/catalogue.ts';
import { weeklyDownloads } from '#lib/server/downloads.ts';
import { repoStats } from '#lib/server/github.ts';

export async function load() {
  const projects = await byProject();
  const [stats, weekly] = await Promise.all([
    Promise.all(projects.map(({ repo }) => repoStats(repo))),
    weeklyDownloads(
      projects.map(({ pkg, reports }) => ({ ecosystem: reports[0].ecosystem, name: pkg }))
    )
  ]);

  return {
    projects: projects
      .map(({ repo, reports }, i) => ({
        repo,
        count: reports.length,
        stats: stats[i],
        downloads: weekly[i]
      }))
      .toSorted((a, b) => a.repo.localeCompare(b.repo, 'en', { sensitivity: 'base' })),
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
