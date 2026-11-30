import { error } from '@sveltejs/kit';
import { byProject } from '#lib/server/catalogue.ts';
import { downloads } from '#lib/server/downloads.ts';
import { repoStats } from '#lib/server/github.ts';
import { projectPath } from '#lib/site.ts';

export const entries = async () =>
  (await byProject()).map(({ repo }) => {
    const [owner, name] = repo.toLowerCase().split('/');
    return { owner, repo: name };
  });

export async function load({ params }) {
  const path = `${params.owner}/${params.repo}`;
  const project = (await byProject()).find(({ repo }) => repo.toLowerCase() === path);
  if (!project) error(404, "I haven't reported anything to that project");

  const [stats, weekly] = await Promise.all([
    repoStats(project.repo),
    downloads(project.reports[0].ecosystem, project.pkg)
  ]);
  return {
    project,
    stats,
    downloads: weekly,
    meta: {
      title: `${project.repo} security reports`,
      description:
        stats.description ??
        `The vulnerabilities I've reported to ${project.repo} that have since been fixed and published.`
    },
    crumbs: [
      { name: 'Security', href: '/' },
      { name: 'Affected projects', href: '/projects' },
      { name: project.repo, href: projectPath(project.repo) }
    ]
  };
}
