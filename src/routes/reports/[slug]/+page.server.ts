import { error } from '@sveltejs/kit';
import { card } from '#lib/server/catalogue.ts';
import { downloads } from '#lib/server/downloads.ts';
import { repoStats } from '#lib/server/github.ts';
import { reports } from '#lib/server/reports.ts';
import { kinds } from '#lib/kinds.ts';
import { absolute, advisoryUrl, cveUrl, github, ogPath, projectPath, reportPath } from '#lib/site.ts';

export const entries = async () => (await reports()).map(({ slug }) => ({ slug }));

export async function load({ params }) {
  const all = await reports();
  const index = all.findIndex(({ slug }) => slug === params.slug);
  if (index === -1) error(404, 'No such report');

  const { markdown, ...report } = all[index];
  const [stats, weekly] = await Promise.all([
    repoStats(report.repo),
    downloads(report.ecosystem, report.packages[0].name)
  ]);
  const updated = report.timeline.at(-1)!.date;
  const url = absolute(reportPath(report.slug));
  const ids = [
    { '@type': 'PropertyValue', propertyID: 'GHSA', value: report.ghsa, url: advisoryUrl(report.repo, report.ghsa) },
    ...(report.cve ? [{ '@type': 'PropertyValue', propertyID: 'CVE', value: report.cve, url: cveUrl(report.cve) }] : [])
  ];

  return {
    report,
    stats,
    downloads: weekly,
    newer: index > 0 ? card(all[index - 1]) : undefined,
    older: all[index + 1] && card(all[index + 1]),
    meta: {
      title: report.title,
      description: report.summary,
      type: 'article' as const,
      published: report.published,
      modified: updated > report.published ? updated : undefined,
      image: {
        src: ogPath(report.slug),
        alt: `${report.title}, in ${report.repo}`,
        width: 1200,
        height: 630
      }
    },
    crumbs: [
      { name: 'Security', href: '/' },
      { name: report.repo, href: projectPath(report.repo) },
      { name: report.ghsa, href: reportPath(report.slug) }
    ],
    schema: [
      {
        '@type': 'TechArticle',
        '@id': `${url}#report`,
        headline: report.title,
        description: report.summary,
        url,
        mainEntityOfPage: { '@id': url },
        isPartOf: { '@id': absolute('/#website') },
        image: absolute(ogPath(report.slug)),
        datePublished: report.published,
        dateModified: updated,
        inLanguage: 'en-GB',
        author: { '@id': absolute('/#author') },
        publisher: { '@id': absolute('/#author') },
        identifier: ids,
        keywords: [kinds[report.kind].name, ...report.cwes, ...report.packages.map(({ name }) => name)],
        about: {
          '@type': 'SoftwareSourceCode',
          name: report.repo,
          codeRepository: github(report.repo),
          programmingLanguage: stats.language
        }
      }
    ],
    words: markdown.split(/\s+/).length
  };
}
