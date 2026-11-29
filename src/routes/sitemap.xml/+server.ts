import { byCwe, byEcosystem, byProject } from '#lib/server/catalogue.ts';
import { reports } from '#lib/server/reports.ts';
import { absolute, cwePath, ecosystemPath, projectPath, reportPath } from '#lib/site.ts';

export const prerender = true;

export async function GET() {
  const all = await reports();
  const newest = (list: { published: string }[]) => list[0]?.published;
  const [cweList, ecosystemList, projectList] = await Promise.all([
    byCwe(),
    byEcosystem(),
    byProject()
  ]);

  const pages: [string, string | undefined][] = [
    ['/', newest(all)],
    ...all.map((report): [string, string] => [
      reportPath(report.slug),
      report.timeline.at(-1)!.date
    ]),
    ['/cwe', newest(all)],
    ...cweList.map(({ id, reports }): [string, string] => [cwePath(id), newest(reports)!]),
    ['/projects', newest(all)],
    ...projectList.map(({ repo, reports }): [string, string] => [
      projectPath(repo),
      newest(reports)!
    ]),
    ['/ecosystems', newest(all)],
    ...ecosystemList.map(({ key, reports }): [string, string] => [
      ecosystemPath(key),
      newest(reports)!
    ]),
    ['/stats', newest(all)],
    ['/api', undefined]
  ];

  const urls = pages
    .map(
      ([path, lastmod]) =>
        `  <url><loc>${absolute(path)}</loc>${lastmod ? `<lastmod>${lastmod}</lastmod>` : ''}</url>`
    )
    .join('\n');

  return new Response(
    `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls}
</urlset>
`,
    { headers: { 'content-type': 'application/xml; charset=utf-8' } }
  );
}
