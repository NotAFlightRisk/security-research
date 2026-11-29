import { reports } from '#lib/server/reports.ts';
import { absolute, reportPath, site } from '#lib/site.ts';

export const prerender = true;

export async function GET() {
  const lines = (await reports()).map(
    (report) =>
      `- [${report.title}](${absolute(reportPath(report.slug))}): ${report.repo}, ${report.cve ?? report.ghsa}, ${report.severity}. ${report.summary}`
  );

  const text = `# ${site.name}

> ${site.description}.

Every report has a page with the full write-up, and the same data is in a JSON API at ${absolute('/api/reports.json')} (one report at /api/reports/<slug>.json), and an RSS feed at ${absolute('/feed.xml')}.

## Reports

${lines.join('\n')}
`;
  return new Response(text, { headers: { 'content-type': 'text/plain; charset=utf-8' } });
}
