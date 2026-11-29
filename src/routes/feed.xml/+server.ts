import { cwes } from '#lib/cwes.ts';
import { reports } from '#lib/server/reports.ts';
import { absolute, ogPath, reportPath, site } from '#lib/site.ts';

export const prerender = true;

const escape = (text: string) => text.replace(/[<>&'"]/g, (char) => `&#${char.charCodeAt(0)};`);
const cdata = (html: string) => `<![CDATA[${html.replaceAll(']]>', ']]]]><![CDATA[>')}]]>`;
const rfc822 = (date: string) => new Date(date).toUTCString();

export async function GET() {
  const all = await reports();
  const items = all.map((report) => {
    const url = absolute(reportPath(report.slug));
    return `
    <item>
      <title>${escape(report.title)}</title>
      <link>${url}</link>
      <guid isPermaLink="true">${url}</guid>
      <pubDate>${rfc822(report.published)}</pubDate>
      <description>${escape(`${report.repo}: ${report.summary}`)}</description>
      <content:encoded>${cdata(report.html)}</content:encoded>
      ${report.cwes.map((id) => `<category>${escape(`${id}: ${cwes[id].name}`)}</category>`).join('')}
      <enclosure url="${absolute(ogPath(report.slug))}" type="image/png" length="0" />
    </item>`;
  });

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>${escape(site.name)}</title>
    <link>${site.url}</link>
    <description>${escape(site.description)}</description>
    <language>en-gb</language>
    <lastBuildDate>${rfc822(all[0]?.published ?? new Date().toISOString())}</lastBuildDate>
    <atom:link href="${absolute('/feed.xml')}" rel="self" type="application/rss+xml" />
    <image>
      <url>${absolute('/apple-touch-icon.png')}</url>
      <title>${escape(site.name)}</title>
      <link>${site.url}</link>
    </image>${items.join('')}
  </channel>
</rss>
`;
  return new Response(xml, { headers: { 'content-type': 'application/rss+xml; charset=utf-8' } });
}
