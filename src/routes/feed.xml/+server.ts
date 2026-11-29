import { cwes } from '#lib/cwes.ts';
import { reportCard } from '#lib/server/og.ts';
import { reports } from '#lib/server/reports.ts';
import { absolute, ogPath, reportPath, site } from '#lib/site.ts';

export const prerender = true;

const escape = (text: string) => text.replace(/[<>&'"]/g, (char) => `&#${char.charCodeAt(0)};`);
const cdata = (html: string) => `<![CDATA[${html.replaceAll(']]>', ']]]]><![CDATA[>')}]]>`;
const rfc822 = (date: string) => new Date(date).toUTCString();

// feed readers don't know where the page lives, so its own links get the full address
const pinned = (html: string, url: string) =>
  html.replaceAll('href="#', `href="${url}#`).replace(/(href|src)="\/(?!\/)/g, `$1="${site.url}/`);

export async function GET() {
  const all = await reports();
  const items = await Promise.all(
    all.map(async (report) => {
      const url = absolute(reportPath(report.slug));
      const card = await reportCard(report);
      return `
    <item>
      <title>${escape(report.title)}</title>
      <link>${url}</link>
      <guid isPermaLink="true">${url}</guid>
      <pubDate>${rfc822(report.published)}</pubDate>
      <description>${escape(`${report.repo}: ${report.summary}`)}</description>
      <content:encoded>${cdata(pinned(report.html, url))}</content:encoded>
      ${report.cwes.map((id) => `<category>${escape(`${id}: ${cwes[id].name}`)}</category>`).join('')}
      <enclosure url="${absolute(ogPath(report.slug))}" type="image/png" length="${card.length}" />
    </item>`;
    })
  );

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>${escape(site.name)}</title>
    <link>${site.url}</link>
    <description>${escape(site.description)}</description>
    <language>en-gb</language>
    <lastBuildDate>${new Date().toUTCString()}</lastBuildDate>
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
