import { cwes } from '#lib/cwes.ts';
import { ecosystems } from '#lib/ecosystems.ts';
import { kinds } from '#lib/kinds.ts';
import { absolute, advisoryUrl, avatarPath, ogPath, reportPath } from '#lib/site.ts';
import type { Report } from '#lib/types.ts';

/** What a report looks like to the outside world, with every link made absolute */
export const summary = (report: Report) => ({
  slug: report.slug,
  url: absolute(reportPath(report.slug)),
  title: report.title,
  summary: report.summary,
  ghsa: report.ghsa,
  cve: report.cve ?? null,
  advisory: advisoryUrl(report.repo, report.ghsa),
  repo: report.repo,
  avatar: absolute(avatarPath(report.repo.split('/')[0])),
  ecosystem: { key: report.ecosystem, name: ecosystems[report.ecosystem].name },
  packages: report.packages,
  severity: report.severity,
  cvss: report.cvss ? { vector: report.cvss, score: report.score } : null,
  kind: { key: report.kind, name: kinds[report.kind].name },
  cwes: report.cwes.map((id) => ({ id, name: cwes[id].name })),
  reported: report.reported ?? null,
  published: report.published,
  image: absolute(ogPath(report.slug))
});

export const full = (report: Report) => ({
  ...summary(report),
  fixes: report.fixes,
  credits: report.credits,
  timeline: report.timeline,
  links: report.links,
  body: { markdown: report.markdown, html: report.html }
});

export const json = (data: unknown) =>
  new Response(JSON.stringify(data, null, 2), {
    headers: { 'content-type': 'application/json; charset=utf-8' }
  });
