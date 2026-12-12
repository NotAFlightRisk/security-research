import { ecosystems } from './ecosystems.ts';
import { github } from './site.ts';
import type { Link, Report } from './types.ts';

/** "1a2b3c4 (commit)" or "#12 (PR)" rather than a raw link */
export function fixLabel(url: string) {
  const { pathname } = new URL(url);
  const [, owner, repo, kind, id] = pathname.split('/');
  if (kind === 'commit') return `${id.slice(0, 7)} (commit)`;
  if (kind === 'pull') return `#${id} (PR)`;
  if (kind === 'releases') return `${pathname.split('/').pop()} (release)`;
  return `${owner}/${repo}`;
}

/** The places worth a click that every report has, then any it adds itself */
export function links(report: Omit<Report, 'markdown'>): Link[] {
  const reviewed = report.timeline.some(({ event }) => event === 'reviewed');
  const { page } = ecosystems[report.ecosystem] as { page?: (pkg: string) => string };
  const packages = [...new Set(report.packages.map(({ name }) => name))];

  return [
    ...(page
      ? packages.map((name) => ({
          label: `${name} on ${ecosystems[report.ecosystem].name}`,
          url: page(name)
        }))
      : []),
    { label: 'Source on GitHub', url: github(report.repo) },
    ...(reviewed
      ? [
          { label: 'GitHub Advisory Database', url: github(`advisories/${report.ghsa}`) },
          { label: 'OSV', url: `https://osv.dev/vulnerability/${report.ghsa}` }
        ]
      : []),
    ...(report.cve
      ? [{ label: 'NVD', url: `https://nvd.nist.gov/vuln/detail/${report.cve}` }]
      : []),
    ...report.links
  ];
}
