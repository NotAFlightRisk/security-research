import { milestones, type Milestone, type Moment } from './types.ts';

export const site = {
  name: 'Peng.ly Security',
  section: 'Security',
  url: 'https://security.peng.ly',
  owner: 'NotAFlightRisk',
  author: { name: 'Pengly', url: 'https://peng.ly/about' },
  home: { name: 'Peng.ly', url: 'https://peng.ly' },
  portfolio: 'https://portfolio.peng.ly',
  blog: 'https://blog.peng.ly',
  github: 'https://github.com/NotAFlightRisk',
  mastodon: 'https://mastodon.social/@NotAFlightRisk',
  bluesky: 'https://bsky.app/profile/peng.ly',
  dev: 'https://dev.to/notaflightrisk',
  fediverse: '@NotAFlightRisk@mastodon.social',
  repo: 'https://github.com/NotAFlightRisk/security-research',
  description:
    'Vulnerabilities I found in open source projects, reported privately and fixed before they went public',
  color: '#febc20'
};

export const absolute = (path: string) => new URL(path, site.url).href;

export const reportPath = (slug: string) => `/reports/${slug}`;
export const ogPath = (slug: string) => `/og/${slug}.png`;
export const projectPath = (repo: string) => `/projects/${repo.toLowerCase()}`;
export const ecosystemPath = (key: string) => `/ecosystems/${key}`;
export const cwePath = (id: string) => `/cwe/${id.replace('CWE-', '')}`;
export const avatarPath = (login: string) => `/avatars/${login.toLowerCase()}.webp`;

export const github = (path: string) => `https://github.com/${path}`;
export const advisoryUrl = (repo: string, ghsa: string) =>
  github(`${repo}/security/advisories/${ghsa}`);
export const cveUrl = (cve: string) => `https://www.cve.org/CVERecord?id=${cve}`;

export const list = (items: string[]) => new Intl.ListFormat('en-GB').format(items);

export const plural = (count: number, word: string) => `${count} ${word}${count === 1 ? '' : 's'}`;

const dateFormat = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  timeZone: 'UTC'
});

export const formatDate = (date: string) => dateFormat.format(new Date(date));

export const daysBetween = (from: string, to: string) =>
  Math.round((Date.parse(to) - Date.parse(from)) / 864e5);

const lifecycle = Object.keys(milestones);

/** Oldest first, with a day's moments in the order they'd happen */
export const chronological = (timeline: Moment[]) =>
  timeline.toSorted(
    (a, b) =>
      a.date.localeCompare(b.date) || lifecycle.indexOf(a.event) - lifecycle.indexOf(b.event)
  );

/** The milestones worth a row, with the fix once: its release, or the merge if none */
export function highlights(timeline: Moment[]) {
  const released = timeline.some(({ event }) => event === 'released');
  return timeline.filter(({ event }) => event !== 'reviewed' && !(released && event === 'patched'));
}

/** From the report to a fixed version being out, or to the fix merging if it never got a release */
export function daysToFix(timeline: Moment[]) {
  const when = (event: Milestone) => timeline.find((moment) => moment.event === event)?.date;
  const reported = when('reported');
  const fixed = when('released') ?? when('patched');
  return reported && fixed ? daysBetween(reported, fixed) : undefined;
}

const compact = new Intl.NumberFormat('en-GB', { notation: 'compact', maximumFractionDigits: 1 });

export const formatCount = (count: number) => compact.format(count);
