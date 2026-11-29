import { parse } from 'yaml';
import { cwes } from '#lib/cwes.ts';
import { isEcosystem, type EcosystemKey } from '#lib/ecosystems.ts';
import { isKind, type KindKey } from '#lib/kinds.ts';
import { milestones, roles, severities } from '#lib/types.ts';
import type { Frontmatter, Report } from '#lib/types.ts';
import { render } from './markdown.ts';

const files = import.meta.glob<string>('/reports/*.md', {
  query: '?raw',
  import: 'default',
  eager: true
});

const date = /^\d{4}-\d{2}-\d{2}$/;
const https = /^https:\/\/\S+$/;

/** Everything wrong with a report's frontmatter, so a bad file fails the build with a reason */
export function problems(data: Frontmatter): string[] {
  const found: string[] = [];
  const want = (ok: unknown, problem: string) => ok || found.push(problem);
  const text = (value: unknown) => typeof value === 'string' && value.trim() !== '';

  want(text(data.title), 'needs a title');
  want(text(data.summary) && data.summary.length <= 200, 'needs a summary under 200 characters');
  want(/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/.test(data.ghsa), `ghsa "${data.ghsa}" isn't one`);
  want(
    data.cve === undefined || /^CVE-\d{4}-\d{4,}$/.test(data.cve),
    `cve "${data.cve}" isn't one`
  );
  want(/^[\w.-]+\/[\w.-]+$/.test(data.repo), 'repo should be owner/name');
  want(severities.includes(data.severity), `severity "${data.severity}" isn't one`);
  want((data.cvss === undefined) === (data.score === undefined), 'cvss and score come as a pair');
  want(data.cvss === undefined || /^CVSS:[34]\.\d\//.test(data.cvss), 'cvss should be a vector');
  want(data.score === undefined || (data.score >= 0 && data.score <= 10), 'score is 0 to 10');
  want(data.cwes?.length, 'needs at least one CWE');
  data.cwes?.forEach((id) => want(cwes[id], `${id} isn't in src/lib/cwes.ts`));
  want(data.kind === undefined || isKind(data.kind), `kind "${data.kind}" isn't in kinds.ts`);
  want(isEcosystem(data.ecosystem), `ecosystem "${data.ecosystem}" isn't in ecosystems.ts`);
  want(data.packages?.length, 'needs at least one package');
  data.packages?.forEach(({ name, affected, patched }) => {
    want(text(name) && text(affected), 'each package needs a name and affected range');
    want(patched === undefined || text(patched), `quote ${name}'s patched version`);
  });
  data.fixes?.forEach((url) => want(https.test(url), `fix "${url}" isn't a link`));
  want(data.credits?.length, 'needs credits');
  data.credits?.forEach(({ login, role }) => {
    want(/^[\w-]+$/.test(login), `credit "${login}" isn't a GitHub login`);
    want(role in roles, `role "${role}" isn't one of GitHub's`);
  });
  data.timeline?.forEach(({ date: day, event }) => {
    want(date.test(day) && !isNaN(Date.parse(day)), `timeline date "${day}" isn't YYYY-MM-DD`);
    want(event in milestones, `timeline event "${event}" isn't one`);
  });
  want(
    data.timeline?.some(({ event }) => event === 'published'),
    'needs a published date'
  );
  data.links?.forEach(({ label, url }) =>
    want(text(label) && https.test(url), `link "${label}" needs a label and https url`)
  );
  return found;
}

const split = (raw: string) => raw.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);

async function load(path: string, raw: string): Promise<Report> {
  const slug = path.split('/').pop()!.replace(/\.md$/, '');
  const [, yaml, markdown] = split(raw) ?? [];
  if (!yaml) throw new Error(`${path} has no frontmatter`);

  const data: Frontmatter = { fixes: [], links: [], timeline: [], ...parse(yaml) };
  const found = problems(data);
  if (found.length) throw new Error(`${path} ${found.join(', ')}`);

  const when = (event: string) => data.timeline.find((moment) => moment.event === event)?.date;
  const timeline = data.timeline.toSorted((a, b) => a.date.localeCompare(b.date));

  return {
    ...data,
    slug,
    kind: (data.kind as KindKey | undefined) ?? cwes[data.cwes[0]].kind,
    ecosystem: data.ecosystem as EcosystemKey,
    timeline,
    published: when('published')!,
    reported: when('reported'),
    markdown: markdown.trim(),
    html: await render(markdown)
  };
}

let cache: Promise<Report[]> | undefined;

/** Every report, newest first */
export const reports = () =>
  (cache ??= Promise.all(Object.entries(files).map(([path, raw]) => load(path, raw))).then((all) =>
    all.toSorted((a, b) => b.published.localeCompare(a.published) || a.slug.localeCompare(b.slug))
  ));

export async function report(slug: string) {
  return (await reports()).find((report) => report.slug === slug);
}
