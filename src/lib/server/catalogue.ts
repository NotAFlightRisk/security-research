import { cwes } from '#lib/cwes.ts';
import { ecosystems, type EcosystemKey } from '#lib/ecosystems.ts';
import { kinds, type KindKey } from '#lib/kinds.ts';
import type { Card, Report } from '#lib/types.ts';
import { reports } from './reports.ts';

export const card = (report: Report): Card => ({
  slug: report.slug,
  title: report.title,
  summary: report.summary,
  ghsa: report.ghsa,
  cve: report.cve,
  repo: report.repo,
  severity: report.severity,
  score: report.score,
  published: report.published,
  kind: report.kind,
  ecosystem: report.ecosystem
});

function group(all: Report[], keys: (report: Report) => string[]) {
  const groups = new Map<string, Report[]>();
  for (const report of all) {
    for (const key of keys(report)) groups.set(key, [...(groups.get(key) ?? []), report]);
  }
  return groups;
}

// GitHub doesn't mind the case of owner/repo, so neither do we
export async function byProject() {
  const groups = group(await reports(), (report) => [report.repo.toLowerCase()]);
  return [...groups].map(([, list]) => ({
    repo: list[0].repo,
    pkg: list[0].packages[0].name,
    reports: list.map(card)
  }));
}

export async function byCwe() {
  const groups = group(await reports(), (report) => report.cwes);
  return [...groups]
    .map(([id, list]) => ({ id, ...cwes[id], reports: list.map(card) }))
    .toSorted((a, b) => Number(a.id.slice(4)) - Number(b.id.slice(4)));
}

export async function byEcosystem() {
  const groups = group(await reports(), (report) => [report.ecosystem]);
  return [...groups]
    .map(([key, list]) => {
      const { name, about } = ecosystems[key as EcosystemKey];
      return { key: key as EcosystemKey, name, about, reports: list.map(card) };
    })
    .toSorted((a, b) => b.reports.length - a.reports.length || a.name.localeCompare(b.name));
}

export async function byKind() {
  const groups = group(await reports(), (report) => [report.kind]);
  return [...groups]
    .map(([key, list]) => ({ key: key as KindKey, ...kinds[key as KindKey], count: list.length }))
    .toSorted((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}
