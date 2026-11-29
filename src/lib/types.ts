import type { EcosystemKey } from './ecosystems.ts';
import type { KindKey } from './kinds.ts';

export const severities = ['low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof severities)[number];

export const roles = {
  reporter: 'Reporter',
  finder: 'Finder',
  analyst: 'Analyst',
  coordinator: 'Coordinator',
  remediation_developer: 'Fixed it',
  remediation_reviewer: 'Reviewed the fix',
  remediation_verifier: 'Checked the fix',
  tool: 'Tool',
  sponsor: 'Sponsor',
  other: 'Helped out'
} as const;
export type Role = keyof typeof roles;

export const milestones = {
  reported: 'Reported privately',
  accepted: 'Accepted',
  patched: 'Fix merged',
  released: 'Fixed version out',
  published: 'Advisory published',
  cve: 'CVE published',
  reviewed: 'Added to the GitHub Advisory Database'
} as const;
export type Milestone = keyof typeof milestones;

export type Credit = { login: string; role: Role };
export type Moment = { date: string; event: Milestone; note?: string };
export type Affected = { name: string; affected: string; patched?: string };
export type Link = { label: string; url: string };

/** Everything a report's frontmatter can say */
export type Frontmatter = {
  title: string;
  summary: string;
  ghsa: string;
  cve?: string;
  repo: string;
  severity: Severity;
  cvss?: string;
  score?: number;
  cwes: string[];
  kind?: string;
  ecosystem: string;
  packages: Affected[];
  fixes: string[];
  credits: Credit[];
  timeline: Moment[];
  links: Link[];
};

export type Report = Omit<Frontmatter, 'kind' | 'ecosystem'> & {
  slug: string;
  kind: KindKey;
  ecosystem: EcosystemKey;
  published: string;
  reported?: string;
  markdown: string;
  html: string;
};

/** The bits of a report a list needs, without the body */
export type Card = Pick<
  Report,
  | 'slug'
  | 'title'
  | 'summary'
  | 'ghsa'
  | 'cve'
  | 'repo'
  | 'severity'
  | 'score'
  | 'published'
  | 'kind'
  | 'ecosystem'
>;

/** A card with how popular its project is, which the homepage sorts by */
export type Listing = Card & {
  /** A week's worth, where the registry says */
  downloads?: number;
  stars?: number;
};

export type RepoStats = {
  stars: number;
  forks: number;
  language?: string;
  licence?: string;
  description?: string;
  homepage?: string;
  organisation: boolean;
  archived: boolean;
};

export type Downloads = { count: number; period: 'week' | 'month' };

export type Crumb = { name: string; href: string };

export type Meta = {
  title: string;
  description: string;
  image?: { src: string; alt: string; width: number; height: number };
  noindex?: boolean;
  type?: 'website' | 'article';
  published?: string;
  modified?: string;
};
