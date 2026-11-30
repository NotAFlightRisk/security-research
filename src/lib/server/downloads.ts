import type { EcosystemKey } from '#lib/ecosystems.ts';
import type { Downloads } from '#lib/types.ts';
import { memo } from './github.ts';

const agent = 'security.peng.ly (https://github.com/NotAFlightRisk/security-research)';

// the homepage's order leans on these, so a registry asking us to slow down gets a short wait
async function json(url: string) {
  for (let tries = 1; ; tries++) {
    const response = await fetch(url, {
      headers: { 'user-agent': agent, accept: 'application/json' },
      signal: AbortSignal.timeout(15_000)
    });
    if (response.status === 429 && tries < 3) {
      const seconds = Math.min(Number(response.headers.get('retry-after')) || 2, 10);
      await new Promise((resolve) => setTimeout(resolve, seconds * 1000));
      continue;
    }
    if (!response.ok) throw new Error(`${response.status} from ${url}`);
    return response.json();
  }
}

// a week's worth from each registry, near enough
const weekly: Partial<Record<EcosystemKey, (pkg: string) => Promise<number>>> = {
  npm: async (pkg) =>
    (await json(`https://api.npmjs.org/downloads/point/last-week/${pkg}`)).downloads,
  'crates-io': async (pkg) =>
    Math.round((await json(`https://crates.io/api/v1/crates/${pkg}`)).crate.recent_downloads / 13),
  pypi: async (pkg) =>
    (await json(`https://pypistats.org/api/packages/${pkg.toLowerCase()}/recent`)).data.last_week,
  hex: async (pkg) => (await json(`https://hex.pm/api/packages/${pkg}`)).downloads.week,
  packagist: async (pkg) =>
    Math.round(
      ((await json(`https://packagist.org/packages/${pkg}/stats.json`)).downloads.monthly * 7) / 30
    )
};

const lookup = memo(async (key): Promise<Downloads | undefined> => {
  const [ecosystem, pkg] = key.split(' ') as [EcosystemKey, string];
  const count = weekly[ecosystem];
  if (!count) return undefined;
  try {
    // apps listed on a registry but installed some other way come back as 0, which says nothing
    const found = await count(pkg);
    return found ? { count: found, period: 'week' } : undefined;
  } catch (error) {
    // a nice to have, so a registry having a moment just leaves it off
    console.warn(`No download count for ${pkg}:`, (error as Error).message);
    return undefined;
  }
});

export const downloads = (ecosystem: EcosystemKey, pkg: string) => lookup(`${ecosystem} ${pkg}`);

/** A week's downloads for each package, asked for one at a time so no registry gets a burst */
export async function weeklyDownloads(packages: { ecosystem: EcosystemKey; name: string }[]) {
  const counts: (number | undefined)[] = [];
  for (const { ecosystem, name } of packages) {
    const found = await downloads(ecosystem, name);
    counts.push(found?.period === 'week' ? found.count : undefined);
  }
  return counts;
}
