import type { EcosystemKey } from '#lib/ecosystems.ts';
import type { Downloads } from '#lib/types.ts';
import { memo } from './github.ts';

const agent = 'security.peng.ly (https://github.com/NotAFlightRisk/security-research)';

async function json(url: string) {
  const response = await fetch(url, {
    headers: { 'user-agent': agent, accept: 'application/json' },
    signal: AbortSignal.timeout(15_000)
  });
  if (!response.ok) throw new Error(`${response.status} from ${url}`);
  return response.json();
}

// a week's worth from each registry, near enough
const weekly: Partial<Record<EcosystemKey, (pkg: string) => Promise<number>>> = {
  npm: async (pkg) =>
    (await json(`https://api.npmjs.org/downloads/point/last-week/${pkg}`)).downloads,
  'crates-io': async (pkg) =>
    Math.round((await json(`https://crates.io/api/v1/crates/${pkg}`)).crate.recent_downloads / 13),
  pypi: async (pkg) =>
    (await json(`https://pypistats.org/api/packages/${pkg.toLowerCase()}/recent`)).data.last_week
};

const lookup = memo(async (key): Promise<Downloads | undefined> => {
  const [ecosystem, pkg] = key.split(' ') as [EcosystemKey, string];
  const count = weekly[ecosystem];
  if (!count) return undefined;
  try {
    return { count: await count(pkg), period: 'week' };
  } catch (error) {
    // a nice to have, so a registry having a moment just leaves it off
    console.warn(`No download count for ${pkg}:`, (error as Error).message);
    return undefined;
  }
});

export const downloads = (ecosystem: EcosystemKey, pkg: string) => lookup(`${ecosystem} ${pkg}`);
