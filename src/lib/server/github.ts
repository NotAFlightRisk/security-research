import type { RepoStats } from '#lib/types.ts';

const token = process.env.GITHUB_TOKEN;

/** One fetch per key per build, however many pages ask */
export function memo<T>(fetcher: (key: string) => Promise<T>) {
  const cache = new Map<string, Promise<T>>();
  return (key: string) => {
    if (!cache.has(key)) cache.set(key, fetcher(key));
    return cache.get(key)!;
  };
}

// a failed fetch fails the build, so the live site keeps yesterday's numbers rather than none
async function ask(url: string) {
  const response = await fetch(url, {
    headers: {
      accept: 'application/vnd.github+json',
      ...(token && url.startsWith('https://api.') && { authorization: `Bearer ${token}` })
    },
    signal: AbortSignal.timeout(15_000)
  });
  if (!response.ok) throw new Error(`GitHub said ${response.status} for ${url}`);
  return response;
}

type Repo = {
  stargazers_count: number;
  forks_count: number;
  language: string | null;
  license: { spdx_id: string } | null;
  description: string | null;
  homepage: string | null;
  archived: boolean;
  owner: { type: string };
};

export const repoStats = memo(async (repo): Promise<RepoStats> => {
  const data: Repo = await (await ask(`https://api.github.com/repos/${repo}`)).json();
  const licence = data.license?.spdx_id;
  return {
    stars: data.stargazers_count,
    forks: data.forks_count,
    language: data.language ?? undefined,
    licence: licence && licence !== 'NOASSERTION' ? licence : undefined,
    description: data.description?.trim() || undefined,
    homepage: data.homepage?.trim() || undefined,
    organisation: data.owner.type === 'Organization',
    archived: data.archived
  };
});

export const avatar = memo(async (login) =>
  Buffer.from(await (await ask(`https://github.com/${login}.png?size=240`)).arrayBuffer())
);
