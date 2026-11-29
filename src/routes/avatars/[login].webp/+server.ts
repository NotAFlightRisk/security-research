import sharp from 'sharp';
import { avatar } from '#lib/server/github.ts';
import { reports } from '#lib/server/reports.ts';

export const prerender = true;

export const entries = async () => {
  const logins = (await reports()).flatMap(({ repo, credits }) => [
    repo.split('/')[0],
    ...credits.map(({ login }) => login)
  ]);
  return [...new Set(logins.map((login) => login.toLowerCase()))].map((login) => ({ login }));
};

// GitHub only caches them a few minutes, so we keep our own small copy
export async function GET({ params }) {
  const image = await sharp(await avatar(params.login))
    .resize(96, 96)
    .webp({ quality: 82 })
    .toBuffer();
  return new Response(new Uint8Array(image), { headers: { 'content-type': 'image/webp' } });
}
