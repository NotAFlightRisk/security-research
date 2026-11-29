import { error } from '@sveltejs/kit';
import { reportCard } from '#lib/server/og.ts';
import { report, reports } from '#lib/server/reports.ts';

export const prerender = true;

export const entries = async () => (await reports()).map(({ slug }) => ({ slug }));

export async function GET({ params }) {
  const found = await report(params.slug);
  if (!found) error(404);
  return new Response(new Uint8Array(await reportCard(found)), {
    headers: { 'content-type': 'image/png' }
  });
}
