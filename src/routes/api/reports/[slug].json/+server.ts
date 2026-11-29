import { error } from '@sveltejs/kit';
import { full, json } from '#lib/server/api.ts';
import { report, reports } from '#lib/server/reports.ts';

export const prerender = true;

export const entries = async () => (await reports()).map(({ slug }) => ({ slug }));

export async function GET({ params }) {
  const found = await report(params.slug);
  if (!found) error(404);
  return json(full(found));
}
