import { json, summary } from '#lib/server/api.ts';
import { reports } from '#lib/server/reports.ts';

export const prerender = true;

export async function GET() {
  const all = await reports();
  return json({ count: all.length, reports: all.map(summary) });
}
