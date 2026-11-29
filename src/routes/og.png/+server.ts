import { siteCard } from '#lib/server/og.ts';
import { reports } from '#lib/server/reports.ts';

export const prerender = true;

export async function GET() {
  return new Response(new Uint8Array(await siteCard((await reports()).length)), {
    headers: { 'content-type': 'image/png' }
  });
}
