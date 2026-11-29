import { readFileSync } from 'node:fs';
import satori from 'satori';
import sharp from 'sharp';
import { ecosystems } from '#lib/ecosystems.ts';
import { iconSvg, kinds } from '#lib/kinds.ts';
import { beak, belly, body, eyes, pupils, viewBox } from '#lib/penguin.ts';
import { site } from '#lib/site.ts';
import type { Report } from '#lib/types.ts';
import { avatar } from './github.ts';

const ink = '#151b23';
const fontFile = (path: string) => readFileSync(`node_modules/@fontsource/${path}`);
const fonts = [
  {
    name: 'Bricolage',
    weight: 400,
    data: fontFile('bricolage-grotesque/files/bricolage-grotesque-latin-400-normal.woff')
  },
  {
    name: 'Bricolage',
    weight: 800,
    data: fontFile('bricolage-grotesque/files/bricolage-grotesque-latin-800-normal.woff')
  },
  {
    name: 'Mono',
    weight: 600,
    data: fontFile('jetbrains-mono/files/jetbrains-mono-latin-600-normal.woff')
  }
] as const;

type Style = Record<string, string | number>;
type Element = {
  type: string;
  props: { style?: Style; children?: unknown; [key: string]: unknown };
};

const h = (type: string, style: Style, ...children: unknown[]): Element => ({
  type,
  props: { style: { display: 'flex', ...style }, children }
});
const img = (src: string, style: Style): Element => ({ type: 'img', props: { src, style } });
const dataUri = (svg: string) => `data:image/svg+xml;base64,${Buffer.from(svg).toString('base64')}`;

const penguin = dataUri(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="${viewBox}"><path d="${body}" fill="${ink}"/><path d="${belly}" fill="#fff"/><path d="${beak}" fill="${site.color}" stroke="${ink}" stroke-width="32" paint-order="stroke"/>${eyes.map((d) => `<path d="${d}" fill="#fff"/>`).join('')}${pupils.map(({ cx, cy, r }) => `<circle cx="${cx}" cy="${cy}" r="${r}" fill="${ink}"/>`).join('')}</svg>`
);

const brand = h(
  'div',
  { gap: 14, fontSize: 40, fontWeight: 800, letterSpacing: -2 },
  h('span', {}, 'Peng.ly'),
  h('span', { opacity: 0.4 }, '/'),
  h('span', {}, 'Security')
);

async function draw(card: Element) {
  const svg = await satori(card as never, { width: 1200, height: 630, fonts: [...fonts] });
  return sharp(Buffer.from(svg)).png().toBuffer();
}

const frame = (...children: unknown[]) =>
  h(
    'div',
    {
      width: '100%',
      height: '100%',
      boxSizing: 'border-box',
      flexDirection: 'column',
      padding: '56px 64px',
      background: site.color,
      color: ink,
      fontFamily: 'Bricolage'
    },
    ...children
  );

// long titles step down a size or two so they still fit
function titleSize(title: string) {
  if (title.length > 150) return 44;
  if (title.length > 90) return 50;
  if (title.length > 60) return 58;
  return 66;
}

const cards = new Map<string, Promise<Buffer>>();

/** A report's share card: what broke, where, and how bad. Drawn once, as the feed wants its size */
export function reportCard(report: Report) {
  if (!cards.has(report.slug)) cards.set(report.slug, drawReport(report));
  return cards.get(report.slug)!;
}

async function drawReport(report: Report) {
  const owner = report.repo.split('/')[0];
  const face = await sharp(await avatar(owner))
    .resize(144, 144)
    .png()
    .toBuffer();
  const pkg = `${report.packages[0].name} on ${ecosystems[report.ecosystem].name}`;

  return draw(
    frame(
      h(
        'div',
        { justifyContent: 'space-between', alignItems: 'center' },
        brand,
        h(
          'div',
          {
            padding: '8px 22px',
            borderRadius: 999,
            background: ink,
            color: site.color,
            fontSize: 28,
            fontWeight: 800,
            textTransform: 'capitalize'
          },
          `${report.severity}${report.score === undefined ? '' : ` ${report.score.toFixed(1)}`}`
        )
      ),
      h(
        'div',
        { flexDirection: 'column', flexGrow: 1, justifyContent: 'center', gap: 22 },
        h(
          'div',
          { alignItems: 'center', gap: 18, fontSize: 30, fontWeight: 800 },
          h(
            'div',
            {
              width: 64,
              height: 64,
              borderRadius: 8,
              background: ink,
              alignItems: 'center',
              justifyContent: 'center'
            },
            img(dataUri(iconSvg(report.kind, site.color, 40)), { width: 40, height: 40 })
          ),
          kinds[report.kind].name
        ),
        h(
          'div',
          {
            fontSize: titleSize(report.title),
            fontWeight: 800,
            letterSpacing: -2,
            lineHeight: 1.08,
            lineClamp: 3,
            overflow: 'hidden'
          },
          report.title
        )
      ),
      h(
        'div',
        { alignItems: 'center', gap: 22 },
        img(`data:image/png;base64,${face.toString('base64')}`, {
          width: 72,
          height: 72,
          borderRadius: 999
        }),
        h(
          'div',
          { flexDirection: 'column', flexGrow: 1, lineHeight: 1.15 },
          h('span', { fontSize: 34, fontWeight: 800 }, report.repo),
          h('span', { fontSize: 26 }, pkg)
        ),
        h('span', { fontFamily: 'Mono', fontSize: 28, fontWeight: 600 }, report.cve ?? report.ghsa)
      )
    )
  );
}

/** The card for every page that isn't a report */
export function siteCard(count: number) {
  return draw(
    frame(
      brand,
      h(
        'div',
        { flexDirection: 'column', flexGrow: 1, justifyContent: 'center', gap: 28, maxWidth: 820 },
        h(
          'div',
          { fontSize: 96, fontWeight: 800, letterSpacing: -4, lineHeight: 1 },
          'Security research'
        ),
        h(
          'div',
          { fontSize: 36, lineHeight: 1.3 },
          `${count} vulnerabilities found in open source, reported privately and fixed before they went public`
        )
      ),
      img(penguin, { position: 'absolute', right: 72, bottom: 0, width: 230, height: 210 })
    )
  );
}
