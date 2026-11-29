import { describe, expect, it } from 'vitest';
import { render } from '#lib/server/markdown.ts';

describe('render', () => {
  it('shows stray HTML as text rather than running it', async () => {
    const html = await render(
      'Payload: <img src=x onerror="alert(1)">\n\n<script>alert(2)</script>'
    );
    expect(html).not.toMatch(/<img|<script/);
    expect(html).toContain('&#x3C;img src=x onerror="alert(1)">');
  });

  it('keeps the words of a link to an odd scheme, but not the link', async () => {
    const html = await render(
      '[a](javascript:alert(1)) [b](data:text/html,hi) [c][ref] [d](//elsewhere.example) [e](https://example.com) [f](#impact)\n\n[ref]: vbscript:boom'
    );
    expect(html).toContain(
      '<p>a b c d <a href="https://example.com">e</a> <a href="#impact">f</a></p>'
    );
  });

  it('only shows pictures served over https', async () => {
    const html = await render('![local](/x.png) ![remote](https://example.com/x.png)');
    expect(html).toContain('local <img src="https://example.com/x.png" alt="remote">');
  });

  it('starts headings at h2 and links each one to itself', async () => {
    const html = await render('# Summary\n\n## Proof of concept');
    expect(html).toContain('<h2 id="summary"><a href="#summary">Summary</a></h2>');
    expect(html).toContain('<h3 id="proof-of-concept">');
  });

  it('highlights code with the theme tokens', async () => {
    const html = await render('```js\nconst a = 1;\n```');
    expect(html).toContain('var(--code-token-keyword)');
  });
});
