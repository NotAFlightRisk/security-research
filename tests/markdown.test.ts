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
