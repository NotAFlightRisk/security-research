import rehypeShiki from '@shikijs/rehype';
import rehypeAutolinkHeadings from 'rehype-autolink-headings';
import rehypeSlug from 'rehype-slug';
import rehypeStringify from 'rehype-stringify';
import remarkGfm from 'remark-gfm';
import remarkParse from 'remark-parse';
import remarkRehype from 'remark-rehype';
import { createCssVariablesTheme } from 'shiki';
import { unified } from 'unified';

type Node = {
  type: string;
  depth?: number;
  value?: string;
  tagName?: string;
  properties?: Record<string, unknown>;
  children?: Node[];
};

const walk = (node: Node, visit: (node: Node) => void) => {
  visit(node);
  node.children?.forEach((child) => walk(child, visit));
};

// reports quote payloads, so stray HTML is shown as text and never rendered
const htmlAsText = () => (tree: Node) =>
  walk(tree, (node) => {
    if (node.type === 'html') node.type = 'text';
  });

const safeHref = /^(https?:|mailto:|#|\/(?!\/))/i;

// a link to anywhere odd keeps its words but loses the link, and pictures only come over https
const safeUrls = () => (tree: Node) =>
  walk(tree, (node) => {
    node.children = node.children?.flatMap((child) => {
      const { href, src, alt } = child.properties ?? {};
      if (child.tagName === 'a' && !safeHref.test(String(href))) return child.children ?? [];
      if (child.tagName === 'img' && !String(src).startsWith('https://')) {
        return alt ? [{ type: 'text', value: String(alt) }] : [];
      }
      return [child];
    });
  });

// the page has its own h1, so the report's top headings become h2s
const demoteHeadings = () => (tree: Node) => {
  const depths: number[] = [];
  walk(tree, (node) => node.type === 'heading' && depths.push(node.depth!));
  if (!depths.length) return;
  const shift = 2 - Math.min(...depths);
  walk(tree, (node) => {
    if (node.type === 'heading') node.depth = Math.min(node.depth! + shift, 6);
  });
};

const theme = createCssVariablesTheme({ name: 'tokens', variablePrefix: '--code-' });

export async function render(markdown: string) {
  const file = await unified()
    .use(remarkParse)
    .use(remarkGfm)
    .use(htmlAsText)
    .use(demoteHeadings)
    .use(remarkRehype)
    .use(safeUrls)
    .use(rehypeSlug)
    .use(rehypeAutolinkHeadings, { behavior: 'wrap' })
    .use(rehypeShiki, { theme, fallbackLanguage: 'text', defaultLanguage: 'text', lazy: true })
    .use(rehypeStringify)
    .process(markdown);

  return String(file);
}
