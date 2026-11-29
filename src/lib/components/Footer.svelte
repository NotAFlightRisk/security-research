<script lang="ts">
  import { site } from '#lib/site.ts';
  import Rss from '~icons/tabler/rss';

  // built, not served, so this is the year of the last build
  const year = new Date().getFullYear();
  const browse = [
    { label: 'Weaknesses', href: '/cwe' },
    { label: 'Affected projects', href: '/projects' },
    { label: 'Ecosystems', href: '/ecosystems' },
    { label: 'Stats', href: '/stats' },
    { label: 'API', href: '/api' }
  ];
  const elsewhere = [
    { label: site.home.name, href: site.home.url },
    { label: 'Source', href: site.repo }
  ];
</script>

<footer>
  <small>
    © <a href={site.github}>{site.owner}</a>
    {year}
  </small>

  <nav aria-label="Browse">
    <ul>
      {#each browse as { label, href } (href)}
        <li><a {href}>{label}</a></li>
      {/each}
      <li>
        <a class="rss" href="/feed.xml" data-sveltekit-reload><Rss aria-hidden="true" /> RSS</a>
      </li>
    </ul>
  </nav>

  <ul>
    {#each elsewhere as { label, href } (href)}
      <li><a {href}>{label}</a></li>
    {/each}
  </ul>
</footer>

<style>
  footer {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: center;
    gap: var(--space-xs) var(--gutter);
    margin-top: var(--space-2xl);
    padding: var(--space-s) var(--space-m);
    background: var(--surface);
    font-size: var(--text-small);

    @media print {
      display: none;
    }
  }

  ul {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: var(--space-xs) var(--space-m);
  }

  a {
    text-decoration: none;

    @media (hover: hover) {
      &:hover {
        text-decoration: underline;
      }
    }
  }

  .rss {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2xs);

    & :global(svg) {
      width: var(--icon-small);
      height: var(--icon-small);
    }
  }

  small {
    color: var(--text-muted);
    font-size: inherit;
  }

  @media (width >= 64rem) {
    footer {
      justify-content: space-between;
    }

    /* matching flanks, so the middle links land dead centre */
    small,
    footer > ul {
      flex: 1;
      min-width: fit-content;
    }

    footer > ul {
      justify-content: end;
    }

    nav li + li {
      padding-left: var(--space-m);
      border-left: var(--separator);
    }
  }
</style>
