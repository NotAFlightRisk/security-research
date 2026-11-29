<script lang="ts">
  import { kinds } from '#lib/kinds.ts';
  import { formatDate, reportPath } from '#lib/site.ts';
  import type { Card } from '#lib/types.ts';
  import Avatar from './Avatar.svelte';
  import KindIcon from './KindIcon.svelte';
  import Severity from './Severity.svelte';

  let { reports }: { reports: Card[] } = $props();
</script>

<ul>
  {#each reports as report (report)}
    {@const owner = report.repo.split('/')[0]}
    <li class="panel">
      <div class="top">
        <KindIcon kind={report.kind} tile />
        <strong>{kinds[report.kind].name}</strong>
        <Severity severity={report.severity} />
        <code>{report.cve ?? report.ghsa}</code>
      </div>
      <h3 title={report.title}><a href={reportPath(report.slug)}>{report.title}</a></h3>
      <p class="muted">{report.summary}</p>
      <p class="meta">
        <Avatar login={owner} />
        <span class="repo">{report.repo}</span>
        <time datetime={report.published}>{formatDate(report.published)}</time>
      </p>
    </li>
  {/each}
</ul>

<style>
  ul {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, var(--card-min)), 1fr));
    gap: var(--space-m);
  }

  li {
    position: relative;
    display: grid;
    grid-template-rows: auto auto 1fr auto;
    gap: var(--space-s);
    padding: var(--space-l);
    transition:
      translate var(--quick) var(--ease),
      box-shadow var(--quick) var(--ease);

    @media (hover: hover) {
      &:hover {
        translate: 0 var(--hover-lift);
        box-shadow:
          var(--lift-shadow),
          0 0 0 1px var(--border);
      }
    }

    &:has(a:focus-visible) {
      outline: var(--outline);
      outline-offset: var(--outline-offset);
    }
  }

  /* icon on the left across both rows, severity beside the kind, and the ID
     gets the full width underneath so it never has to squeeze past the chip */
  .top {
    display: grid;
    grid-template-columns: auto 1fr auto;
    column-gap: var(--space-s);
    row-gap: var(--space-3xs);
    line-height: var(--leading-tight);

    & > :global(.kind) {
      grid-row: span 2;
      align-self: center;
    }

    & > :global(.severity) {
      align-self: last baseline;
    }

    & strong {
      align-self: last baseline;
      font-size: var(--text-small);
      font-weight: var(--weight-strong);
    }

    & code {
      grid-column: 2 / -1;
      align-self: start;
      color: var(--text-muted);
      font-size: var(--text-tiny);
    }
  }

  h3 {
    display: -webkit-box;
    overflow: hidden;
    font-size: var(--text-h3);
    line-height: var(--leading-tight);
    letter-spacing: -0.02em;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 3;
    line-clamp: 3;
  }

  a {
    text-decoration: none;

    /* the whole card's the link, the title just carries it */
    &::after {
      content: '';
      position: absolute;
      inset: 0;
    }

    &:focus-visible {
      outline: none;
    }
  }

  .meta {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-xs);
    font-size: var(--text-small);

    & .repo {
      font-weight: var(--weight-strong);
      overflow-wrap: anywhere;
    }

    & time {
      margin-left: auto;
      color: var(--text-muted);
    }
  }
</style>
