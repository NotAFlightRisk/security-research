<script
  lang="ts"
  generics="Row extends { name: string; count: number; href?: string; rest?: boolean }"
>
  import type { Snippet } from 'svelte';

  const percent = new Intl.NumberFormat('en-GB', { style: 'percent' });

  let {
    rows,
    of,
    format = String,
    label
  }: {
    rows: Row[];
    /** Show each row as a share of this, on a track */
    of?: number;
    format?: (count: number) => string;
    label?: Snippet<[Row]>;
  } = $props();

  const scale = $derived(of ?? Math.max(...rows.map(({ count }) => count)));
</script>

<ol class={{ meter: of }}>
  {#each rows as row (row.name)}
    <li class={{ rest: row.rest }}>
      <span class="name">
        {#if label}
          {@render label(row)}
        {:else if row.href}
          <a href={row.href}>{row.name}</a>
        {:else}
          {row.name}
        {/if}
      </span>
      <span class="track" aria-hidden="true">
        {#if row.count}<span class="fill" style:--share={row.count / scale}></span>{/if}
      </span>
      <span class="count">{of ? percent.format(row.count / of) : format(row.count)}</span>
    </li>
  {/each}
</ol>

<style>
  ol {
    display: grid;
    grid-template-columns: fit-content(15rem) 1fr auto;
    gap: var(--space-xs) var(--space-s);

    @media (width < 40rem) {
      grid-template-columns: 1fr auto;
      row-gap: var(--space-s);
    }
  }

  li {
    display: grid;
    grid-template-columns: subgrid;
    grid-column: 1 / -1;
    align-items: center;
    row-gap: var(--space-2xs);
  }

  .name {
    display: flex;
    align-items: center;
    gap: var(--space-xs);
    min-width: 0;
    line-height: var(--leading-tight);
    overflow-wrap: anywhere;

    & :global(.icon svg) {
      width: var(--icon-small);
      height: var(--icon-small);
    }

    & :global(a) {
      text-decoration: none;
      transition: color var(--quick) var(--ease);

      @media (hover: hover) {
        &:hover {
          color: var(--link-hover);
        }
      }
    }
  }

  .track {
    height: 0.75rem;
    border-radius: var(--radius);

    @media (width < 40rem) {
      grid-row: 2;
      grid-column: 1 / -1;
    }
  }

  .meter .track {
    background: color-mix(in srgb, var(--bar) 18%, transparent);
  }

  .fill {
    display: block;
    width: calc(var(--share) * 100%);
    min-width: 2px;
    height: 100%;
    border-radius: 0 var(--radius) var(--radius) 0;
    background: var(--bar);
  }

  .rest .fill {
    background: color-mix(in srgb, var(--text-muted) 45%, transparent);
  }

  .count {
    font-variant-numeric: tabular-nums;
    text-align: right;
  }
</style>
