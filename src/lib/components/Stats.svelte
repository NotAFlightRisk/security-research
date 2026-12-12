<script lang="ts">
  import { formatCount } from '#lib/site.ts';
  import type { RepoStats } from '#lib/types.ts';
  import Code from '~icons/tabler/code';
  import Download from '~icons/tabler/download';
  import Licence from '~icons/tabler/license';
  import Star from '~icons/tabler/star';

  let { stats, downloads }: { stats: RepoStats; downloads?: number } = $props();
</script>

<ul class="muted">
  <li><Star aria-hidden="true" /> {formatCount(stats.stars)} stars</li>
  {#if downloads}
    <li><Download aria-hidden="true" /> ~{formatCount(downloads)} downloads a week</li>
  {/if}
  {#if stats.language}<li><Code aria-hidden="true" /> {stats.language}</li>{/if}
  {#if stats.licence}<li><Licence aria-hidden="true" /> {stats.licence}</li>{/if}
</ul>

<style>
  ul {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-xs) var(--space-m);
  }

  li {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2xs);
  }

  ul :global(svg) {
    width: var(--icon-small);
    height: var(--icon-small);
  }
</style>
