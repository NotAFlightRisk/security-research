<script lang="ts">
  import { kinds, type KindKey } from '#lib/kinds.ts';

  let { kind, tile = false }: { kind: KindKey; tile?: boolean } = $props();
</script>

<span class={['kind', { tile }]} title={kinds[kind].name}>
  <svg
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="2"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
  >
    {#each kinds[kind].icon as d, i (i)}
      <path {d} />
    {/each}
  </svg>
</span>

<style>
  .kind {
    display: inline-grid;
    place-items: center;
    flex-shrink: 0;

    & svg {
      width: var(--icon);
      height: var(--icon);
    }
  }

  .tile {
    width: var(--tile);
    height: var(--tile);
    border-radius: var(--radius);
    background: var(--accent);
    color: var(--on-accent);
  }
</style>
