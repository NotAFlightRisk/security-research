<script lang="ts" generics="Key extends string">
  import type { Snippet } from 'svelte';
  import type { Option } from '#lib/finder.ts';

  let {
    legend,
    options,
    group = $bindable(),
    icon
  }: {
    legend: string;
    options: Option<Key>[];
    group: Key[];
    icon?: Snippet<[Key]>;
  } = $props();

  // one that would leave nothing can't be picked, but one already picked can always be dropped
  const blocked = (key: Key, count: number) => !count && !group.includes(key);
</script>

<fieldset>
  <legend>{legend}</legend>
  <div class="chips">
    {#each options as { key, name, title, count } (key)}
      <label class="button chip" {title}>
        <input type="checkbox" value={key} bind:group disabled={blocked(key, count)} />
        {@render icon?.(key)}
        {name}
        <span class="count">{count}</span>
      </label>
    {/each}
  </div>
</fieldset>

<style>
  fieldset {
    min-width: 0;
    margin: 0;
    padding: 0;
    border: 0;
  }

  legend {
    margin-bottom: var(--space-xs);
    padding: 0;
    color: var(--text-muted);
    font-size: var(--text-tiny);
    font-weight: var(--weight-title);
    letter-spacing: var(--tracking-caps);
    line-height: var(--leading-tight);
    text-transform: uppercase;
  }

  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-xs);
  }

  .chip {
    position: relative;
    gap: var(--space-2xs);
    min-height: 2.25rem;
    padding-block: var(--space-2xs);
    white-space: nowrap;

    &:has(:checked) {
      background: var(--accent);
      color: var(--on-accent);
    }

    &:has(:focus-visible) {
      outline: var(--outline);
      outline-offset: var(--outline-offset);
    }

    &:has(:disabled) {
      opacity: 0.5;
      cursor: default;
      box-shadow: none;
    }

    & :global(.icon svg) {
      width: var(--icon-small);
      height: var(--icon-small);
    }
  }

  input {
    position: absolute;
    inset: 0;
    margin: 0;
    opacity: 0;
    cursor: inherit;
  }

  .count {
    font-weight: normal;
    font-variant-numeric: tabular-nums;
    opacity: 0.75;
  }
</style>
