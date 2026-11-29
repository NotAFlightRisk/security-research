<script lang="ts">
  import type { Snippet } from 'svelte';
  import Avatar from './Avatar.svelte';

  let {
    title,
    eyebrow,
    lede,
    login,
    children
  }: {
    title: string;
    eyebrow?: string;
    lede?: string;
    login?: string;
    children?: Snippet;
  } = $props();
</script>

<header>
  {#if eyebrow}<p class="eyebrow">{eyebrow}</p>{/if}
  <div class="title">
    {#if login}<Avatar {login} large />{/if}
    <h1>{title}</h1>
  </div>
  {#if lede}<p class="lede">{lede}</p>{/if}
  {@render children?.()}
</header>

<style>
  header {
    display: grid;
    justify-items: start;
    gap: var(--space-m);
  }

  .eyebrow {
    color: var(--text-muted);
    font-family: var(--font-mono);
    font-weight: var(--weight-strong);
  }

  .title {
    display: flex;
    align-items: center;
    gap: var(--space-s);
  }

  h1 {
    max-width: 30ch;
    font-size: var(--text-report);
    line-height: var(--leading-tight);
    overflow-wrap: anywhere;
  }

  .lede {
    max-width: var(--measure);
    font-size: var(--text-large);
  }
</style>
