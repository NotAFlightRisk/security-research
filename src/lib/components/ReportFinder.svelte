<script lang="ts">
  import { afterNavigate, beforeNavigate, goto } from '$app/navigation';
  import { navigating } from '$app/state';
  import { facets, find, fromParams, narrowing, sorts, toParams } from '#lib/finder.ts';
  import { plural } from '#lib/site.ts';
  import type { Listing } from '#lib/types.ts';
  import Filter from '~icons/tabler/adjustments-horizontal';
  import Chevron from '~icons/tabler/chevron-down';
  import Search from '~icons/tabler/search';
  import Choices from './Choices.svelte';
  import EcosystemIcon from './EcosystemIcon.svelte';
  import KindIcon from './KindIcon.svelte';
  import ReportList from './ReportList.svelte';

  let { reports }: { reports: Listing[] } = $props();

  // fresh loads match the prerendered list, coming back starts filtered to keep the scroll
  const initial = fromParams(navigating.to?.url.searchParams ?? new URLSearchParams());
  let query = $state(initial);
  let open = $state(false);
  let toggle: HTMLButtonElement;
  let search: HTMLInputElement;

  const results = $derived(find(reports, query));
  const count = $derived(results.shown.length);
  const narrowed = $derived(narrowing(query));
  const changed = $derived(toParams(query).size > 0);

  // the URL holds the query, so a link to it can be shared and any other way here starts afresh
  afterNavigate(({ type, shallow }) => {
    if (type === 'goto' && shallow) return;
    query = fromParams(new URLSearchParams(location.search));
    if (type === 'enter' && changed) open = true;
  });

  let pending: ReturnType<typeof setTimeout> | undefined;

  // browsers only let the URL change so often, so it waits for typing to pause
  function remember() {
    clearTimeout(pending);
    pending = setTimeout(() => {
      const url = new URL(location.href);
      url.search = toParams(query).toString();
      if (url.href !== location.href) goto(url, { shallow: true, replace: true });
    }, 300);
  }

  beforeNavigate(() => clearTimeout(pending));

  function clear() {
    query = fromParams(new URLSearchParams());
    remember();
    (open ? search : toggle).focus();
  }

  function close() {
    open = false;
    toggle.focus();
  }
</script>

<section aria-labelledby="reports">
  <div class="controls">
    <div class="head">
      <div>
        <h2 id="reports">Reports</h2>
        <p class="muted" role="status">
          {count === reports.length
            ? plural(count, 'report')
            : `${count} of ${plural(reports.length, 'report')}`}
        </p>
      </div>
      <button
        bind:this={toggle}
        class="button raised toggle"
        aria-expanded={open}
        aria-controls="filters"
        onclick={() => (open = !open)}
      >
        <Filter aria-hidden="true" />
        Filter and sort
        {#if narrowed}
          <span class="badge">{narrowed}<span class="visually-hidden"> active</span></span>
        {/if}
        <Chevron aria-hidden="true" />
      </button>
    </div>

    <div id="filters" class={['drawer', 'panel', { open }]}>
      <form
        role="search"
        aria-label="Filter and sort reports"
        oninput={remember}
        onsubmit={(event) => event.preventDefault()}
      >
        <div class="fields">
          <label class="field">
            <span class="label">Search</span>
            <span class="control search">
              <Search aria-hidden="true" />
              <input
                bind:this={search}
                type="search"
                bind:value={query.q}
                placeholder="Title, project, CVE…"
                autocomplete="off"
                spellcheck="false"
              />
            </span>
          </label>
          <label class="field">
            <span class="label">Sort by</span>
            <span class="control">
              <select bind:value={query.sort}>
                {#each Object.entries(sorts) as [key, sort] (key)}
                  <option value={key}>{sort.label}</option>
                {/each}
              </select>
              <Chevron aria-hidden="true" />
            </span>
          </label>
        </div>

        <div class="pair">
          <Choices
            legend={facets.severity.label}
            options={results.options.severity}
            bind:group={query.severity}
          >
            {#snippet icon(key)}
              <span class="dot" style:color="var(--severity-{key})"></span>
            {/snippet}
          </Choices>
          <Choices legend={facets.cve.label} options={results.options.cve} bind:group={query.cve} />
        </div>
        <Choices legend={facets.kind.label} options={results.options.kind} bind:group={query.kind}>
          {#snippet icon(key)}
            <KindIcon kind={key} />
          {/snippet}
        </Choices>
        <Choices
          legend={facets.ecosystem.label}
          options={results.options.ecosystem}
          bind:group={query.ecosystem}
        >
          {#snippet icon(key)}
            <EcosystemIcon ecosystem={key} />
          {/snippet}
        </Choices>

        <div class="actions">
          <button type="button" class="button" disabled={!changed} onclick={clear}>
            Clear all
          </button>
          <button type="button" class="button primary" onclick={close}>
            Show {plural(count, 'report')}
          </button>
        </div>
      </form>
    </div>
  </div>

  {#if count}
    <ReportList reports={results.shown} />
  {:else}
    <div class="empty panel">
      <p><strong>Nothing matches all of that.</strong> Try a shorter search, or fewer filters.</p>
      <button type="button" class="button raised" onclick={clear}>Clear all</button>
    </div>
  {/if}
</section>

<style>
  section {
    display: grid;
    gap: var(--space-l);
  }

  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-m);

    & h2 {
      font-size: var(--text-h2);
    }

    & p {
      margin-top: var(--space-2xs);
      font-size: var(--text-small);
    }
  }

  .toggle {
    flex-shrink: 0;

    & > :global(svg:last-child) {
      transition: rotate var(--settle) var(--ease);
    }

    &[aria-expanded='true'] > :global(svg:last-child) {
      rotate: 180deg;
    }
  }

  .badge {
    min-width: 1.5em;
    padding-inline: var(--space-2xs);
    border-radius: var(--radius-round);
    background: var(--text);
    color: var(--surface);
    font-variant-numeric: tabular-nums;
    text-align: center;
  }

  .drawer {
    margin-top: 0;
    overflow: clip;
    block-size: 0;
    opacity: 0;
    visibility: hidden;
    interpolate-size: allow-keywords;
    transition:
      block-size var(--settle) var(--ease),
      margin-top var(--settle) var(--ease),
      opacity var(--settle) var(--ease),
      visibility var(--settle);

    &.open {
      margin-top: var(--space-m);
      block-size: auto;
      opacity: 1;
      visibility: visible;
    }
  }

  form {
    display: grid;
    gap: var(--space-l);
    padding: var(--space-l);
  }

  .fields {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: var(--space-m);

    @media (width < 40rem) {
      grid-template-columns: minmax(0, 1fr);
    }
  }

  .field {
    display: grid;
    gap: var(--space-xs);
  }

  .label {
    color: var(--text-muted);
    font-size: var(--text-tiny);
    font-weight: var(--weight-title);
    letter-spacing: var(--tracking-caps);
    line-height: var(--leading-tight);
    text-transform: uppercase;
  }

  .control {
    position: relative;
    display: grid;
    align-items: center;

    & > :global(svg) {
      position: absolute;
      width: var(--icon-small);
      height: var(--icon-small);
      color: var(--text-muted);
      pointer-events: none;
    }
  }

  input,
  select {
    width: 100%;
    min-height: var(--target);
    padding: var(--space-xs) var(--space-s);
    border: 0;
    border-radius: var(--radius);
    background: var(--bg);
    box-shadow: inset 0 0 0 1px var(--border);
    color: inherit;
    font: inherit;
    transition: box-shadow var(--quick) var(--ease);

    @media (hover: hover) {
      &:hover {
        box-shadow: inset 0 0 0 1px var(--text-muted);
      }
    }
  }

  input {
    padding-left: calc(var(--space-s) + var(--icon-small) + var(--space-xs));

    &::placeholder {
      color: var(--text-muted);
      opacity: 1;
    }
  }

  .search > :global(svg) {
    left: var(--space-s);
  }

  select {
    padding-right: calc(var(--space-s) + var(--icon-small) + var(--space-xs));
    appearance: none;
    cursor: pointer;

    & + :global(svg) {
      right: var(--space-s);
    }
  }

  .pair {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-l) var(--space-xl);
  }

  .dot {
    width: 0.5em;
    height: 0.5em;
    border-radius: var(--radius-round);
    background: currentColor;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: var(--space-s);
    padding-top: var(--space-l);
    border-top: var(--separator);
  }

  .empty {
    display: grid;
    justify-items: start;
    gap: var(--space-m);
    padding: var(--space-l);
  }
</style>
