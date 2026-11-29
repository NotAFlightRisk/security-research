<script lang="ts">
  import Intro from '#lib/components/Intro.svelte';
  import { absolute } from '#lib/site.ts';

  let { data } = $props();

  const endpoints = $derived([
    {
      path: '/api/reports.json',
      about: 'Every report, newest first, without the write-up itself.'
    },
    {
      path: `/api/reports/${data.slug}.json`,
      about:
        'One report with everything: credits, timeline, fixes, links, and the body as markdown and HTML.'
    },
    {
      path: '/feed.xml',
      about: 'The same reports as an RSS feed, with the full write-up in each item.'
    }
  ]);
</script>

<Intro
  title="API"
  lede="The reports are plain JSON files, rebuilt every time one's added. There's no key, no rate limit and CORS is open, so any site can fetch them straight from the browser."
/>

<section aria-labelledby="endpoints">
  <h2 id="endpoints">Endpoints</h2>
  <dl>
    {#each endpoints as endpoint (endpoint)}
      <div class="panel">
        <dt>
          <a href={endpoint.path} data-sveltekit-reload><code>{absolute(endpoint.path)}</code></a>
        </dt>
        <dd class="muted">{endpoint.about}</dd>
      </div>
    {/each}
  </dl>
</section>

<section aria-labelledby="example">
  <h2 id="example">What a report looks like</h2>
  <p>
    Every date is <code>YYYY-MM-DD</code> in UTC, and <code>cve</code>, <code>cvss</code> and
    <code>reported</code> are <code>null</code> when there isn't one.
  </p>
  <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
  <pre tabindex="0"><code>{data.example}</code></pre>
</section>

<style>
  section {
    display: grid;
    gap: var(--space-m);
    max-width: var(--measure);
  }

  h2 {
    font-size: var(--text-h3);
  }

  dl {
    display: grid;
    gap: var(--space-s);
    margin: 0;

    & div {
      padding: var(--space-m) var(--space-l);
    }
  }

  dt code {
    font-weight: var(--weight-strong);
    overflow-wrap: anywhere;
  }

  dd {
    margin: var(--space-2xs) 0 0;
  }

  :not(pre) > code {
    padding: 0.1em 0.3em;
    border-radius: var(--radius);
    background: var(--code-bg);
    font-size: 0.9em;
  }

  pre {
    margin: 0;
    padding: var(--space-m);
    overflow-x: auto;
    border-radius: var(--radius);
    background: var(--code-bg);
    font-size: var(--text-small);
  }
</style>
