<script lang="ts">
  import Bars from '#lib/components/Bars.svelte';
  import EcosystemIcon from '#lib/components/EcosystemIcon.svelte';
  import Intro from '#lib/components/Intro.svelte';
  import KindIcon from '#lib/components/KindIcon.svelte';
  import Severity from '#lib/components/Severity.svelte';
  import { formatCount, formatDate } from '#lib/site.ts';

  let { data } = $props();
  const { fixes, exploits, weeks } = $derived(data);
  const peak = $derived(weeks.reduce((top, week) => (week.count > top.count ? week : top)));
  const percent = new Intl.NumberFormat('en-GB', { style: 'percent' });
</script>

{#snippet kind(row: (typeof data.kinds)[number])}
  {#if row.key}<KindIcon kind={row.key} />{/if}
  <a href={row.href}>{row.name}</a>
{/snippet}

{#snippet ecosystem(row: (typeof data.ecosystems)[number])}
  <EcosystemIcon ecosystem={row.key} />
  <a href={row.href}>{row.name}</a>
{/snippet}

{#snippet severity(row: (typeof data.severities)[number])}
  <Severity severity={row.name} />
{/snippet}

<Intro title="Stats" />

<dl class="figures">
  {#each data.figures as { label, value } (label)}
    <div class="panel">
      <dt>{label}</dt>
      <dd>{formatCount(value)}</dd>
    </div>
  {/each}
</dl>

<div class="charts">
  <section class="panel wide" aria-labelledby="weeks">
    <h2 id="weeks">Published each week</h2>
    <p class="muted">
      The busiest week was {formatDate(peak.week)}, with {peak.count} reports going public.
    </p>
    <ol class="columns" aria-hidden="true">
      {#each weeks as { week, count, month } (week)}
        <li style:--share={count / peak.count} class={{ peak: week === peak.week }}>
          <span class="value">{count}</span>
          {#if month}<span class="tick">{month}</span>{/if}
        </li>
      {/each}
    </ol>
    <details>
      <summary>Show as a table</summary>
      <table>
        <thead>
          <tr><th scope="col">Week starting</th><th scope="col">Reports</th></tr>
        </thead>
        <tbody>
          {#each weeks as { week, count } (week)}
            <tr><td>{formatDate(week)}</td><td>{count}</td></tr>
          {/each}
        </tbody>
      </table>
    </details>
  </section>

  <section class="panel" aria-labelledby="speed">
    <h2 id="speed">How fast they got fixed</h2>
    <p>
      <strong>{fixes.median} days</strong> is the median from my report to a fixed release.
      {percent.format(fixes.withinWeek)} were fixed within a week, and the slowest took {fixes.slowest}
      days.
    </p>
    <Bars rows={fixes.speeds} />
  </section>

  <section class="panel" aria-labelledby="severity">
    <h2 id="severity">How bad they were</h2>
    <Bars rows={data.severities} label={severity} />
    <h3>Who could exploit them</h3>
    <p class="muted">Of the {exploits.scored} reports with a CVSS score</p>
    <Bars rows={exploits.rows} of={exploits.scored} />
  </section>

  <section class="panel" aria-labelledby="kinds">
    <h2 id="kinds">Kinds of bug</h2>
    <Bars rows={data.kinds} label={kind} />
  </section>

  <section class="panel" aria-labelledby="ecosystems">
    <h2 id="ecosystems">Ecosystems</h2>
    <Bars rows={data.ecosystems} label={ecosystem} />
  </section>

  <section class="panel" aria-labelledby="popular">
    <h2 id="popular">Most downloaded</h2>
    <p class="muted">Affected packages, by downloads in the last week</p>
    <Bars rows={data.popular} format={formatCount} />
  </section>

  <section class="panel" aria-labelledby="languages">
    <h2 id="languages">Languages</h2>
    <p class="muted">The main language of each affected project</p>
    <Bars rows={data.languages} />
  </section>
</div>

<style>
  .figures {
    display: grid;
    grid-template-columns: repeat(2, 1fr);
    gap: var(--space-m);
    margin: 0;

    @media (width >= 48rem) {
      grid-template-columns: repeat(4, 1fr);
    }

    & div {
      display: flex;
      flex-direction: column-reverse;
      justify-content: flex-end;
      gap: var(--space-2xs);
      padding: var(--space-m) var(--space-l);
    }

    & dt {
      color: var(--text-muted);
      font-size: var(--text-small);
    }

    & dd {
      margin: 0;
      font-size: var(--text-stat);
      font-weight: var(--weight-title);
      letter-spacing: var(--tracking-title);
      line-height: var(--leading-title);
      white-space: nowrap;
    }
  }

  .charts {
    display: grid;
    gap: var(--space-m);

    @media (width >= 64rem) {
      grid-template-columns: 1fr 1fr;
    }
  }

  section.panel {
    display: grid;
    align-content: start;
    gap: var(--space-m);
    min-width: 0;
    padding: var(--space-l);
  }

  .wide {
    grid-column: 1 / -1;
  }

  h2 {
    font-size: var(--text-h3);
  }

  h3 {
    margin-top: var(--space-s);
    font-size: var(--text-large);
  }

  .columns {
    display: grid;
    grid-auto-columns: 1fr;
    grid-auto-flow: column;
    gap: 2px;
    height: 10rem;
    margin-bottom: var(--space-l);
    border-bottom: var(--separator);

    & li {
      position: relative;
      display: flex;
      align-items: end;
      justify-content: center;

      &::before {
        content: '';
        width: min(100%, 1.5rem);
        height: calc(var(--share) * 100%);
        border-radius: var(--radius) var(--radius) 0 0;
        background: var(--bar);
      }
    }

    & .value {
      position: absolute;
      bottom: calc(var(--share) * 100% + var(--space-2xs));
      font-size: var(--text-small);
      font-variant-numeric: tabular-nums;
      opacity: 0;
      transition: opacity var(--quick) var(--ease);
    }

    & .peak .value {
      opacity: 1;
    }

    @media (hover: hover) {
      & li:hover .value {
        opacity: 1;
      }
    }

    & .tick {
      position: absolute;
      top: 100%;
      left: 0;
      margin-top: var(--space-2xs);
      color: var(--text-muted);
      font-size: var(--text-tiny);
    }
  }

  details {
    font-size: var(--text-small);

    & summary {
      color: var(--text-muted);
      cursor: pointer;
    }
  }

  table {
    margin-top: var(--space-s);
    border-collapse: collapse;
    font-variant-numeric: tabular-nums;

    & :is(th, td) {
      padding: var(--space-3xs) var(--space-l) var(--space-3xs) 0;
      text-align: left;
    }

    & th {
      color: var(--text-muted);
      font-weight: normal;
    }
  }
</style>
