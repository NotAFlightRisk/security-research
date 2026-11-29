<script lang="ts">
  import EcosystemIcon from '#lib/components/EcosystemIcon.svelte';
  import KindIcon from '#lib/components/KindIcon.svelte';
  import ReportList from '#lib/components/ReportList.svelte';
  import { ecosystemPath, plural } from '#lib/site.ts';

  let { data } = $props();
</script>

<section class="intro" aria-labelledby="title">
  <h1 id="title">Security research</h1>
  <p class="lede">
    Vulnerabilities I've found in open source projects. Each one was reported privately, fixed by
    the people who look after it, and only then made public. These are the reports as I sent them,
    plus what happened after.
  </p>
  <dl class="stats">
    {#each data.stats as stat (stat)}
      <div>
        <dt>{stat.label}</dt>
        <dd>{stat.value}</dd>
      </div>
    {/each}
  </dl>
</section>

<section aria-labelledby="reports">
  <h2 id="reports">Reports</h2>
  <ReportList reports={data.reports} />
</section>

<div class="browse">
  <section aria-labelledby="types">
    <h2 id="types">By type</h2>
    <ul class="kinds">
      {#each data.kinds as kind (kind)}
        <li>
          <a class="panel" href="/cwe#{kind.key}">
            <KindIcon kind={kind.key} tile />
            <span>
              <strong>{kind.name}</strong>
              <small class="muted">{plural(kind.count, 'report')}</small>
            </span>
          </a>
        </li>
      {/each}
    </ul>
  </section>

  <section aria-labelledby="ecosystems">
    <h2 id="ecosystems">By ecosystem</h2>
    <ul class="kinds">
      {#each data.ecosystems as ecosystem (ecosystem)}
        <li>
          <a class="panel" href={ecosystemPath(ecosystem.key)}>
            <EcosystemIcon ecosystem={ecosystem.key} tile />
            <span>
              <strong>{ecosystem.name}</strong>
              <small class="muted">{plural(ecosystem.count, 'report')}</small>
            </span>
          </a>
        </li>
      {/each}
    </ul>
    <p><a href="/projects">Every affected project</a> · <a href="/cwe">Every weakness</a></p>
  </section>
</div>

<style>
  .intro {
    display: grid;
    gap: var(--space-l);
    padding-block: var(--space-l) var(--space-m);

    & h1 {
      font-size: var(--text-title);
    }
  }

  .lede {
    max-width: var(--measure);
    font-size: var(--text-large);
  }

  .stats {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-l) var(--space-2xl);
    margin: 0;

    & div {
      display: flex;
      flex-direction: column-reverse;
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
      font-variant-numeric: tabular-nums;
    }
  }

  section {
    display: grid;
    align-content: start;
    gap: var(--space-l);
  }

  h2 {
    font-size: var(--text-h2);
  }

  .browse {
    display: grid;
    gap: var(--section-gap);

    @media (width >= 64rem) {
      grid-template-columns: 3fr 2fr;
    }

    & h2 {
      font-size: var(--text-h3);
    }
  }

  .kinds {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 14rem), 1fr));
    gap: var(--space-s);

    & a {
      display: flex;
      align-items: center;
      gap: var(--space-s);
      height: 100%;
      min-height: calc(var(--tile) + var(--space-m));
      padding: var(--space-xs) var(--space-m) var(--space-xs) var(--space-xs);
      line-height: var(--leading-tight);
      text-decoration: none;

      @media (hover: hover) {
        &:hover {
          background: var(--surface-hover);
        }
      }
    }

    & span {
      display: grid;
    }

    & small {
      font-size: var(--text-small);
    }
  }
</style>
