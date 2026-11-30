<script lang="ts">
  import Intro from '#lib/components/Intro.svelte';
  import ReportList from '#lib/components/ReportList.svelte';
  import { formatCount, github, plural } from '#lib/site.ts';
  import External from '~icons/tabler/arrow-up-right';
  import Code from '~icons/tabler/code';
  import Download from '~icons/tabler/download';
  import Licence from '~icons/tabler/license';
  import Star from '~icons/tabler/star';

  let { data } = $props();
  const { project, stats, downloads } = $derived(data);
</script>

<Intro title={project.repo} lede={stats.description} login={project.repo.split('/')[0]}>
  <div class="facts">
    <ul class="muted">
      {#if stats.language}<li><Code aria-hidden="true" /> {stats.language}</li>{/if}
      {#if stats.licence}<li><Licence aria-hidden="true" /> {stats.licence}</li>{/if}
      <li><Star aria-hidden="true" /> {formatCount(stats.stars)} stars</li>
      {#if downloads}
        <li>
          <Download aria-hidden="true" /> ~{formatCount(downloads.count)} downloads a {downloads.period}
        </li>
      {/if}
    </ul>
    <a class="button raised" href={github(project.repo)} target="_blank" rel="noopener">
      On GitHub <External aria-hidden="true" />
    </a>
  </div>
</Intro>

<section aria-labelledby="reports">
  <h2 id="reports">{plural(project.reports.length, 'report')}</h2>
  <ReportList reports={project.reports} />
</section>

<style>
  .facts {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-s) var(--space-l);

    & ul {
      display: flex;
      flex-wrap: wrap;
      gap: var(--space-xs) var(--space-m);
    }

    & li {
      display: inline-flex;
      align-items: center;
      gap: var(--space-2xs);
    }

    & :global(svg) {
      width: var(--icon-small);
      height: var(--icon-small);
    }
  }

  section {
    display: grid;
    gap: var(--space-l);
  }

  h2 {
    font-size: var(--text-h3);
  }
</style>
