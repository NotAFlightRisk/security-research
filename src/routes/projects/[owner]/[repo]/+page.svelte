<script lang="ts">
  import Intro from '#lib/components/Intro.svelte';
  import ReportList from '#lib/components/ReportList.svelte';
  import Stats from '#lib/components/Stats.svelte';
  import { github, plural } from '#lib/site.ts';
  import External from '~icons/tabler/arrow-up-right';

  let { data } = $props();
  const { project, stats, downloads } = $derived(data);
</script>

<Intro title={project.repo} lede={stats.description} login={project.repo.split('/')[0]}>
  <div class="facts">
    <Stats {stats} {downloads} />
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
  }

  section {
    display: grid;
    gap: var(--space-l);
  }

  h2 {
    font-size: var(--text-h3);
  }
</style>
