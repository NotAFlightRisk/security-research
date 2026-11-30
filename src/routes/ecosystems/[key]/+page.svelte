<script lang="ts">
  import EcosystemIcon from '#lib/components/EcosystemIcon.svelte';
  import Intro from '#lib/components/Intro.svelte';
  import ReportList from '#lib/components/ReportList.svelte';
  import { plural } from '#lib/site.ts';

  let { data } = $props();
  const ecosystem = $derived(data.ecosystem);
</script>

<Intro title={ecosystem.name} lede={ecosystem.about}>
  {#snippet icon()}<EcosystemIcon ecosystem={ecosystem.key} tile />{/snippet}
</Intro>

<section aria-labelledby="reports">
  <h2 id="reports">{plural(ecosystem.reports.length, 'report')}</h2>
  <ReportList reports={ecosystem.reports} />
</section>

<style>
  section {
    display: grid;
    gap: var(--space-l);
  }

  h2 {
    font-size: var(--text-h3);
  }
</style>
