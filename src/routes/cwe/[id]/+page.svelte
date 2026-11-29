<script lang="ts">
  import Intro from '#lib/components/Intro.svelte';
  import KindIcon from '#lib/components/KindIcon.svelte';
  import ReportList from '#lib/components/ReportList.svelte';
  import { mitre } from '#lib/cwes.ts';
  import { plural } from '#lib/site.ts';
  import External from '~icons/tabler/arrow-up-right';

  let { data } = $props();
  const cwe = $derived(data.cwe);
</script>

<Intro eyebrow={cwe.id} title={cwe.name} lede={cwe.about}>
  <p class="links">
    <a class="type" href="/cwe#{data.kind.key}">
      <KindIcon kind={data.kind.key} tile />
      {data.kind.name}
    </a>
    <a class="button raised" href={mitre(cwe.id)} target="_blank" rel="noopener">
      {cwe.id} on MITRE <External aria-hidden="true" />
    </a>
  </p>
</Intro>

<section aria-labelledby="reports">
  <h2 id="reports">{plural(cwe.reports.length, 'report')}</h2>
  <ReportList reports={cwe.reports} />
</section>

<style>
  .links {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-s) var(--space-l);
  }

  .type {
    display: inline-flex;
    align-items: center;
    gap: var(--space-s);
    font-weight: var(--weight-strong);
  }

  section {
    display: grid;
    gap: var(--space-l);
  }

  h2 {
    font-size: var(--text-h3);
  }
</style>
