<script lang="ts">
  import Intro from '#lib/components/Intro.svelte';
  import KindIcon from '#lib/components/KindIcon.svelte';
  import { cwePath, plural } from '#lib/site.ts';

  let { data } = $props();
</script>

<Intro
  title="Weaknesses"
  lede="Every CWE my reports fall under, grouped by the type of bug. CWE is MITRE's list of the ways software goes wrong."
/>

{#each data.groups as group (group)}
  <section id={group.key} aria-labelledby="{group.key}-title">
    <div class="head">
      <KindIcon kind={group.key} tile />
      <div>
        <h2 id="{group.key}-title">{group.name}</h2>
        <p class="muted">{group.about}</p>
      </div>
    </div>
    <ul>
      {#each group.cwes as cwe (cwe)}
        <li>
          <a class="panel" href={cwePath(cwe.id)}>
            <code>{cwe.id}</code>
            <span>{cwe.name}</span>
            <small class="muted">{plural(cwe.count, 'report')}</small>
          </a>
        </li>
      {/each}
    </ul>
  </section>
{/each}

<style>
  section {
    display: grid;
    gap: var(--space-m);
  }

  .head {
    display: flex;
    align-items: center;
    gap: var(--space-m);
  }

  h2 {
    font-size: var(--text-h3);
  }

  ul {
    display: grid;
    gap: var(--space-xs);
  }

  a {
    display: grid;
    grid-template-columns: 6rem 1fr auto;
    align-items: baseline;
    gap: var(--space-m);
    padding: var(--space-s) var(--space-m);
    text-decoration: none;

    @media (hover: hover) {
      &:hover {
        background: var(--surface-hover);
      }
    }

    @media (width < 40rem) {
      grid-template-columns: 1fr;
      gap: var(--space-3xs);
    }
  }

  code {
    font-weight: var(--weight-strong);
  }
</style>
