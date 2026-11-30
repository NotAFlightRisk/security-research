<script lang="ts">
  import EcosystemIcon from '#lib/components/EcosystemIcon.svelte';
  import Intro from '#lib/components/Intro.svelte';
  import { ecosystemPath, plural } from '#lib/site.ts';

  let { data } = $props();
</script>

<Intro
  title="Ecosystems"
  lede="Where the affected code ships, whether that's a package registry or an app people run themselves."
/>

<ul>
  {#each data.ecosystems as ecosystem (ecosystem)}
    <li>
      <a class="panel" href={ecosystemPath(ecosystem.key)}>
        <EcosystemIcon ecosystem={ecosystem.key} tile />
        <strong>{ecosystem.name}</strong>
        <span class="muted">{ecosystem.about}</span>
        <small class="muted">{plural(ecosystem.count, 'report')}</small>
      </a>
    </li>
  {/each}
</ul>

<style>
  ul {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, 18rem), 1fr));
    gap: var(--space-s);
  }

  a {
    display: grid;
    grid-template-columns: auto 1fr;
    align-content: start;
    align-items: center;
    gap: var(--space-2xs) var(--space-s);
    height: 100%;
    padding: var(--space-m) var(--space-l);
    text-decoration: none;

    @media (hover: hover) {
      &:hover {
        background: var(--surface-hover);
      }
    }

    & .muted {
      grid-column: 1 / -1;
    }
  }

  strong {
    font-size: var(--text-h3);
    letter-spacing: -0.02em;
  }

  small {
    font-size: var(--text-small);
  }
</style>
