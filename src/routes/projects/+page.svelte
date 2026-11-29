<script lang="ts">
  import Avatar from '#lib/components/Avatar.svelte';
  import Intro from '#lib/components/Intro.svelte';
  import { plural, projectPath } from '#lib/site.ts';

  let { data } = $props();
</script>

<Intro
  title="Affected projects"
  lede="Every open source project I've reported a published vulnerability to, A to Z."
/>

<ul>
  {#each data.projects as project (project)}
    <li>
      <a class="panel" href={projectPath(project.repo)}>
        <Avatar login={project.repo.split('/')[0]} large />
        <span>
          <strong>{project.repo}</strong>
          {#if project.description}<small class="muted">{project.description}</small>{/if}
        </span>
        <small class="muted count">{plural(project.count, 'report')}</small>
      </a>
    </li>
  {/each}
</ul>

<style>
  ul {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(min(100%, var(--card-min)), 1fr));
    gap: var(--space-s);
  }

  a {
    display: flex;
    align-items: center;
    gap: var(--space-m);
    height: 100%;
    padding: var(--space-m);
    line-height: var(--leading-tight);
    text-decoration: none;

    @media (hover: hover) {
      &:hover {
        background: var(--surface-hover);
      }
    }
  }

  span {
    display: grid;
    gap: var(--space-2xs);
    min-width: 0;
    overflow-wrap: anywhere;
  }

  small {
    font-size: var(--text-small);
  }

  .count {
    margin-left: auto;
    white-space: nowrap;
  }
</style>
