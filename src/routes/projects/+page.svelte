<script lang="ts">
  import Avatar from '#lib/components/Avatar.svelte';
  import Intro from '#lib/components/Intro.svelte';
  import Stats from '#lib/components/Stats.svelte';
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
        <div class="top">
          <strong>{project.repo}</strong>
          <Avatar login={project.repo.split('/')[0]} large />
          <span class="muted">{plural(project.count, 'report')}</span>
        </div>
        <p>{project.stats.description}</p>
        <Stats stats={project.stats} downloads={project.downloads} />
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
    display: grid;
    grid-template-rows: auto 1fr auto;
    gap: var(--space-s);
    height: 100%;
    padding: var(--space-m);
    font-size: var(--text-tiny);
    line-height: var(--leading-tight);
    text-decoration: none;
    overflow-wrap: anywhere;

    @media (hover: hover) {
      &:hover {
        background: var(--surface-hover);
      }
    }
  }

  .top {
    display: grid;
    grid-template-columns: 1fr auto;
    gap: var(--space-2xs) var(--space-m);

    & :global(img) {
      grid-row: span 2;
    }
  }

  strong {
    font-size: var(--text-base);
  }

  p {
    font-size: var(--text-small);
  }
</style>
