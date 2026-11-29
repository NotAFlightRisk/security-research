<script lang="ts">
  import { github, list } from '#lib/site.ts';
  import { roles, type Credit } from '#lib/types.ts';
  import Avatar from './Avatar.svelte';

  let { credits }: { credits: Credit[] } = $props();

  // one row a person, however many hats they wore
  const people = $derived(
    [...Map.groupBy(credits, ({ login }) => login)].map(([login, mine]) => ({
      login,
      roles: list(mine.map(({ role }) => roles[role]))
    }))
  );
</script>

<ul>
  {#each people as person (person)}
    <li>
      <a href={github(person.login)} target="_blank" rel="noopener">
        <Avatar login={person.login} large />
        <span>
          <strong>{person.login}</strong>
          <small class="muted">{person.roles}</small>
        </span>
      </a>
    </li>
  {/each}
</ul>

<style>
  ul {
    display: grid;
    gap: var(--space-xs);
  }

  a {
    display: flex;
    align-items: center;
    gap: var(--space-s);
    margin-inline: calc(var(--space-xs) * -1);
    padding: var(--space-2xs) var(--space-xs);
    border-radius: var(--radius);
    text-decoration: none;

    @media (hover: hover) {
      &:hover {
        background: var(--surface-hover);
      }
    }
  }

  span {
    display: grid;
    line-height: var(--leading-tight);
    overflow-wrap: anywhere;
  }

  small {
    font-size: var(--text-small);
  }
</style>
