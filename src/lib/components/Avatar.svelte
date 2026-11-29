<script lang="ts">
  import { avatarPath } from '#lib/site.ts';

  let { login, large = false }: { login: string; large?: boolean } = $props();
</script>

<img
  class={{ large }}
  src={avatarPath(login)}
  alt=""
  width="48"
  height="48"
  loading="lazy"
  decoding="async"
/>

<style>
  img {
    flex-shrink: 0;
    width: var(--avatar);
    height: var(--avatar);
    border-radius: var(--radius-round);
    background: var(--surface-hover);
    box-shadow: 0 0 0 1px var(--border);
  }

  .large {
    width: var(--avatar-large);
    height: var(--avatar-large);
  }
</style>
