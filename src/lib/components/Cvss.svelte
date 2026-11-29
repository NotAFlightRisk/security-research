<script lang="ts">
  import { decode } from '#lib/cvss.ts';

  let { vector }: { vector: string } = $props();

  const cvss = $derived(decode(vector));
</script>

<code class="vector">{vector}</code>
<dl aria-label="CVSS {cvss.version} base metrics">
  {#each cvss.metrics as metric (metric)}
    <div class={{ worst: metric.worst }}>
      <dt>{metric.name}</dt>
      <dd>{metric.value}</dd>
    </div>
  {/each}
</dl>

<style>
  .vector {
    display: block;
    color: var(--text-muted);
    font-size: var(--text-tiny);
    overflow-wrap: anywhere;
  }

  dl {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: var(--space-2xs);
    margin: 0;
  }

  div {
    padding: var(--space-2xs) var(--space-xs);
    border-radius: var(--radius);
    background: var(--surface-hover);
    line-height: var(--leading-tight);
  }

  /* the ones that make it easier for an attacker get the warm tint */
  .worst {
    background: color-mix(in srgb, var(--severity-high) var(--chip-tint), transparent);

    & dd {
      color: var(--severity-high);
    }
  }

  dt {
    color: var(--text-muted);
    font-size: var(--text-tiny);
  }

  dd {
    margin: 0;
    font-size: var(--text-small);
    font-weight: var(--weight-strong);
  }
</style>
