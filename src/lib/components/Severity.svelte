<script lang="ts">
  import type { Severity } from '#lib/types.ts';

  let { severity, score }: { severity: Severity; score?: number } = $props();
</script>

<span class="severity {severity}">
  {severity}
  {#if score !== undefined}<span class="score">{score.toFixed(1)}</span>{/if}
</span>

<style>
  .severity {
    --chip: var(--severity-medium);
    display: inline-flex;
    align-items: center;
    justify-self: start;
    gap: var(--space-2xs);
    padding: var(--space-3xs) var(--space-xs);
    border-radius: var(--radius-round);
    background: color-mix(in srgb, var(--chip) var(--chip-tint), transparent);
    box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--chip) 35%, transparent);
    color: var(--chip);
    font-size: var(--text-small);
    font-weight: var(--weight-title);
    line-height: var(--leading-tight);
    text-transform: capitalize;
    white-space: nowrap;

    &::before {
      content: '';
      width: 0.5em;
      height: 0.5em;
      border-radius: var(--radius-round);
      background: currentColor;
    }
  }

  .low {
    --chip: var(--severity-low);
  }

  .high {
    --chip: var(--severity-high);
  }

  .critical {
    --chip: var(--severity-critical);
  }

  .score {
    font-weight: var(--weight-strong);
    font-variant-numeric: tabular-nums;
  }
</style>
