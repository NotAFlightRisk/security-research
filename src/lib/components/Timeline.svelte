<script lang="ts">
  import { daysBetween, formatDate } from '#lib/site.ts';
  import { milestones, type Moment } from '#lib/types.ts';

  let { moments }: { moments: Moment[] } = $props();
</script>

<ol>
  {#each moments as moment, i (moment)}
    {@const gap = i > 0 ? daysBetween(moments[i - 1].date, moment.date) : 0}
    <li class={moment.event}>
      <time datetime={moment.date}>{formatDate(moment.date)}</time>
      <span>
        {milestones[moment.event]}{#if moment.note}, <strong>{moment.note}</strong>{/if}
      </span>
      {#if gap > 0}
        <small class="muted">{gap === 1 ? 'a day' : `${gap} days`} later</small>
      {/if}
    </li>
  {/each}
</ol>

<style>
  ol {
    display: grid;
    gap: var(--space-m);
  }

  li {
    position: relative;
    display: grid;
    padding-left: var(--space-l);
    line-height: var(--leading-tight);

    /* the dot, then the rail down to the next one */
    &::before {
      content: '';
      position: absolute;
      top: 0.2em;
      left: 0;
      width: var(--dot);
      height: var(--dot);
      border-radius: var(--radius-round);
      background: var(--surface);
      box-shadow: inset 0 0 0 var(--rail) var(--text-muted);
    }

    &:not(:last-child)::after {
      content: '';
      position: absolute;
      top: calc(0.2em + var(--dot) + var(--space-2xs));
      bottom: calc(var(--space-2xs) - var(--space-m));
      left: calc((var(--dot) - var(--rail)) / 2);
      width: var(--rail);
      background: var(--border);
    }
  }

  .reported::before,
  .published::before {
    background: var(--accent);
    box-shadow: inset 0 0 0 var(--rail) var(--on-accent);
  }

  time {
    color: var(--text-muted);
    font-size: var(--text-small);
    font-variant-numeric: tabular-nums;
  }

  small {
    font-size: var(--text-tiny);
  }
</style>
