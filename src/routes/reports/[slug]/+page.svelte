<script lang="ts">
  import Avatar from '#lib/components/Avatar.svelte';
  import Facts from '#lib/components/Facts.svelte';
  import KindIcon from '#lib/components/KindIcon.svelte';
  import Severity from '#lib/components/Severity.svelte';
  import { kinds } from '#lib/kinds.ts';
  import { advisoryUrl, cveUrl, formatDate, projectPath, reportPath } from '#lib/site.ts';
  import Left from '~icons/tabler/arrow-left';
  import Right from '~icons/tabler/arrow-right';
  import External from '~icons/tabler/arrow-up-right';

  let { data } = $props();
  const report = $derived(data.report);
  const owner = $derived(report.repo.split('/')[0]);
  const minutes = $derived(Math.max(1, Math.round(data.words / 220)));
</script>

<article>
  <header>
    <p class="tags">
      <KindIcon kind={report.kind} tile />
      <span class="kind">
        {kinds[report.kind].name}
        <Severity severity={report.severity} score={report.score} />
      </span>
    </p>
    <h1>{report.title}</h1>
    <div class="byline">
      <a class="repo" href={projectPath(report.repo)}>
        <Avatar login={owner} large />
        {report.repo}
      </a>
      <span class="ids">
        {#if report.cve}
          <a class="button raised" href={cveUrl(report.cve)} target="_blank" rel="noopener">
            {report.cve}
            <External aria-hidden="true" />
          </a>
        {/if}
        <a
          class="button raised"
          href={advisoryUrl(report.repo, report.ghsa)}
          target="_blank"
          rel="noopener"
        >
          {report.ghsa}
          <External aria-hidden="true" />
        </a>
      </span>
    </div>
    <p class="lede">{report.summary}</p>
    <dl class="glance">
      {#each report.packages as pkg (pkg)}
        <div>
          <dt>{pkg.name}</dt>
          <dd>
            <span class="muted">Affected</span> <code>{pkg.affected}</code>
            <span class="muted">Patched</span> <code>{pkg.patched ?? 'not yet'}</code>
          </dd>
        </div>
      {/each}
    </dl>
    <p class="muted when">
      Published <time datetime={report.published}>{formatDate(report.published)}</time>
      · {minutes} min read
    </p>
  </header>

  <div class="layout">
    <div class="report">
      {@html report.html}
    </div>
    <Facts {report} stats={data.stats} downloads={data.downloads} />
  </div>

  {#if data.newer || data.older}
    <nav class="pager" aria-label="More reports">
      {#if data.older}
        <a class="panel older" href={reportPath(data.older.slug)}>
          <small class="muted"><Left aria-hidden="true" /> Older</small>
          <span>{data.older.title}</span>
        </a>
      {/if}
      {#if data.newer}
        <a class="panel newer" href={reportPath(data.newer.slug)}>
          <small class="muted">Newer <Right aria-hidden="true" /></small>
          <span>{data.newer.title}</span>
        </a>
      {/if}
    </nav>
  {/if}
</article>

<style>
  article {
    display: grid;
    gap: var(--section-gap);
  }

  header {
    display: grid;
    gap: var(--space-m);
    max-width: var(--page);
  }

  .tags {
    display: flex;
    align-items: center;
    gap: var(--space-s);

    & .kind {
      display: grid;
      gap: var(--space-2xs);
      font-weight: var(--weight-strong);
      line-height: var(--leading-tight);
    }
  }

  h1 {
    max-width: 30ch;
    font-size: var(--text-report);
    line-height: var(--leading-tight);
    overflow-wrap: anywhere;
  }

  .byline {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-s) var(--space-l);
  }

  .repo {
    display: inline-flex;
    align-items: center;
    gap: var(--space-xs);
    font-size: var(--text-large);
    font-weight: var(--weight-title);
    letter-spacing: -0.02em;
    text-decoration: none;
    overflow-wrap: anywhere;

    @media (hover: hover) {
      &:hover {
        text-decoration: underline;
      }
    }
  }

  .ids {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-s);
    font-family: var(--font-mono);
  }

  .lede {
    max-width: var(--measure);
    font-size: var(--text-large);
  }

  .when {
    font-size: var(--text-small);
  }

  /* the sidebar's down past the report on narrow screens, so the versions come up here too */
  .glance {
    display: grid;
    gap: var(--space-2xs);
    margin: 0;
    font-size: var(--text-small);

    & div {
      display: flex;
      flex-wrap: wrap;
      gap: 0 var(--space-xs);
    }

    & dt {
      font-weight: var(--weight-title);
    }

    & dd {
      margin: 0;
      overflow-wrap: anywhere;
    }

    @media (width >= 64rem) {
      display: none;
    }
  }

  .layout {
    display: grid;
    gap: var(--section-gap);
    align-items: start;

    @media (width >= 64rem) {
      grid-template-columns: minmax(0, 1fr) var(--sidebar);
    }
  }

  .report {
    display: grid;
    gap: var(--space-m);
    max-width: var(--measure);
    min-width: 0;
    overflow-wrap: anywhere;

    & :global {
      h2,
      h3,
      h4 {
        margin-top: var(--space-l);
        line-height: var(--leading-tight);
        letter-spacing: -0.02em;
      }

      h2 {
        font-size: var(--text-h3);
      }

      h3,
      h4 {
        font-size: var(--text-large);
      }

      :is(h2, h3, h4) a {
        color: inherit;
        text-decoration: none;

        &::after {
          content: ' #';
          color: var(--text-muted);
          opacity: 0;
        }

        &:hover::after,
        &:focus-visible::after {
          opacity: 1;
        }
      }

      ul,
      ol {
        display: grid;
        gap: var(--space-2xs);
        padding-left: var(--space-l);

        > li {
          min-width: 0;
        }
      }

      ul {
        list-style: disc;
      }

      ol {
        list-style: decimal;
      }

      a {
        color: var(--link);
      }

      :not(pre) > code {
        padding: 0.1em 0.3em;
        border-radius: var(--radius);
        background: var(--code-bg);
        font-size: 0.9em;
        overflow-wrap: anywhere;
      }

      pre {
        margin: 0;
        padding: var(--space-m);
        overflow-x: auto;
        border-radius: var(--radius);
        font-size: var(--text-small);
        line-height: var(--leading);
      }

      blockquote {
        margin: 0;
        padding-left: var(--space-m);
        border-left: var(--quote-border);
        color: var(--text-muted);
      }

      table {
        display: block;
        overflow-x: auto;
        border-collapse: collapse;
        font-size: var(--text-small);
      }

      th,
      td {
        padding: var(--space-2xs) var(--space-s);
        border: var(--separator);
        text-align: left;
      }

      hr {
        width: 100%;
        border: 0;
        border-top: var(--separator);
      }
    }
  }

  .pager {
    display: grid;
    gap: var(--space-m);

    @media print {
      display: none;
    }

    @media (width >= 48rem) {
      grid-template-columns: 1fr 1fr;
    }

    & a {
      display: grid;
      gap: var(--space-2xs);
      padding: var(--space-m) var(--space-l);
      font-weight: var(--weight-strong);
      line-height: var(--leading-tight);
      text-decoration: none;

      @media (hover: hover) {
        &:hover {
          background: var(--surface-hover);
        }
      }
    }

    & small {
      display: inline-flex;
      align-items: center;
      gap: var(--space-2xs);
      font-weight: normal;
    }

    & :global(svg) {
      width: var(--icon-small);
      height: var(--icon-small);
    }

    & .newer {
      grid-column: -2;
      text-align: right;

      & small {
        justify-self: end;
      }
    }
  }
</style>
