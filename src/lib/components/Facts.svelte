<script lang="ts">
  import { cwes, mitre } from '#lib/cwes.ts';
  import { ecosystems } from '#lib/ecosystems.ts';
  import { kinds } from '#lib/kinds.ts';
  import { fixLabel, links } from '#lib/links.ts';
  import { advisoryUrl, cveUrl, cwePath, ecosystemPath, formatCount, github } from '#lib/site.ts';
  import type { Downloads, RepoStats, Report } from '#lib/types.ts';
  import External from '~icons/tabler/arrow-up-right';
  import Bug from '~icons/tabler/bug';
  import Chevron from '~icons/tabler/chevron-right';
  import Code from '~icons/tabler/code';
  import Download from '~icons/tabler/download';
  import Fork from '~icons/tabler/git-fork';
  import Merge from '~icons/tabler/git-pull-request';
  import Gauge from '~icons/tabler/gauge';
  import Id from '~icons/tabler/fingerprint';
  import Licence from '~icons/tabler/license';
  import Link from '~icons/tabler/link';
  import Box from '~icons/tabler/package';
  import Github from '~icons/tabler/brand-github';
  import Star from '~icons/tabler/star';
  import Clock from '~icons/tabler/timeline';
  import Users from '~icons/tabler/users';
  import Credits from './Credits.svelte';
  import Cvss from './Cvss.svelte';
  import KindIcon from './KindIcon.svelte';
  import Severity from './Severity.svelte';
  import Timeline from './Timeline.svelte';

  let {
    report,
    stats,
    downloads
  }: { report: Omit<Report, 'markdown'>; stats: RepoStats; downloads?: Downloads } = $props();

  const ecosystem = $derived(ecosystems[report.ecosystem]);
  const extras = $derived(links(report));
  const packages = $derived([...Map.groupBy(report.packages, ({ name }) => name)]);
</script>

<aside class="panel" aria-label="Key facts">
  <section aria-labelledby="facts-ids">
    <h2 id="facts-ids"><Id aria-hidden="true" /> Identifiers</h2>
    <dl class="ids">
      {#if report.cve}
        <dt>CVE</dt>
        <dd><a href={cveUrl(report.cve)} target="_blank" rel="noopener">{report.cve}</a></dd>
      {/if}
      <dt>GHSA</dt>
      <dd>
        <a href={advisoryUrl(report.repo, report.ghsa)} target="_blank" rel="noopener">
          {report.ghsa}
        </a>
      </dd>
    </dl>
  </section>

  <section aria-labelledby="facts-weakness">
    <h2 id="facts-weakness"><Bug aria-hidden="true" /> Weakness</h2>
    <p class="kind">
      <KindIcon kind={report.kind} tile />
      <span>
        <strong>{kinds[report.kind].name}</strong>
        <small class="muted">{kinds[report.kind].about}</small>
      </span>
    </p>
    <ul class="cwes">
      {#each report.cwes as id (id)}
        <li>
          <details>
            <summary>
              <Chevron aria-hidden="true" />
              <code>{id}</code>
            </summary>
            <div class="cwe">
              <strong>{cwes[id].name}</strong>
              <p class="muted">{cwes[id].about}</p>
              <ul class="links">
                <li><a href={cwePath(id)}><span>Every report with {id}</span></a></li>
                <li>
                  <a href={mitre(id)} target="_blank" rel="noopener">
                    <span>{id} on MITRE</span>
                    <External aria-hidden="true" />
                  </a>
                </li>
              </ul>
            </div>
          </details>
        </li>
      {/each}
    </ul>
  </section>

  <section aria-labelledby="facts-severity">
    <h2 id="facts-severity"><Gauge aria-hidden="true" /> Severity</h2>
    <Severity severity={report.severity} score={report.score} />
    {#if report.cvss}
      <Cvss vector={report.cvss} />
    {/if}
  </section>

  <section aria-labelledby="facts-affected">
    <h2 id="facts-affected"><Box aria-hidden="true" /> Affected</h2>
    {#each packages as [name, ranges] (name)}
      <table>
        <caption>{name}</caption>
        <thead>
          <tr><th scope="col">Affected</th><th scope="col">Patched</th></tr>
        </thead>
        <tbody>
          {#each ranges as range (range)}
            <tr>
              <td><code>{range.affected}</code></td>
              <td>
                {#if range.patched}<code>{range.patched}</code>{:else}None yet{/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    {/each}
    <p class="muted">
      From <a href={ecosystemPath(report.ecosystem)}>{ecosystem.name}</a>
    </p>
  </section>

  {#if report.fixes.length}
    <section aria-labelledby="facts-fixed">
      <h2 id="facts-fixed"><Merge aria-hidden="true" /> Fixed in</h2>
      <ul class="links">
        {#each report.fixes as url (url)}
          <li>
            <a href={url} target="_blank" rel="noopener">
              <span>{fixLabel(url)}</span>
              <External aria-hidden="true" />
            </a>
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  <section aria-labelledby="facts-credits">
    <h2 id="facts-credits"><Users aria-hidden="true" /> Credits</h2>
    <Credits credits={report.credits} />
  </section>

  <section aria-labelledby="facts-timeline">
    <h2 id="facts-timeline"><Clock aria-hidden="true" /> Timeline</h2>
    <Timeline moments={report.timeline} />
  </section>

  <section aria-labelledby="facts-links">
    <h2 id="facts-links"><Link aria-hidden="true" /> Links</h2>
    <ul class="links">
      {#each extras as { label, url } (url)}
        <li>
          <a href={url} target="_blank" rel="noopener">
            <span>{label}</span>
            <External aria-hidden="true" />
          </a>
        </li>
      {/each}
    </ul>
  </section>

  <section aria-labelledby="facts-source">
    <h2 id="facts-source"><Github aria-hidden="true" /> Source repo</h2>
    {#if stats.description}
      <p class="muted">{stats.description}</p>
    {/if}
    <ul class="stats">
      {#if stats.language}
        <li><Code aria-hidden="true" /> {stats.language}</li>
      {/if}
      {#if stats.licence}
        <li><Licence aria-hidden="true" /> {stats.licence}</li>
      {/if}
      <li><Star aria-hidden="true" /> {formatCount(stats.stars)} stars</li>
      <li><Fork aria-hidden="true" /> {formatCount(stats.forks)} forks</li>
      {#if downloads}
        <li>
          <Download aria-hidden="true" /> ~{formatCount(downloads.count)} downloads a {downloads.period}
        </li>
      {/if}
    </ul>
    <a class="button raised" href={github(report.repo)} target="_blank" rel="noopener">
      <Github aria-hidden="true" />
      {report.repo}
    </a>
  </section>
</aside>

<style>
  aside {
    display: grid;
    align-content: start;
    padding-inline: var(--space-l);
    font-size: var(--text-small);
    overflow-wrap: anywhere;
  }

  section {
    display: grid;
    gap: var(--space-s);
    padding-block: var(--space-l);

    & + section {
      border-top: var(--separator);
    }
  }

  h2 {
    display: flex;
    align-items: center;
    gap: var(--space-xs);
    color: var(--text-muted);
    font-size: var(--text-tiny);
    font-weight: var(--weight-title);
    letter-spacing: var(--tracking-caps);
    line-height: var(--leading-tight);
    text-transform: uppercase;

    & :global(svg) {
      width: var(--icon-small);
      height: var(--icon-small);
    }
  }

  .ids {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: var(--space-2xs) var(--space-s);
    margin: 0;

    & dt {
      color: var(--text-muted);
    }

    & dd {
      margin: 0;
      font-family: var(--font-mono);
      font-weight: var(--weight-strong);
    }
  }

  .kind {
    display: flex;
    align-items: center;
    gap: var(--space-s);

    & span {
      display: grid;
      line-height: var(--leading-tight);
    }

    & small {
      font-size: var(--text-small);
    }
  }

  .cwes {
    display: grid;
    gap: var(--space-xs);

    & details {
      interpolate-size: allow-keywords;

      &::details-content {
        block-size: 0;
        overflow-y: clip;
        opacity: 0;
        transition:
          block-size var(--settle) var(--ease),
          opacity var(--settle) var(--ease),
          content-visibility var(--settle) allow-discrete;
      }

      &[open]::details-content {
        block-size: auto;
        opacity: 1;
      }
    }

    & summary {
      display: flex;
      align-items: center;
      gap: var(--space-2xs);
      list-style: none;
      cursor: pointer;

      &::-webkit-details-marker {
        display: none;
      }

      & :global(svg) {
        width: var(--icon-small);
        height: var(--icon-small);
        color: var(--text-muted);
      }
    }

    & [open] > summary :global(svg) {
      rotate: 90deg;
    }

    & :is(summary, a),
    & :global(svg) {
      transition:
        color var(--quick) var(--ease),
        rotate var(--settle) var(--ease);
    }

    @media (hover: hover) {
      & :is(summary, a):hover,
      & :is(summary, a):hover :global(svg) {
        color: var(--link-hover);
      }
    }

    & code {
      font-weight: var(--weight-strong);
    }
  }

  .cwe {
    display: grid;
    gap: var(--space-xs);
    padding: var(--space-xs) 0 var(--space-2xs) calc(var(--icon-small) + var(--space-2xs));
  }

  table {
    border-collapse: collapse;
    text-align: left;

    & caption {
      font-weight: var(--weight-title);
      text-align: left;
    }

    & th {
      color: var(--text-muted);
      font-weight: normal;
    }

    & :is(th, td) {
      padding: var(--space-3xs) var(--space-m) var(--space-3xs) 0;
      vertical-align: top;
    }
  }

  code {
    overflow-wrap: anywhere;
  }

  .links {
    display: grid;
    gap: var(--space-2xs);

    & a {
      text-decoration: none;
    }

    & span {
      text-decoration: underline;
      text-decoration-thickness: var(--underline);
      text-underline-offset: var(--underline-offset);
    }

    & :global(svg) {
      display: inline;
      width: var(--icon-small);
      height: var(--icon-small);
      color: var(--text-muted);
      vertical-align: -0.2em;
    }
  }

  .stats {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-xs) var(--space-m);

    & li {
      display: inline-flex;
      align-items: center;
      gap: var(--space-2xs);
    }

    & :global(svg) {
      width: var(--icon-small);
      height: var(--icon-small);
      color: var(--text-muted);
    }
  }

  .button {
    justify-self: start;
    overflow-wrap: anywhere;
  }
</style>
