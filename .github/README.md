<h1 align="center">Security Research</h1>
<p align="center">
<i>Vulnerabilities I've found in open source projects, reported privately and fixed before they went public</i>
<br />
<b>🌐 <a href="https://security.peng.ly/">security.peng.ly</a></b><br />
</p>

<p align="center">
<a href="https://security.peng.ly/"><img src="https://security.peng.ly/og.png" width="800" alt="The security research site's share card, a yellow card reading Security research" /></a>
</p>

## About

Each report gets a page with the write-up as I sent it to the maintainers, and a sidebar with the CVE and GHSA, the CWEs, CVSS, affected and patched versions, the fix, everyone credited, a timeline and stats on the project. There are also pages per CWE, project and ecosystem, an RSS feed, and a share card drawn for every report.

Every report is one markdown file in [`reports/`](../reports), and everything else is built from those.

---

## API

No key needed, and CORS is open. The [API page](https://security.peng.ly/api) has an example response.

| Endpoint                                                                                                       | What you get                                                    |
| -------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| [`/api/reports.json`](https://security.peng.ly/api/reports.json)                                               | Every report, newest first                                      |
| [`/api/reports/<slug>.json`](https://security.peng.ly/api/reports/fast-uri-hostname-double-decoding-ssrf.json) | One report, with credits, timeline, fixes and the full write-up |
| [`/feed.xml`](https://security.peng.ly/feed.xml)                                                               | The same, as RSS                                                |

---

## Adding a report

1. Check the advisory is published and credits us - `gh api repos/<owner>/<repo>/security-advisories/<GHSA>`
2. Add `reports/<slug>.md` (copy one of the others). The slug's the page's address, so pick it once and leave it
3. If it uses a CWE that's new to the site, add it to [`src/lib/cwes.ts`](../src/lib/cwes.ts) with the type of bug it is
4. Run `npm test`, which fails on a missing field, a bad date or an unknown CWE, then `npm run build`

The frontmatter is the published advisory's facts (severity, CWEs, versions and credits as the maintainer published them), and the body is the report itself. The types of bug, each with its own icon, live in [`src/lib/kinds.ts`](../src/lib/kinds.ts).

Repo stats, download counts and avatars come from GitHub and the package registries at build time, and it rebuilds every morning to keep up.

---

## Development

You'll need [Node](https://nodejs.org/) 22.18 or newer. It's a static [SvelteKit](https://svelte.dev/docs/kit) site.

```bash
git clone git@github.com:NotAFlightRisk/security-research.git
cd security-research
npm install
npm run dev
```

The other scripts you'll want are `npm run check` (types), `npm test` and `npm run build`. Set `GITHUB_TOKEN` when you build if you're doing it a lot, as GitHub only allows 60 calls an hour without one.

---

## Deploying

It builds to plain files in `build/`, so any static host will do. Pushes to `main` deploy to Cloudflare by themselves.

- **From a release** - download `site.zip` from the [latest release](https://github.com/NotAFlightRisk/security-research/releases/latest), unzip it and serve the folder
- **Cloudflare** - after a build, `npx wrangler deploy --assets build --name security-research --compatibility-date 2026-10-01`

---

## Credits

##### Contributors

[![contributors badge](https://readme-contribs.as93.net/contributors/NotAFlightRisk/security-research?shape=squircle)](https://github.com/NotAFlightRisk/security-research/graphs/contributors)

---

<!-- License + Copyright -->
<p  align="center">
  <a href="https://github.com/NotAFlightRisk"><img width="64" src="https://pixelflare.cc/iain/gif/penguin-dance.gif" /></a><br>
  <sup>
    <i>Licensed under <a href="../LICENSE">MIT</a>, © <a href="https://peng.ly">NotAFlightRisk</a> 2026</i>
  </sup>
</p>

<!--
oooh, hello there! hope you're having a nice day :)
   |\__      |\___
 (:> __)X  (:o ___(
   |/        |/
-->
