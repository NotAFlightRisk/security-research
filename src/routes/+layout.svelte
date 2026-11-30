<script lang="ts">
  import '@fontsource-variable/bricolage-grotesque';
  import font from '@fontsource-variable/bricolage-grotesque/files/bricolage-grotesque-latin-wght-normal.woff2?url';
  import '#lib/styles/tokens.css';
  import '#lib/styles/base.css';
  import { onNavigate } from '$app/navigation';
  import { page } from '$app/state';
  import Breadcrumbs from '#lib/components/Breadcrumbs.svelte';
  import Footer from '#lib/components/Footer.svelte';
  import Header from '#lib/components/Header.svelte';
  import Seo from '#lib/components/Seo.svelte';
  import { site } from '#lib/site.ts';

  let { children } = $props();

  const meta = $derived(
    page.data.meta ?? {
      title: page.status === 404 ? 'Page not found' : 'Something broke',
      description: site.description,
      noindex: true
    }
  );

  // pages cross-fade where the browser can, same as a theme swap, but not when only the URL changes
  onNavigate((navigation) => {
    if ((navigation.type === 'goto' && navigation.shallow) || !document.startViewTransition) return;
    return new Promise((resolve) => {
      const fade = document.startViewTransition(async () => {
        resolve();
        await navigation.complete;
      });
      // a newer navigation can cut this short, no need to make a scene about it
      Promise.allSettled([fade.updateCallbackDone, fade.ready, fade.finished]);
    });
  });
</script>

<svelte:head>
  <link rel="preload" href={font} as="font" type="font/woff2" crossorigin="anonymous" />
  <link rel="alternate" type="application/rss+xml" title={site.name} href="/feed.xml" />
</svelte:head>

<Seo {meta} path={page.url.pathname} crumbs={page.data.crumbs} schema={page.data.schema} />

<a class="skip button" href="#main">Skip to content</a>
<Header />

<main id="main" tabindex="-1">
  {#if page.data.crumbs}
    <Breadcrumbs crumbs={page.data.crumbs} />
  {/if}
  {@render children()}
</main>

<Footer />

<style>
  .skip {
    position: fixed;
    top: var(--space-xs);
    left: var(--space-xs);
    z-index: 3;
    background: var(--on-accent);
    color: var(--accent);
    translate: 0 -200%;

    &:focus-visible {
      translate: none;
    }
  }

  main {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    align-content: start;
    gap: var(--section-gap);
    flex-grow: 1;
    width: 100%;
    max-width: var(--page);
    margin-inline: auto;
    padding: var(--space-l) var(--gutter) 0;

    &:focus {
      outline: none;
    }
  }
</style>
