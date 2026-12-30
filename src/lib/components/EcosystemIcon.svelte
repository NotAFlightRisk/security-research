<script lang="ts">
  import { ecosystems, type EcosystemKey } from '#lib/ecosystems.ts';
  import Android from '~icons/ecosystems/android';
  import Maven from '~icons/ecosystems/apachemaven';
  import Cplusplus from '~icons/ecosystems/cplusplus';
  import Dart from '~icons/ecosystems/dart';
  import Elixir from '~icons/ecosystems/elixir';
  import GithubActions from '~icons/ecosystems/githubactions';
  import Go from '~icons/ecosystems/go';
  import Npm from '~icons/ecosystems/npm';
  import Nuget from '~icons/ecosystems/nuget';
  import Packagist from '~icons/ecosystems/packagist';
  import Pypi from '~icons/ecosystems/pypi';
  import Rubygems from '~icons/ecosystems/rubygems';
  import Rust from '~icons/ecosystems/rust';
  import Devices from '~icons/tabler/devices';
  import Server from '~icons/tabler/server';

  // brand marks are from Simple Icons, and the ones that aren't brands use tabler
  const icons = {
    npm: Npm,
    'crates-io': Rust,
    pypi: Pypi,
    go: Go,
    packagist: Packagist,
    maven: Maven,
    nuget: Nuget,
    rubygems: Rubygems,
    hex: Elixir,
    pub: Dart,
    'github-actions': GithubActions,
    cpp: Cplusplus,
    android: Android,
    apps: Devices,
    'self-hosted': Server
  } satisfies Record<EcosystemKey, typeof Npm>;

  let { ecosystem, tile = false }: { ecosystem: EcosystemKey; tile?: boolean } = $props();
  const Icon = $derived(icons[ecosystem]);
</script>

<span class={['icon', { tile }]} title={ecosystems[ecosystem].name}>
  <Icon aria-hidden="true" />
</span>
