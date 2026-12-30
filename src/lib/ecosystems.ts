export type Ecosystem = { name: string; about: string; page?: (pkg: string) => string };

export const ecosystems = {
  npm: {
    name: 'npm',
    about: 'JavaScript and TypeScript packages from the npm registry.',
    page: (pkg) => `https://www.npmjs.com/package/${pkg}`
  },
  'crates-io': {
    name: 'crates.io',
    about: 'Rust crates.',
    page: (pkg) => `https://crates.io/crates/${pkg}`
  },
  pypi: {
    name: 'PyPI',
    about: 'Python packages from the Python Package Index.',
    page: (pkg) => `https://pypi.org/project/${pkg}/`
  },
  go: {
    name: 'Go',
    about: 'Go modules.',
    page: (pkg) => `https://pkg.go.dev/${pkg}`
  },
  packagist: {
    name: 'Packagist',
    about: 'PHP packages installed with Composer.',
    page: (pkg) => `https://packagist.org/packages/${pkg}`
  },
  maven: {
    name: 'Maven',
    about: 'Java and Kotlin libraries from Maven Central.',
    page: (pkg) => `https://central.sonatype.com/artifact/${pkg.replace(':', '/')}`
  },
  nuget: {
    name: 'NuGet',
    about: '.NET packages.',
    page: (pkg) => `https://www.nuget.org/packages/${pkg}`
  },
  rubygems: {
    name: 'RubyGems',
    about: 'Ruby gems.',
    page: (pkg) => `https://rubygems.org/gems/${pkg}`
  },
  hex: {
    name: 'Hex',
    about: 'Elixir and Erlang packages.',
    page: (pkg) => `https://hex.pm/packages/${pkg}`
  },
  pub: {
    name: 'pub.dev',
    about: 'Dart and Flutter packages.',
    page: (pkg) => `https://pub.dev/packages/${pkg}`
  },
  'github-actions': {
    name: 'GitHub Actions',
    about: 'Actions that other repos run in their workflows.',
    page: (pkg) => `https://github.com/${pkg}`
  },
  cpp: {
    name: 'C++',
    about: 'C and C++ libraries, usually built from source rather than installed from a registry.'
  },
  android: {
    name: 'Android',
    about: 'Android apps, installed from an app store rather than a package registry.'
  },
  apps: {
    name: 'Apps',
    about:
      'Phone and desktop apps, installed from an app store or a download rather than a registry.'
  },
  'self-hosted': {
    name: 'Self-hosted',
    about: 'Apps people run on their own servers, usually from a Docker image or a release.'
  }
} satisfies Record<string, Ecosystem>;

export type EcosystemKey = keyof typeof ecosystems;

export const isEcosystem = (key: string): key is EcosystemKey => key in ecosystems;
