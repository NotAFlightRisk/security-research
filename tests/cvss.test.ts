import { describe, expect, it } from 'vitest';
import { decode } from '#lib/cvss.ts';

describe('decode', () => {
  it('reads a 3.1 vector and flags what favours the attacker', () => {
    const { version, metrics } = decode('CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:L');
    expect(version).toBe('3.1');
    expect(metrics.filter(({ worst }) => worst).map(({ name }) => name)).toEqual([
      'Attack vector',
      'Privileges required',
      'Confidentiality'
    ]);
  });

  it('reads 4.0 metrics and skips the ones it does not know', () => {
    const { metrics } = decode('CVSS:4.0/AV:L/AT:P/VC:H/XX:Y/E:A');
    expect(metrics.map(({ name, value }) => `${name}: ${value}`)).toEqual([
      'Attack vector: Local',
      'Attack requirements: Present',
      'Confidentiality: High'
    ]);
  });
});
