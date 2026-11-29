type Definition = { name: string; values: Record<string, string>; worst: string };

const impact = (name: string): Definition => ({
  name,
  values: { N: 'None', L: 'Low', H: 'High' },
  worst: 'H'
});

const metrics: Record<string, Definition> = {
  AV: {
    name: 'Attack vector',
    values: { N: 'Network', A: 'Adjacent', L: 'Local', P: 'Physical' },
    worst: 'N'
  },
  AC: { name: 'Attack complexity', values: { L: 'Low', H: 'High' }, worst: 'L' },
  AT: { name: 'Attack requirements', values: { N: 'None', P: 'Present' }, worst: 'N' },
  PR: { name: 'Privileges required', values: { N: 'None', L: 'Low', H: 'High' }, worst: 'N' },
  UI: {
    name: 'User interaction',
    values: { N: 'None', R: 'Required', P: 'Passive', A: 'Active' },
    worst: 'N'
  },
  S: { name: 'Scope', values: { U: 'Unchanged', C: 'Changed' }, worst: 'C' },
  C: impact('Confidentiality'),
  I: impact('Integrity'),
  A: impact('Availability'),
  VC: impact('Confidentiality'),
  VI: impact('Integrity'),
  VA: impact('Availability'),
  SC: impact('Knock-on confidentiality'),
  SI: impact('Knock-on integrity'),
  SA: impact('Knock-on availability')
};

export type Metric = { name: string; value: string; worst: boolean };

/** A CVSS vector's base metrics in words, flagging the ones that favour the attacker */
export function decode(vector: string) {
  const [prefix, ...parts] = vector.split('/');
  const decoded: Metric[] = [];
  for (const part of parts) {
    const [key, code] = part.split(':');
    const metric = metrics[key];
    if (metric?.values[code]) {
      decoded.push({ name: metric.name, value: metric.values[code], worst: code === metric.worst });
    }
  }
  return { version: prefix.replace('CVSS:', ''), metrics: decoded };
}
