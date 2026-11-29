import type { KindKey } from './kinds.ts';

export type Cwe = { name: string; kind: KindKey; about: string };

/** Names as MITRE gives them, kept to the ones our reports use */
export const cwes: Record<string, Cwe> = {
  'CWE-79': {
    name: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    kind: 'xss',
    about:
      "A page puts someone's input into its HTML without escaping it, so their script runs in other people's browsers."
  },
  'CWE-174': {
    name: 'Double Decoding of the Same Data',
    kind: 'decoding',
    about:
      'Input gets decoded twice, so a check that ran after the first pass never saw what finally gets used.'
  },
  'CWE-184': {
    name: 'Incomplete List of Disallowed Inputs',
    kind: 'filter-bypass',
    about:
      'A blocklist that forgets some of the bad inputs, so the ones it forgot get straight through.'
  },
  'CWE-295': {
    name: 'Improper Certificate Validation',
    kind: 'tls',
    about:
      'A certificate gets trusted without the checks it needs, so a man in the middle can pass as the real server.'
  },
  'CWE-400': {
    name: 'Uncontrolled Resource Consumption',
    kind: 'exhaustion',
    about:
      'Nothing limits how much CPU, memory or time one input can use, so a single request can starve everything else.'
  },
  'CWE-407': {
    name: 'Inefficient Algorithmic Complexity',
    kind: 'complexity',
    about:
      'An algorithm that slows down much faster than its input grows, often quadratically, so a modest input takes ages.'
  },
  'CWE-674': {
    name: 'Uncontrolled Recursion',
    kind: 'recursion',
    about:
      'Recursion with no depth limit, so deeply nested input runs out the stack and crashes the process.'
  },
  'CWE-918': {
    name: 'Server-Side Request Forgery (SSRF)',
    kind: 'ssrf',
    about:
      'The server can be made to send requests wherever the attacker likes, including internal services only it can reach.'
  },
  'CWE-1333': {
    name: 'Inefficient Regular Expression Complexity',
    kind: 'redos',
    about:
      'A regular expression that backtracks so much on certain input that matching it takes seconds, or hours.'
  }
};

export const cweNumber = (id: string) => id.replace('CWE-', '');

export const mitre = (id: string) => `https://cwe.mitre.org/data/definitions/${cweNumber(id)}.html`;
