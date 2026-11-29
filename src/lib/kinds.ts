export type Kind = {
  name: string;
  short: string;
  about: string;
  /** Line art on a 24 unit grid, drawn with a 2 unit round stroke */
  icon: string[];
};

const circle = (cx: number, cy: number, r: number) =>
  `M${cx - r} ${cy}a${r} ${r} 0 1 0 ${r * 2} 0a${r} ${r} 0 1 0 ${-r * 2} 0`;

export const kinds = {
  xss: {
    name: 'Cross-site scripting',
    short: 'XSS',
    about: "Someone else's script ends up running on your page, as you.",
    icon: [
      'M3 7a3 3 0 0 1 3-3h12a3 3 0 0 1 3 3v10a3 3 0 0 1-3 3H6a3 3 0 0 1-3-3z',
      'M3 8.5h18',
      'M9 12l-2 2.25 2 2.25',
      'M15 12l2 2.25-2 2.25',
      'M13 11.5l-2 5.5'
    ]
  },
  ssrf: {
    name: 'Server-side request forgery',
    short: 'SSRF',
    about: 'The server can be talked into fetching addresses it should never touch.',
    icon: [
      'M3 5a1 1 0 0 1 1-1h8a1 1 0 0 1 1 1v3a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z',
      'M3 16a1 1 0 0 1 1-1h8a1 1 0 0 1 1 1v3a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z',
      'M6.5 6.5h.01',
      'M6.5 17.5h.01',
      'M13 6.5h3a4 4 0 0 1 4 4v2.5a4.5 4.5 0 0 1-4.5 4.5H15',
      'M17.25 15.25 15 17.5l2.25 2.25'
    ]
  },
  redos: {
    name: 'Regular expression denial of service',
    short: 'ReDoS',
    about: 'A regex that backtracks so badly on the wrong input that it never seems to finish.',
    icon: [
      'M7 4a12 12 0 0 0 0 16',
      'M13 4a12 12 0 0 1 0 16',
      'M10 9.5v5',
      'M7.5 12h5',
      'M19 3.5v5',
      'M16.5 6h5'
    ]
  },
  complexity: {
    name: 'Quadratic time',
    short: 'Quadratic',
    about: 'Work that grows with the square of the input, so a bigger input takes far longer.',
    icon: ['M4 3v17h17', 'M7.5 17c5 0 8.5-3 10.5-12', 'M15.5 7.5 18 5l2 3']
  },
  exhaustion: {
    name: 'Resource exhaustion',
    short: 'Exhaustion',
    about: 'Nothing limits the memory or CPU one request can take, so one can starve the rest.',
    icon: [
      'M4.2 17.5a8.5 8.5 0 1 1 15.6 0',
      'M12 15l5-4',
      circle(12, 15, 1.5),
      'M12 6.5v1.5',
      'M6 9l1 1',
      'M3.5 21h17'
    ]
  },
  recursion: {
    name: 'Uncontrolled recursion',
    short: 'Recursion',
    about: 'Deeply nested input runs the stack out, and the whole process falls over.',
    icon: [
      'M12 12a1.5 1.5 0 0 1 3 0a3 3 0 0 1-6 0a4.5 4.5 0 0 1 9 0a6 6 0 0 1-12 0a7.5 7.5 0 0 1 15 0'
    ]
  },
  crash: {
    name: 'Crash',
    short: 'Crash',
    about: 'One bad message throws an error nothing catches, and the service goes down.',
    icon: [
      'M12 3l1.9 4.1 4.4-1.6-1.6 4.4L21 12l-4.3 2.1 1.6 4.4-4.4-1.6L12 21l-1.9-4.1-4.4 1.6 1.6-4.4L3 12l4.3-2.1-1.6-4.4 4.4 1.6z'
    ]
  },
  tls: {
    name: 'Certificate validation',
    short: 'TLS trust',
    about:
      "A certificate gets trusted when it shouldn't, so someone in the middle can pass as the real server.",
    icon: [
      'M13 19H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v4.5',
      'M7 8.5h10',
      'M7 12.5h4',
      circle(18, 15.5, 3),
      'M16.25 18 15.5 22l2.5-1.25L20.5 22l-.75-4'
    ]
  },
  decoding: {
    name: 'Parser confusion',
    short: 'Parsing',
    about:
      'Two bits of code read the same input differently, and the check only runs on one of them.',
    icon: ['M12 21v-6', 'M12 15 6.5 5.5', 'M12 15l5.5-9.5', 'M6 10V5h5', 'M13 5h5v5']
  },
  'filter-bypass': {
    name: 'Filter bypass',
    short: 'Bypass',
    about: 'A blocklist that misses a few of the bad inputs, so those sail straight past it.',
    icon: ['M3 4h12l-4.5 6v7.5l-3 1.5v-9z', 'M19.5 3.5v15', 'M16.75 16 19.5 18.75 22.25 16']
  },
  'access-control': {
    name: 'Broken access control',
    short: 'Access',
    about: "Change an id in a request and you can read or change something that isn't yours.",
    icon: [
      'M3 7a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
      circle(9, 10.5, 2),
      'M6 16a3 3 0 0 1 6 0',
      'M15 10h3',
      'M15 14h3'
    ]
  },
  'auth-bypass': {
    name: 'Authentication bypass',
    short: 'Auth',
    about: 'Something that should need a login works fine without one.',
    icon: [
      'M5 13a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v6a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2z',
      'M8 11V7a4 4 0 0 1 7.75-1.4',
      'M12 15v2'
    ]
  },
  'path-traversal': {
    name: 'Path traversal',
    short: 'Traversal',
    about: 'A file path with a few ../ in it reaches files outside the folder it was meant for.',
    icon: [
      'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
      'M7 15h.01',
      'M10 15h.01',
      'M13 15.5l3-5'
    ]
  },
  'sql-injection': {
    name: 'SQL injection',
    short: 'SQLi',
    about: 'Input gets pasted into a database query, so it can rewrite the query.',
    icon: [
      'M3 6c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5-2.7-2.5-6-2.5S3 4.6 3 6',
      'M3 6v12c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5V6',
      'M3 12c0 1.4 2.7 2.5 6 2.5s6-1.1 6-2.5',
      'M22 12h-4.5',
      'M19.5 10l-2 2 2 2'
    ]
  },
  'command-injection': {
    name: 'Command injection',
    short: 'Command',
    about: 'Input ends up in a shell command or code, so it runs whatever it likes.',
    icon: ['M4 6l6 6-6 6', 'M13 18h7']
  },
  'info-leak': {
    name: 'Information leak',
    short: 'Leak',
    about: 'Something private shows up for people who were never meant to see it.',
    icon: ['M2.5 12S6 5 12 5s9.5 7 9.5 7S18 19 12 19 2.5 12 2.5 12z', circle(12, 12, 3)]
  },
  signature: {
    name: 'Signature bypass',
    short: 'Signature',
    about:
      "Something unsigned, or signed by the wrong key, passes the check that's meant to stop it.",
    icon: ['M12 3 6.5 9.5 9 18h6l2.5-8.5z', 'M12 3v6.5', circle(12, 11, 1.5), 'M8.5 21h7']
  },
  deserialization: {
    name: 'Unsafe deserialisation',
    short: 'Deserialise',
    about: 'Data from outside gets turned back into live objects, and the objects do what it says.',
    icon: [
      'M8 4H7a2 2 0 0 0-2 2v4l-2 2 2 2v4a2 2 0 0 0 2 2h1',
      'M16 4h1a2 2 0 0 1 2 2v4l2 2-2 2v4a2 2 0 0 1-2 2h-1',
      'M13 7l-3 5h4l-3 5'
    ]
  },
  csrf: {
    name: 'Cross-site request forgery',
    short: 'CSRF',
    about: 'Another site gets your browser to send a request you never meant to, with your login.',
    icon: [
      'M3 4a1 1 0 0 1 1-1h7a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z',
      'M13 15a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v5a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1z',
      'M7.5 10v5.5a2 2 0 0 0 2 2h1.5',
      'M9.5 15.5 11.5 17.5 9.5 19.5'
    ]
  },
  'prototype-pollution': {
    name: 'Prototype pollution',
    short: 'Prototype',
    about:
      "Input reaches an object's prototype, so every object in the app quietly changes with it.",
    icon: [
      'M12 3c3.5 4.5 6 7.7 6 10.5a6 6 0 0 1-12 0C6 10.7 8.5 7.5 12 3z',
      'M9.5 14a2.5 2.5 0 0 0 2.5 2.5'
    ]
  },
  'open-redirect': {
    name: 'Open redirect',
    short: 'Redirect',
    about: 'A link on a site you trust sends you on to wherever the attacker likes.',
    icon: ['M12 3v18', 'M12 5h6l2 2.5-2 2.5h-6', 'M12 12.5H6L4 15l2 2.5h6', 'M9 21h6']
  },
  bug: {
    name: 'Other',
    short: 'Other',
    about: "A bug that doesn't fit any of the other types.",
    icon: [
      'M8 10a4 4 0 0 1 8 0v4a4 4 0 0 1-8 0z',
      'M9.5 6.5 8 4',
      'M14.5 6.5 16 4',
      'M12 10v8',
      'M3.5 12H8',
      'M16 12h4.5',
      'M4.5 7.5 8 9.5',
      'M19.5 7.5 16 9.5',
      'M4.5 17.5 8 15.5',
      'M19.5 17.5 16 15.5'
    ]
  }
} satisfies Record<string, Kind>;

export type KindKey = keyof typeof kinds;

export const isKind = (key: string): key is KindKey => key in kinds;

/** The icon as a standalone SVG, for places Svelte can't reach like the OG cards */
export const iconSvg = (key: KindKey, colour: string, size = 24) =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="${colour}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${kinds[
    key
  ].icon
    .map((d) => `<path d="${d}"/>`)
    .join('')}</svg>`;
