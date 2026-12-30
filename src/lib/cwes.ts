import type { KindKey } from './kinds.ts';

export type Cwe = { name: string; kind: KindKey; about: string };

/** Names as MITRE gives them, kept to the ones our reports use */
export const cwes: Record<string, Cwe> = {
  'CWE-20': {
    name: 'Improper Input Validation',
    kind: 'bug',
    about:
      "Input gets used without checking it's the shape it should be, so odd values reach code that never expected them."
  },
  'CWE-22': {
    name: "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    kind: 'path-traversal',
    about:
      'A file path built from input can climb out of the folder it was meant for with a few ../.'
  },
  'CWE-23': {
    name: 'Relative Path Traversal',
    kind: 'path-traversal',
    about:
      "A relative path from input, ../ and all, reaches files outside the folder it's meant to stay in."
  },
  'CWE-59': {
    name: "Improper Link Resolution Before File Access ('Link Following')",
    kind: 'path-traversal',
    about:
      'A symlink gets followed without checking where it lands, so a file outside the allowed folder gets read or written.'
  },
  'CWE-73': {
    name: 'External Control of File Name or Path',
    kind: 'path-traversal',
    about: "Input decides which file gets opened or written, so it can pick one it shouldn't."
  },
  'CWE-77': {
    name: "Improper Neutralization of Special Elements used in a Command ('Command Injection')",
    kind: 'command-injection',
    about:
      'Input gets built into a command without escaping, so it can add instructions of its own.'
  },
  'CWE-78': {
    name: "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    kind: 'command-injection',
    about: 'Input ends up in a shell command, so it can tack on whatever commands it likes.'
  },
  'CWE-79': {
    name: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    kind: 'xss',
    about:
      "A page puts someone's input into its HTML without escaping it, so their script runs in other people's browsers."
  },
  'CWE-80': {
    name: 'Improper Neutralization of Script-Related HTML Tags in a Web Page (Basic XSS)',
    kind: 'xss',
    about: "Script tags in input reach the page as they are, so they run in the reader's browser."
  },
  'CWE-88': {
    name: "Improper Neutralization of Argument Delimiters in a Command ('Argument Injection')",
    kind: 'command-injection',
    about:
      "Input lands in a command's arguments without escaping their separators, so it can add arguments of its own."
  },
  'CWE-89': {
    name: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    kind: 'sql-injection',
    about: 'Input gets pasted into an SQL query, so it can change what the query does.'
  },
  'CWE-93': {
    name: "Improper Neutralization of CRLF Sequences ('CRLF Injection')",
    kind: 'bug',
    about:
      "A line break in input starts a new line where it shouldn't, so it can add headers or entries of its own."
  },
  'CWE-94': {
    name: "Improper Control of Generation of Code ('Code Injection')",
    kind: 'command-injection',
    about: 'Input becomes part of code that then runs, so it can run anything.'
  },
  'CWE-116': {
    name: 'Improper Encoding or Escaping of Output',
    kind: 'xss',
    about:
      'Output gets built without escaping what came in, so input can break out and be read as markup or code.'
  },
  'CWE-125': {
    name: 'Out-of-bounds Read',
    kind: 'info-leak',
    about: "Code reads past the end of a buffer, so whatever's in memory next to it comes back too."
  },
  'CWE-174': {
    name: 'Double Decoding of the Same Data',
    kind: 'decoding',
    about:
      'Input gets decoded twice, so a check that ran after the first pass never saw what finally gets used.'
  },
  'CWE-180': {
    name: 'Incorrect Behavior Order: Validate Before Canonicalize',
    kind: 'decoding',
    about:
      "Input gets checked before it's normalised, so something that looked harmless turns into something else afterwards."
  },
  'CWE-184': {
    name: 'Incomplete List of Disallowed Inputs',
    kind: 'filter-bypass',
    about:
      'A blocklist that forgets some of the bad inputs, so the ones it forgot get straight through.'
  },
  'CWE-190': {
    name: 'Integer Overflow or Wraparound',
    kind: 'crash',
    about:
      'A number grows past what its type can hold and wraps round, so a size or count comes out wrong.'
  },
  'CWE-200': {
    name: 'Exposure of Sensitive Information to an Unauthorized Actor',
    kind: 'info-leak',
    about: 'Private data gets shown to someone who was never meant to see it.'
  },
  'CWE-248': {
    name: 'Uncaught Exception',
    kind: 'crash',
    about: 'An error nothing catches takes the whole process down.'
  },
  'CWE-250': {
    name: 'Execution with Unnecessary Privileges',
    kind: 'access-control',
    about: 'Code runs with more rights than it needs, so a bug in it can do far more damage.'
  },
  'CWE-269': {
    name: 'Improper Privilege Management',
    kind: 'access-control',
    about:
      'Rights get handed out or kept wrongly, so a user ends up with more than they should have.'
  },
  'CWE-284': {
    name: 'Improper Access Control',
    kind: 'access-control',
    about: 'The checks on who can do what are missing or wrong.'
  },
  'CWE-287': {
    name: 'Improper Authentication',
    kind: 'auth-bypass',
    about: "The app doesn't properly prove who someone is, so they can pass as someone else."
  },
  'CWE-290': {
    name: 'Authentication Bypass by Spoofing',
    kind: 'auth-bypass',
    about:
      'Something the attacker can fake, like a header or an email address, gets taken as proof of who they are.'
  },
  'CWE-295': {
    name: 'Improper Certificate Validation',
    kind: 'tls',
    about:
      'A certificate gets trusted without the checks it needs, so a man in the middle can pass as the real server.'
  },
  'CWE-299': {
    name: 'Improper Check for Certificate Revocation',
    kind: 'signature',
    about:
      "A revoked key or certificate still gets trusted, because the revocation isn't checked properly."
  },
  'CWE-306': {
    name: 'Missing Authentication for Critical Functionality',
    kind: 'auth-bypass',
    about: 'Something important works without any login at all.'
  },
  'CWE-307': {
    name: 'Improper Restriction of Excessive Authentication Attempts',
    kind: 'auth-bypass',
    about: 'Nothing stops someone guessing passwords or codes over and over until one works.'
  },
  'CWE-308': {
    name: 'Use of Single-factor Authentication',
    kind: 'auth-bypass',
    about: 'A password alone gets you in, even where a second factor should be needed.'
  },
  'CWE-311': {
    name: 'Missing Encryption of Sensitive Data',
    kind: 'info-leak',
    about:
      'Sensitive data is stored or sent without encryption, so anyone who gets to it can read it.'
  },
  'CWE-319': {
    name: 'Cleartext Transmission of Sensitive Information',
    kind: 'info-leak',
    about:
      'Secrets go over the network unencrypted, so anyone watching the connection can read them.'
  },
  'CWE-345': {
    name: 'Insufficient Verification of Data Authenticity',
    kind: 'signature',
    about: 'Data gets trusted without checking it really came from where it says.'
  },
  'CWE-346': {
    name: 'Origin Validation Error',
    kind: 'csrf',
    about:
      "The app doesn't check where a request came from, so another site or client can send one as you."
  },
  'CWE-347': {
    name: 'Improper Verification of Cryptographic Signature',
    kind: 'signature',
    about:
      'A signature gets accepted without being checked properly, so forged data passes as genuine.'
  },
  'CWE-349': {
    name: 'Acceptance of Extraneous Untrusted Data With Trusted Data',
    kind: 'auth-bypass',
    about: 'Unchecked data that arrives alongside checked data gets trusted just the same.'
  },
  'CWE-352': {
    name: 'Cross-Site Request Forgery (CSRF)',
    kind: 'csrf',
    about:
      'Another site can make your browser send a request you never meant to, with your login attached.'
  },
  'CWE-357': {
    name: 'Insufficient UI Warning of Dangerous Operations',
    kind: 'bug',
    about: 'Something risky happens without a warning first, so you never get the chance to say no.'
  },
  'CWE-384': {
    name: 'Session Fixation',
    kind: 'auth-bypass',
    about: 'An attacker picks your session id before you log in, then uses it once you have.'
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
  'CWE-409': {
    name: 'Improper Handling of Highly Compressed Data (Data Amplification)',
    kind: 'exhaustion',
    about: 'A small compressed input expands into something huge, eating the memory or disk.'
  },
  'CWE-451': {
    name: 'User Interface (UI) Misrepresentation of Critical Information',
    kind: 'bug',
    about:
      "The screen shows something different from what's really happening, so you make a choice you wouldn't have."
  },
  'CWE-476': {
    name: 'NULL Pointer Dereference',
    kind: 'crash',
    about:
      "The code uses a pointer without checking it's there, so a missing value crashes the program."
  },
  'CWE-488': {
    name: 'Exposure of Data Element to Wrong Session',
    kind: 'info-leak',
    about: "Data meant for one session or user turns up in someone else's."
  },
  'CWE-502': {
    name: 'Deserialization of Untrusted Data',
    kind: 'deserialization',
    about: 'Data from outside gets turned back into objects, and the objects get to run code.'
  },
  'CWE-521': {
    name: 'Weak Password Requirements',
    kind: 'auth-bypass',
    about: 'Passwords that are easy to guess get accepted.'
  },
  'CWE-522': {
    name: 'Insufficiently Protected Credentials',
    kind: 'info-leak',
    about: 'Passwords or tokens get sent or stored in a way that lets someone else pick them up.'
  },
  'CWE-524': {
    name: 'Use of Cache Containing Sensitive Information',
    kind: 'info-leak',
    about: 'Private data sits in a cache that other users can read from.'
  },
  'CWE-532': {
    name: 'Insertion of Sensitive Information into Log File',
    kind: 'info-leak',
    about: 'Secrets get written to logs, where more people can read them than should.'
  },
  'CWE-564': {
    name: 'Use of Hibernate with HQL/SQL Query String Containing External Input',
    kind: 'sql-injection',
    about: 'Input gets pasted into a Hibernate query, so it can rewrite the query.'
  },
  'CWE-601': {
    name: "URL Redirection to Untrusted Site ('Open Redirect')",
    kind: 'open-redirect',
    about: 'A link to a site you trust sends you straight on to wherever the attacker picked.'
  },
  'CWE-611': {
    name: 'Improper Restriction of XML External Entity Reference',
    kind: 'info-leak',
    about:
      'An XML parser follows external entities, so a document can pull in local files or internal URLs.'
  },
  'CWE-617': {
    name: 'Reachable Assertion',
    kind: 'crash',
    about: 'Input can trip an assertion, which stops the program dead.'
  },
  'CWE-639': {
    name: 'Authorization Bypass Through User-Controlled Key',
    kind: 'access-control',
    about:
      "Change an id in a request and you get someone else's data, because nothing checks it's yours."
  },
  'CWE-640': {
    name: 'Weak Password Recovery Mechanism for Forgotten Password',
    kind: 'auth-bypass',
    about: "The forgotten-password flow can be used to get into someone else's account."
  },
  'CWE-674': {
    name: 'Uncontrolled Recursion',
    kind: 'recursion',
    about:
      'Recursion with no depth limit, so deeply nested input runs out the stack and crashes the process.'
  },
  'CWE-693': {
    name: 'Protection Mechanism Failure',
    kind: 'filter-bypass',
    about:
      "A safeguard that's meant to stop an attack is missing, switched off or easy to get round."
  },
  'CWE-757': {
    name: "Selection of Less-Secure Algorithm During Negotiation ('Algorithm Downgrade')",
    kind: 'tls',
    about:
      'The two ends settle on a weaker option than both support, so an attacker in the middle can push them down to one they can break.'
  },
  'CWE-770': {
    name: 'Allocation of Resources Without Limits or Throttling',
    kind: 'exhaustion',
    about:
      'Nothing caps how much one request can make the server set aside, so a few can take it all.'
  },
  'CWE-776': {
    name: "Improper Restriction of Recursive Entity References in DTDs ('XML Entity Expansion')",
    kind: 'exhaustion',
    about: 'XML entities that expand into each other blow a small document up into gigabytes.'
  },
  'CWE-789': {
    name: 'Memory Allocation with Excessive Size Value',
    kind: 'exhaustion',
    about:
      'A size read from the input decides how much memory to grab, so one big number takes the lot.'
  },
  'CWE-829': {
    name: 'Inclusion of Functionality from Untrusted Control Sphere',
    kind: 'command-injection',
    about: 'Code or config from somewhere untrusted gets loaded and run.'
  },
  'CWE-834': {
    name: 'Excessive Iteration',
    kind: 'exhaustion',
    about: 'A loop runs as many times as the input says, so a crafted input keeps it busy for ages.'
  },
  'CWE-835': {
    name: "Loop with Unreachable Exit Condition ('Infinite Loop')",
    kind: 'exhaustion',
    about: 'A loop that never finishes on certain input, so the process hangs.'
  },
  'CWE-843': {
    name: "Access of Resource Using Incompatible Type ('Type Confusion')",
    kind: 'bug',
    about:
      'A value of one type gets treated as another, so a check meant for one slips past the other.'
  },
  'CWE-862': {
    name: 'Missing Authorization',
    kind: 'access-control',
    about: "The app checks you're logged in but never checks you're allowed to do the thing."
  },
  'CWE-863': {
    name: 'Incorrect Authorization',
    kind: 'access-control',
    about:
      'There is a permission check, but it checks the wrong thing, so the wrong people get through.'
  },
  'CWE-908': {
    name: 'Use of Uninitialized Resource',
    kind: 'info-leak',
    about:
      'Memory gets used before anything was written to it, so leftovers from earlier work leak out.'
  },
  'CWE-915': {
    name: 'Improperly Controlled Modification of Dynamically-Determined Object Attributes',
    kind: 'access-control',
    about: 'A request can set fields it was never meant to, like an owner id or a role.'
  },
  'CWE-918': {
    name: 'Server-Side Request Forgery (SSRF)',
    kind: 'ssrf',
    about:
      'The server can be made to send requests wherever the attacker likes, including internal services only it can reach.'
  },
  'CWE-939': {
    name: 'Improper Authorization in Handler for Custom URL Scheme',
    kind: 'access-control',
    about: "A link using the app's own URL scheme can make it act without checking who sent it."
  },
  'CWE-943': {
    name: 'Improper Neutralization of Special Elements in Data Query Logic',
    kind: 'sql-injection',
    about:
      'Input gets built into a database query without escaping, so it can change what the query asks for.'
  },
  'CWE-1236': {
    name: 'Improper Neutralization of Formula Elements in a CSV File',
    kind: 'command-injection',
    about: 'A cell starting with = gets written as it is, so the spreadsheet runs it as a formula.'
  },
  'CWE-1321': {
    name: "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')",
    kind: 'prototype-pollution',
    about:
      'Input can set properties on Object.prototype, which then turn up on every object in the program.'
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
