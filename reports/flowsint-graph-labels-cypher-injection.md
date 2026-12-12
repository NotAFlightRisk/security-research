---
title: Cypher injection through node types and relationship labels
summary: Any account on a Flowsint instance can run its own Cypher through a node type or relationship label, and read, change or delete every other user's investigations.
ghsa: GHSA-g3v4-v8v4-7qx2
repo: flowsint/flowsint
severity: high
cvss: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H
score: 8.8
cwes: [CWE-943]
ecosystem: self-hosted
packages:
  - { name: flowsint, affected: '<= 1.2.13', patched: 1.2.14 }
fixes:
  - https://github.com/flowsint/flowsint/commit/a9ef18c1e2ba8f9fef4decc718791c8b42b9c459
credits:
  - { login: LimeFox0013, role: reporter }
  - { login: NotAFlightRisk, role: reporter }
  - { login: fizzbeom, role: reporter }
  - { login: yetingli, role: reporter }
  - { login: dextmorgn, role: remediation_developer }
  - { login: dextmorgn, role: coordinator }
timeline:
  - { date: 2026-11-06, event: reported }
  - { date: 2026-12-05, event: triaged }
  - { date: 2026-12-05, event: patched }
  - { date: 2026-12-05, event: released, note: 1.2.14 }
  - { date: 2026-12-05, event: published }
links:
  - { label: 1.2.14 release notes, url: 'https://github.com/flowsint/flowsint/releases/tag/v1.2.14' }
---

## Impact

An authenticated user can run arbitrary Cypher queries against the Neo4j database of a Flowsint instance. The node type and the relationship label that the API receives were inserted into the text of Cypher queries. Quoting with backticks, where present, did not stop a value from closing the identifier. Several code paths were affected: node creation, relationship creation (by sketch and by element ID), relationship editing, imports and node merging.

Neo4j holds the graphs of every user of the instance, so on a shared instance an attacker can read, change or delete other users' investigations. On a single-user instance, the impact is limited to that user's own data.

This is an incomplete fix of GHSA-h5m2-c2c5-968p (CVE-2026-42156), which covered one node-creation path.

## The relationship label path

An authenticated user can run arbitrary Cypher against Neo4j through the label of a sketch relationship. The `label` sent to `POST /api/sketches/{sketch_id}/relations/add` and the `data.label` sent to `PUT /api/sketches/{sketch_id}/relationships/edit` are interpolated directly into a back-tick-quoted relationship type in the query, with no escaping or allow-list, so a label containing a back-tick closes the identifier early and the rest of the label runs as Cypher.

Injected Cypher runs outside the per-`sketch_id` filter that isolates one investigation from another, so an ordinary user can read, change or delete the nodes and relationships of every sketch across all investigations. The shipped docker-compose loads APOC with file import and export enabled, so the same injection reaches `apoc.load.json` / `apoc.export.*` and outbound `LOAD CSV`, which gives file read and write on the Neo4j host and server-side requests to arbitrary URLs. This is the same class as GHSA-h5m2-c2c5-968p (node type on node creation); the relationship-label path is a separate sink the earlier fix did not cover.

## Proof of concept

As any registered user, create an investigation and a sketch, add two nodes, and note the element IDs returned for them. Then add an edge between those two nodes with a crafted label:

```
POST /api/sketches/<sketch_id>/relations/add
{"source": "<node-a-id>", "target": "<node-b-id>", "type": "one-way",
 "label": "RELATED_TO` {sketch_id: $sketch_id}]->(b) SET r.leak = apoc.cypher.runFirstColumnSingle('MATCH (v) RETURN v.secret LIMIT 1', {}) //"}
```

`create_relationship_by_element_id` builds its query as ``MERGE (a)-[r:`<label>` {sketch_id: $sketch_id}]->(b)``, so the label above produces:

```
MERGE (a)-[r:`RELATED_TO` {sketch_id: $sketch_id}]->(b) SET r.leak = apoc.cypher.runFirstColumnSingle('MATCH (v) RETURN v.secret LIMIT 1', {}) //` {sketch_id: $sketch_id}]->(b)
SET r.deleted_at = null
RETURN properties(r) as rel
```

The injected `SET` runs and the response's relationship properties come back with `leak` set to a node value read with no sketch or investigation scoping. I confirmed it against neo4j:5 with the APOC plugin the project's docker-compose enables: the injected label read a `secret` property from a node in a different sketch and returned it in the API response.

## Patches

Fixed in 1.2.14. Node types and relationship labels are now passed to Neo4j as query parameters (dynamic labels), never as query text. Every name that worked before still works, including names with spaces, dots or apostrophes.

Flowsint 1.2.14 requires Neo4j 5.26 or later. The bundled compose files pin `neo4j:5.26`. If you run your own Neo4j server, upgrade it first: Flowsint refuses to start against an older server, with a message that says so.

Upgrade with the command you used to install: `make prod`, or `docker compose -f docker-compose.prod.yml pull && docker compose -f docker-compose.prod.yml up -d`. Back up the Neo4j volume first: if your local `neo4j:5` image predates 5.26, Neo4j upgrades the store format on first start, and the old image cannot read it afterwards.

## Workarounds

None. Until you upgrade, do not give accounts to users you do not trust.

## Check whether your instance was affected

These read-only queries look for traces that the graph vulnerabilities can leave. Run them after you upgrade.

Open a Cypher shell. With the bundled compose files, the container is `flowsint-neo4j-prod` (production) or `flowsint-neo4j-dev` (development):

```bash
docker exec -it flowsint-neo4j-prod cypher-shell -u "$NEO4J_USERNAME" -p "$NEO4J_PASSWORD"
```

**1. Relationships that cross sketches.** A relationship belongs to the same sketch as both of its endpoints. Any row means that data was linked or moved across sketches.

```cypher
MATCH (a)-[r]->(b)
WHERE a.sketch_id <> b.sketch_id
   OR r.sketch_id IS NOT NULL AND r.sketch_id <> a.sketch_id
RETURN type(r) AS relationship, r.sketch_id AS rel_sketch,
       a.sketch_id AS from_sketch, b.sketch_id AS to_sketch,
       elementId(r) AS rel_id
LIMIT 100;
```

**2. Nodes without a sketch.** Flowsint always stores a `sketch_id` on its nodes. Any row is a node that Flowsint did not create.

```cypher
MATCH (n) WHERE n.sketch_id IS NULL
RETURN labels(n) AS labels, elementId(n) AS node_id, properties(n) AS props
LIMIT 100;
```

**3. Unexpected labels and relationship types.** Review the list. An injection payload typically leaves names that contain characters such as `` ` ``, `{`, `}`, `(`, `)`, `;` or line breaks, or names that you never created.

```cypher
MATCH (n) UNWIND labels(n) AS name
RETURN 'label' AS kind, name, count(*) AS count
UNION ALL
MATCH ()-[r]->()
RETURN 'relationship' AS kind, type(r) AS name, count(*) AS count
ORDER BY kind, name;
```

**4. Sketch IDs that do not exist in PostgreSQL.** List the sketch IDs that the graph uses:

```cypher
MATCH (n) WHERE n.sketch_id IS NOT NULL
RETURN DISTINCT n.sketch_id AS sketch_id ORDER BY sketch_id;
```

Compare them with the sketches that exist:

```bash
docker exec flowsint-postgres-prod psql -U flowsint -d flowsint -At -c "SELECT id FROM sketches ORDER BY id"
```

A graph `sketch_id` without a matching sketch is either data left behind by a deleted sketch or data written outside Flowsint. Inspect it before you delete anything.

**Limits.** These queries find structural traces only. An injected query can also read data, or change or delete properties, without leaving a trace in the graph. If you find a hit, or if untrusted users could reach your instance before the upgrade, restore a backup that predates the exposure and rotate the credentials that Flowsint stores: the API keys in the vault, `AUTH_SECRET`, `MASTER_VAULT_KEY_V1`, and the Neo4j and PostgreSQL passwords.

## Credits

Reported independently by @dajiaohuang (first report), @LimeFox0013, @NotAFlightRisk, @fizzbeom, and Yeting Li (@yetingli), Institute of Information Engineering, Chinese Academy of Sciences.
