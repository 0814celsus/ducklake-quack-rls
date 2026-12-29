-- The whole policy. Lives in gate.db, next to the DuckLake catalog attached as "cat".
--
-- What a reader gets, per data file:   all rows allowed  -> link + key, the client reads the file itself
--                                      no row allowed    -> the file does not exist for this reader
--                                      some rows/columns -> "withheld": the server reads it and sends only what is allowed,
--                                                           disguised as one more table of inlined rows (DuckLake's own protocol)
-- Inlined rows live in the catalog and are filtered here in any case.
CREATE SCHEMA IF NOT EXISTS sec;

-- 1. grants ----------------------------------------------------------------------------------------------------------
-- Tables, views, macros and columns: a tag whose key is listed here hides what it is attached to (and, for a schema, what
-- is in it), unless key and value are granted. The value "public" is granted to everyone.
-- NEW OBJECTS ARE HIDDEN: every table, view and macro needs an "access" tag of its own. A tag on a schema never opens what
-- is in it, it only restricts further.
CREATE OR REPLACE TABLE sec.controlled_keys AS SELECT unnest(['access','pii']) AS key;
-- Rows: the column tag rows=<name> shows a row only if <name> is granted with the column's value. It works on a column of
-- a table. On a field inside a STRUCT or on a column of a view it cannot, so it hides the table or view.
CREATE OR REPLACE TABLE sec.grants(ptype VARCHAR, principal VARCHAR, tag_key VARCHAR, tag_value VARCHAR);
INSERT INTO sec.grants VALUES
 ('group','/ducklake-sales','access','sales'), ('group','/ducklake-finance','access','finance'), ('role','ducklake-pii','pii','restricted'),
 ('group','/ducklake-sales','region','EU'), ('group','/ducklake-finance','region','EU'), ('group','/ducklake-finance','region','US');
CREATE OR REPLACE VIEW sec.policy_keys AS SELECT key FROM sec.controlled_keys UNION ALL SELECT unnest(['rows','review']);

-- 2. the current user, from the token ----------------------------------------------------------------------------------
CREATE OR REPLACE VIEW sec.my_principals AS
 SELECT 'group' ptype, unnest(from_json(getvariable('claims')->'$.groups','["VARCHAR"]')) principal
 UNION ALL SELECT 'role', unnest(from_json(getvariable('claims')->'$.realm_access.roles','["VARCHAR"]'));
CREATE OR REPLACE VIEW sec.my_grants AS SELECT DISTINCT tag_key, tag_value FROM sec.grants JOIN sec.my_principals USING (ptype, principal)
 UNION SELECT key, 'public' FROM sec.controlled_keys;

-- 3. tags stick to names ------------------------------------------------------------------------------------------------
-- DuckLake ties a tag to an id, and CREATE OR REPLACE makes a new id without tags. So an object takes over the tags of what
-- had its name before, column by column, unless it has its own tag with that key. That also covers DROP + CREATE, a table
-- renamed into the place of another one (dbt), and schemas. If a protected column is gone (or was
-- renamed on the way), nobody can tell where its values went: the table is locked until someone sets review=done on it.
-- The other way round, the tags of a table hide rows and columns in what it replaced as well: old versions can still be read.
-- When a tag ended does not matter: DuckLake ends the tags of a dropped table. To take a tag away, delete its row.
CREATE OR REPLACE VIEW sec.facts AS WITH RECURSIVE -- one row, one list per result: everything here is computed once
 s AS MATERIALIZED (SELECT schema_id, parent_schema_id, lower(schema_name) n FROM cat.main.ducklake_schema QUALIFY row_number() OVER (PARTITION BY schema_id ORDER BY begin_snapshot DESC)=1),
 up AS (SELECT schema_id, parent_schema_id, [n] path, [schema_id] chain FROM s
  UNION ALL SELECT up.schema_id, s.parent_schema_id, list_prepend(s.n, up.path), list_append(up.chain, s.schema_id) FROM up JOIN s ON s.schema_id=up.parent_schema_id),
 names AS MATERIALIZED (SELECT o.*, path, coalesce(chain, []) chain FROM ( -- every name an object had, from snapshot b to e
   SELECT 'table' kind, table_id id, schema_id, lower(table_name) name, begin_snapshot b, end_snapshot e FROM cat.main.ducklake_table
   UNION ALL SELECT 'view', view_id, schema_id, lower(view_name), begin_snapshot, end_snapshot FROM cat.main.ducklake_view
   UNION ALL SELECT 'macro', macro_id, schema_id, lower(macro_name), begin_snapshot, end_snapshot FROM cat.main.ducklake_macro
   UNION ALL SELECT 'schema', schema_id, parent_schema_id, lower(schema_name), begin_snapshot, end_snapshot FROM cat.main.ducklake_schema) o
  LEFT JOIN (FROM up WHERE parent_schema_id IS NULL) USING (schema_id)),
 earlier AS MATERIALIZED ( -- what had one of my names before me, and until when
  SELECT n.id, o.id old_id, max(o.e) e FROM names n JOIN names o
   ON o.name=n.name AND o.path IS NOT DISTINCT FROM n.path AND if(o.kind='view','table',o.kind)=if(n.kind='view','table',n.kind) AND o.e<=n.b AND o.id<>n.id GROUP BY ALL),
 gone AS MATERIALIZED (SELECT * FROM earlier WHERE old_id NOT IN (SELECT id FROM names WHERE e IS NULL)), -- and does not live on under another name
 own_tags AS MATERIALIZED (SELECT DISTINCT object_id id, key, value FROM cat.main.ducklake_tag WHERE key IN (FROM sec.policy_keys)),
 object_tags AS MATERIALIZED (SELECT *, false taken_over, false later FROM own_tags WHERE key<>'review'
  UNION ALL SELECT DISTINCT e.old_id, t.key, t.value, false, true FROM gone e JOIN own_tags t ON t.id=e.id WHERE key<>'review'
  UNION ALL (SELECT e.id, t.key, t.value, true, false FROM earlier e JOIN own_tags t ON t.id=e.old_id WHERE key<>'review' AND NOT EXISTS (FROM own_tags o WHERE o.id=e.id AND o.key=t.key)
   QUALIFY rank() OVER (PARTITION BY e.id, t.key ORDER BY e.e DESC)=1)),
 -- columns by name, for the tables that have column tags or took the place of one
 raw_tags AS MATERIALIZED (SELECT DISTINCT table_id id, column_id, key, value FROM cat.main.ducklake_column_tag WHERE key IN (FROM sec.policy_keys)),
 c AS MATERIALIZED (SELECT table_id, column_id, parent_column, lower(column_name) n, end_snapshot e FROM cat.main.ducklake_column
  WHERE table_id IN (SELECT id FROM raw_tags) OR table_id IN (SELECT old_id FROM gone WHERE id IN (SELECT id FROM raw_tags)) OR table_id IN (SELECT id FROM earlier WHERE old_id IN (SELECT id FROM raw_tags) OR old_id IN (SELECT view_id FROM cat.main.ducklake_view_column_tag))
  QUALIFY row_number() OVER (PARTITION BY table_id, column_id ORDER BY begin_snapshot DESC)=1),
 cup AS (SELECT table_id, column_id, parent_column, [n] path, e FROM c
  UNION ALL SELECT cup.table_id, cup.column_id, c.parent_column, list_prepend(c.n, cup.path), cup.e FROM cup JOIN c ON c.table_id=cup.table_id AND c.column_id=cup.parent_column),
 columns AS MATERIALIZED (SELECT table_id id, column_id, path, e FROM cup WHERE parent_column IS NULL),
 own_column_tags AS MATERIALIZED (SELECT DISTINCT id, path, key, value FROM raw_tags JOIN columns USING (id, column_id)
  UNION SELECT view_id, [lower(column_name)], key, value FROM cat.main.ducklake_view_column_tag WHERE key IN (FROM sec.policy_keys)),
 column_tags AS MATERIALIZED (SELECT *, false taken_over FROM own_column_tags
  UNION ALL SELECT DISTINCT e.old_id, t.path, t.key, t.value, false FROM gone e JOIN own_column_tags t ON t.id=e.id
  UNION ALL (SELECT e.id, t.path, t.key, t.value, true FROM earlier e JOIN own_column_tags t ON t.id=e.old_id WHERE NOT EXISTS (FROM own_column_tags o WHERE o.id=e.id AND o.path=t.path AND o.key=t.key)
   QUALIFY rank() OVER (PARTITION BY e.id, t.path, t.key ORDER BY e.e DESC)=1)),
 reviewed AS MATERIALIZED (SELECT id, max(b) b FROM own_tags JOIN names USING (id) WHERE key='review' AND value='done' GROUP BY 1),
 lost AS ( -- a protected column that was there until the end of an earlier table
  SELECT p.id, p.e FROM earlier p JOIN own_column_tags t ON t.id=p.old_id AND t.value<>'public' WHERE p.id IN (SELECT table_id FROM cat.main.ducklake_table)
    AND NOT EXISTS (FROM columns c WHERE c.id=p.id AND c.path=t.path) -- is not in this one, and no table in between had it dropped with ALTER
    AND NOT EXISTS (FROM earlier m JOIN columns c ON c.id=m.old_id WHERE m.id=p.id AND m.e>=p.e AND c.path=t.path AND c.e<m.e)
  UNION ALL SELECT e.id, e.e FROM earlier e JOIN own_tags t ON t.id=e.old_id WHERE key='review' AND value<>'done'),
 locked AS (SELECT id FROM own_tags WHERE key='review' AND value<>'done' AND id NOT IN (SELECT id FROM reviewed)
  UNION SELECT id FROM lost l WHERE id NOT IN (SELECT id FROM reviewed) AND NOT EXISTS (FROM earlier e JOIN reviewed r ON r.id=e.old_id WHERE e.id=l.id AND r.b>=l.e)) -- nobody looked at it since
 SELECT (SELECT list(x) FROM (SELECT DISTINCT kind, id, path, chain, name, e FROM names) x) objects, (SELECT list(x) FROM object_tags x) object_tags, (SELECT list(x) FROM locked x) locked,
  (SELECT list(DISTINCT {'id': id}) FROM column_tags WHERE key='rows' AND value<>'public' AND (len(path)>1 OR id IN (SELECT view_id FROM cat.main.ducklake_view))) misplaced,
  (SELECT list(x) FROM (SELECT id, key, value, t.path, column_id, t.path=c.path exact, taken_over FROM column_tags t LEFT JOIN columns c USING (id) WHERE c.path[1]=t.path[1] OR c.path IS NULL) x) column_tags;
-- Expiring snapshots deletes the dropped tables together with their tags. Before that, the callback copies what these three
-- return into the catalog.
CREATE OR REPLACE VIEW sec.keep_object_tags AS WITH f AS MATERIALIZED (FROM sec.facts)
 SELECT x.id, 0, x.key, x.value FROM (SELECT unnest(object_tags) x FROM f) WHERE x.taken_over
 UNION ALL SELECT x.id, 0, 'review', 'required' FROM (SELECT unnest(locked) x FROM f) WHERE x.id NOT IN (SELECT object_id FROM cat.main.ducklake_tag WHERE key='review');
CREATE OR REPLACE VIEW sec.keep_column_tags AS SELECT x.id, x.column_id, 0, x.key, x.value FROM (SELECT unnest(column_tags) x FROM sec.facts) WHERE x.taken_over AND x.exact;
CREATE OR REPLACE VIEW sec.keep_view_column_tags AS SELECT x.id, x.path[1], 0, x.key, x.value FROM (SELECT unnest(column_tags) x FROM sec.facts) WHERE x.taken_over AND x.column_id IS NULL AND x.id IN (SELECT view_id FROM cat.main.ducklake_view);

-- 4. the decision -----------------------------------------------------------------------------------------------------
-- The callback (authorize.cpp) keeps it in variables of the user's session and makes it again only after a commit:
--   claims    the user's token
--   state     = sec.state; if it is still the same, the decision stays
--   decision  = sec.decision     files = sec.files     inlined_T_V, withheld_T_V = sec.inlined_sql(), sec.withheld_sql()
-- A commit can happen between the decision and the query. So these list what is ALLOWED: what is missing, because it is new
-- or because nothing has been decided yet, stays hidden.
CREATE OR REPLACE VIEW sec.decision AS WITH f AS MATERIALIZED (FROM sec.facts),
 objects AS MATERIALIZED (SELECT unnest(objects, recursive := true) FROM f), locked AS MATERIALIZED (SELECT unnest(locked, recursive := true) FROM f UNION ALL SELECT unnest(misplaced, recursive := true) FROM f),
 object_tags AS MATERIALIZED (SELECT unnest(object_tags, recursive := true) FROM f), column_tags AS MATERIALIZED (SELECT unnest(column_tags, recursive := true) FROM f),
 forbidden AS MATERIALIZED (SELECT id FROM object_tags t WHERE NOT EXISTS (FROM sec.my_grants g WHERE g.tag_key=t.key AND g.tag_value=t.value)),
 forbidden_columns AS MATERIALIZED (SELECT id, column_id FROM column_tags t WHERE key<>'rows' AND NOT EXISTS (FROM sec.my_grants g WHERE g.tag_key=t.key AND g.tag_value=t.value)),
 up AS MATERIALIZED (SELECT DISTINCT kind, id, unnest(list_append(chain, id)) tagged FROM objects), -- itself and the schemas above
 allowed AS MATERIALIZED (SELECT kind, id FROM up GROUP BY ALL HAVING id IN (SELECT id FROM object_tags WHERE key='access' AND NOT later) AND NOT bool_or(tagged IN (FROM forbidden))),
 visible AS MATERIALIZED (SELECT kind, id FROM allowed WHERE id NOT IN (FROM locked) AND NOT (kind='view' AND id IN (SELECT id FROM forbidden_columns))),
 schemas AS (SELECT id FROM visible WHERE kind='schema' UNION SELECT id FROM objects WHERE kind='schema' AND name='main' AND chain=[] -- and those that contain something visible:
  UNION SELECT tagged FROM up JOIN visible USING (id) WHERE visible.kind<>'schema' AND tagged<>id),
 row_rules AS (SELECT DISTINCT id, column_id, value FROM column_tags WHERE key='rows' AND exact AND value<>'public'),
 partial AS MATERIALIZED (SELECT id FROM visible WHERE kind='table' AND (id IN (SELECT id FROM row_rules) OR id IN (SELECT id FROM forbidden_columns))),
 was AS MATERIALIZED (SELECT getvariable('decision') d),
 version AS MATERIALIZED (SELECT max(schema_version) v FROM cat.main.ducklake_snapshot)
 SELECT (SELECT list(id) FROM (SELECT id FROM visible WHERE kind<>'schema' UNION FROM schemas)) visible,
  (SELECT list(id) FROM partial) AS partial, -- tables this user may read in part, whatever files exist at the moment
  -- A client learns how to read a table once per schema version. If the rules got stricter without a new one, it would
  -- miss rows and not know it: an error is better. COMMENT ON TABLE makes a new version.
  (SELECT list(id) FROM (SELECT unnest(d.visible::BIGINT[]) id FROM was) o, was, version WHERE d.version::BIGINT=v AND (id IN (SELECT unnest(d.changed::BIGINT[]) FROM was)
    OR id NOT IN (SELECT id FROM visible WHERE kind<>'schema' UNION FROM schemas) OR (id IN (FROM partial) AND id NOT IN (SELECT unnest(d.partial::BIGINT[]) FROM was)))) AS changed,
  (SELECT v FROM version) AS version,
  -- a hidden field of a STRUCT, LIST or MAP hides the whole column
  (SELECT list(DISTINCT {'table_id': id, 'column_id': column_id}) FROM forbidden_columns WHERE column_id IS NOT NULL) hidden_columns,
  (SELECT list({'table_id': id, 'column_id': column_id, 'name': value}) FROM row_rules) row_columns,
  (SELECT max(snapshot_id) FROM cat.main.ducklake_snapshot) AS snapshot;
CREATE OR REPLACE VIEW sec.state AS SELECT [ -- names and columns change with the schema version, tags without one
 (SELECT max(schema_version)::VARCHAR FROM cat.main.ducklake_snapshot), (SELECT count(*)||' '||sum(hash(t)) FROM cat.main.ducklake_tag t),
 (SELECT count(*)||' '||sum(hash(t)) FROM cat.main.ducklake_column_tag t), (SELECT count(*)||' '||sum(hash(t)) FROM cat.main.ducklake_view_column_tag t)];
CREATE OR REPLACE MACRO sec.visible(id) AS id IN (SELECT unnest(getvariable('decision').visible::BIGINT[]));
CREATE OR REPLACE MACRO sec.decided(snapshot) AS coalesce(snapshot <= getvariable('decision').snapshot::BIGINT, false);
CREATE OR REPLACE VIEW sec.hidden_columns AS SELECT unnest(getvariable('decision').hidden_columns::STRUCT(table_id BIGINT, column_id BIGINT)[], recursive := true);
CREATE OR REPLACE VIEW sec.row_columns AS SELECT unnest(getvariable('decision').row_columns::STRUCT(table_id BIGINT, column_id BIGINT, name VARCHAR)[], recursive := true);
-- For admins: what nobody else can see until somebody decides.
CREATE OR REPLACE VIEW sec.waiting AS WITH f AS MATERIALIZED (FROM sec.facts), o AS (SELECT unnest(objects, recursive := true) FROM f), l AS (SELECT unnest(locked, recursive := true) FROM f), m AS (SELECT unnest(misplaced, recursive := true) FROM f), t AS MATERIALIZED (SELECT unnest(object_tags, recursive := true) FROM f)
 SELECT kind, array_to_string(path,'.')||'.'||name AS name, id, CASE WHEN id IN (FROM m) THEN 'a rows tag works only on a column of a table, not inside a STRUCT or on a view'
   WHEN id IN (FROM l) THEN 'a protected column is gone: tag the new ones, then set review=done' ELSE 'no access tag' END AS reason
 FROM o WHERE e IS NULL AND kind<>'schema' AND (id IN (FROM l) OR id IN (FROM m) OR NOT EXISTS (FROM t WHERE t.key='access' AND t.id=o.id));

-- 5. one verdict per file ---------------------------------------------------------------------------------------------
CREATE OR REPLACE VIEW sec.partial_tables AS SELECT unnest(getvariable('decision').partial::BIGINT[]) AS table_id;
CREATE OR REPLACE VIEW sec.file_verdict AS
 WITH f AS MATERIALIZED (SELECT table_id, data_file_id FROM cat.main.ducklake_data_file WHERE table_id IN (FROM sec.partial_tables)),
 by_column AS ( -- from DuckLake's statistics: one value in the whole file and no NULL, or we cannot tell
  SELECT f.data_file_id, CASE
     WHEN NOT EXISTS (FROM sec.my_grants g WHERE g.tag_key=r.name) THEN 'none'
     WHEN s.null_count=0 AND s.min_is_exact AND s.max_is_exact AND s.min_value=s.max_value
       THEN CASE WHEN EXISTS (FROM sec.my_grants g WHERE g.tag_key=r.name AND g.tag_value=s.min_value) THEN 'all' ELSE 'none' END
     ELSE 'some' END verdict
  FROM f JOIN sec.row_columns r USING (table_id)
  LEFT JOIN cat.main.ducklake_file_column_stats s ON s.data_file_id=f.data_file_id AND s.column_id=r.column_id)
 SELECT f.table_id, f.data_file_id, CASE
   WHEN f.data_file_id IN (SELECT data_file_id FROM by_column WHERE verdict='none') THEN 'none'
   WHEN f.table_id IN (SELECT table_id FROM sec.hidden_columns) OR f.data_file_id IN (SELECT data_file_id FROM by_column WHERE verdict='some') THEN 'some'
   ELSE 'all' END verdict FROM f;
CREATE OR REPLACE VIEW sec.files AS SELECT list(data_file_id) FILTER (verdict='all') readable, list(data_file_id) FILTER (verdict='some') withheld FROM sec.file_verdict;
CREATE OR REPLACE MACRO sec.readable(tid, fid) AS (tid NOT IN (FROM sec.partial_tables) OR fid IN (SELECT unnest(getvariable('files').readable::BIGINT[])));

-- 6. links: a reader needs no account at the object store --------------------------------------------------------------
CREATE OR REPLACE VIEW sec.table_dir AS
 WITH s AS (SELECT schema_id, CASE WHEN path_is_relative THEN (SELECT value FROM cat.main.ducklake_metadata WHERE key='data_path' AND scope IS NULL)||path ELSE path END dir
            FROM cat.main.ducklake_schema QUALIFY row_number() OVER (PARTITION BY schema_id ORDER BY begin_snapshot DESC)=1)
 SELECT table_id, CASE WHEN t.path_is_relative THEN s.dir||t.path ELSE t.path END dir
 FROM cat.main.ducklake_table t JOIN s USING (schema_id) QUALIFY row_number() OVER (PARTITION BY table_id ORDER BY t.begin_snapshot DESC)=1;
CREATE OR REPLACE MACRO sec.full_path(tid, file, relative) AS CASE WHEN relative THEN (SELECT dir FROM sec.table_dir d WHERE d.table_id=tid)||file ELSE file END;
CREATE OR REPLACE MACRO sec.link(file) AS CASE WHEN starts_with(file,'s3://') THEN s3_presign(file, 900) ELSE file END; -- good for 15 to 30 minutes

-- 7. what the server reads for the user: SQL text, built per query from the catalog and the grants -----------------------
CREATE OR REPLACE MACRO sec.str(s) AS ''''||replace(s,'''','''''')||'''';
CREATE OR REPLACE MACRO sec.ident(s) AS '"'||replace(s,'"','""')||'"';
CREATE OR REPLACE MACRO sec.columns_at(tid, snap) AS TABLE SELECT column_id, column_name, column_order FROM cat.main.ducklake_column
 WHERE table_id=tid AND parent_column IS NULL AND begin_snapshot<=snap AND (end_snapshot IS NULL OR end_snapshot>snap);
CREATE OR REPLACE MACRO sec.version_snapshot(tid, ver) AS coalesce((SELECT min(begin_snapshot) FROM cat.main.ducklake_schema_versions WHERE table_id=tid AND schema_version=ver),
 (SELECT min(begin_snapshot) FROM cat.main.ducklake_table WHERE table_id=tid));
-- every condition that cannot be expressed becomes false
CREATE OR REPLACE MACRO sec.row_filter(tid, snap) AS CASE WHEN coalesce(NOT sec.visible(tid), true) THEN 'false' ELSE coalesce((
 SELECT string_agg(coalesce((SELECT sec.ident(c.column_name) FROM sec.columns_at(tid, snap) c WHERE c.column_id=r.column_id)||' IN ('||
   (SELECT string_agg(sec.str(g.tag_value), ', ') FROM sec.my_grants g WHERE g.tag_key=r.name)||')', 'false'), ' AND ') FROM sec.row_columns r WHERE r.table_id=tid), 'true') END;
CREATE OR REPLACE MACRO sec.inlined_sql(tid, ver) AS (
 SELECT CASE WHEN tid IN (SELECT unnest(getvariable('decision').changed::BIGINT[])) THEN 'SELECT error(''The access rules of this table have changed. Please attach the lake again.'')' ELSE 'SELECT _ducklake_row_id, _ducklake_begin_snapshot, _ducklake_end_snapshot'||coalesce((SELECT string_agg(', '||sec.ident(column_name), '' ORDER BY column_order) FROM sec.columns_at(tid, snap)
     WHERE (tid,column_id) NOT IN (SELECT (table_id,column_id) FROM sec.hidden_columns)),'')||
   ' FROM cat.main.ducklake_inlined_data_'||tid||'_'||ver||' WHERE '||sec.row_filter(tid, snap) END
 FROM (SELECT sec.version_snapshot(tid, ver) snap));
CREATE OR REPLACE MACRO sec.table_name_at(tid, snap) AS (
 WITH RECURSIVE t AS (SELECT schema_id, table_name FROM cat.main.ducklake_table WHERE table_id=tid AND begin_snapshot<=snap AND (end_snapshot IS NULL OR end_snapshot>snap)),
 s AS (SELECT schema_id, parent_schema_id, sec.ident(schema_name) path FROM cat.main.ducklake_schema JOIN t USING (schema_id) WHERE begin_snapshot<=snap AND (end_snapshot IS NULL OR end_snapshot>snap)
  UNION ALL SELECT p.schema_id, p.parent_schema_id, sec.ident(p.schema_name)||'.'||s.path FROM cat.main.ducklake_schema p JOIN s ON p.schema_id=s.parent_schema_id
   WHERE p.begin_snapshot<=snap AND (p.end_snapshot IS NULL OR p.end_snapshot>snap))
 SELECT 'lake.'||s.path||'.'||sec.ident(t.table_name) FROM t, s WHERE s.parent_schema_id IS NULL);
-- Read through DuckLake itself, so deletes, merged files, added and renamed columns are its business. The empty first part
-- gives the columns the types of version "ver", which the client expects also when it reads an older snapshot. "ver" is the
-- latest version of the table, so any later snapshot will do: the first one may have expired.
CREATE OR REPLACE MACRO sec.withheld_select(tid, ver, snap, filter) AS (
 SELECT 'SELECT rowid AS _ducklake_row_id, snapshot_id AS _ducklake_begin_snapshot, NULL::BIGINT AS _ducklake_end_snapshot'||
   coalesce((SELECT string_agg(', '||coalesce(sec.ident(now.column_name),'NULL')||' AS '||sec.ident(v.column_name), '' ORDER BY v.column_order)
     FROM sec.columns_at(tid, sec.version_snapshot(tid, ver)) v LEFT JOIN sec.columns_at(tid, snap) now USING (column_id) WHERE (tid,v.column_id) NOT IN (SELECT (table_id,column_id) FROM sec.hidden_columns)),'')||
   ' FROM '||sec.table_name_at(tid, snap)||' AT (VERSION => '||snap||') WHERE '||filter);
CREATE OR REPLACE MACRO sec.withheld_sql(tid, ver, snap) AS (SELECT sec.withheld_select(tid, ver, min(snapshot_id), 'false') FROM cat.main.ducklake_snapshot WHERE snapshot_id>=sec.version_snapshot(tid, ver))||' UNION ALL '||
 sec.withheld_select(tid, ver, snap, 'filename IN ('||coalesce((SELECT string_agg(sec.str(sec.full_path(f.table_id, f.path, f.path_is_relative)), ', ')
   FROM cat.main.ducklake_data_file f WHERE f.table_id=tid AND f.data_file_id IN (SELECT unnest(getvariable('files').withheld::BIGINT[]))),'NULL')||') AND '||sec.row_filter(tid, snap));
CREATE OR REPLACE MACRO sec.inlined(tid, ver) AS TABLE FROM query(getvariable('inlined_'||tid||'_'||ver)) LIMIT 9223372036854775807; -- LIMIT: the filter inside runs before anything the user wrote
CREATE OR REPLACE MACRO sec.withheld(tid, ver) AS TABLE FROM query(getvariable('withheld_'||tid||'_'||ver)) LIMIT 9223372036854775807;
CREATE OR REPLACE MACRO sec.inlined_delete(tid) AS TABLE FROM query_table('cat.main.ducklake_inlined_delete_'||tid) WHERE sec.visible(tid) AND sec.readable(tid, file_id);

-- 8. what a client may learn about the server ----------------------------------------------------------------------------
CREATE OR REPLACE MACRO sec.server_schemas() AS TABLE SELECT * FROM system.main.duckdb_schemas() WHERE database_name='gate' AND schema_name='main';
CREATE OR REPLACE MACRO sec.server_views() AS TABLE SELECT * REPLACE (NULL::VARCHAR AS sql) FROM system.main.duckdb_views() WHERE database_name='gate' AND schema_name='main';
CREATE OR REPLACE MACRO sec.server_functions() AS TABLE SELECT * FROM system.main.duckdb_functions() WHERE database_name='system' AND function_name='ducklake_commit';
CREATE OR REPLACE MACRO sec.server_info() AS TABLE SELECT * FROM system.information_schema.tables WHERE table_catalog='gate' AND table_schema='main';
-- DuckLake looks here for tables of inlined deletes; without them deleted rows would come back
CREATE OR REPLACE MACRO sec.server_tables() AS TABLE
 SELECT * REPLACE ('gate' AS database_name, NULL::VARCHAR AS sql) FROM system.main.duckdb_tables() WHERE database_name='cat' AND schema_name='main' AND regexp_full_match(table_name,'ducklake_inlined_delete_\d+')
  AND sec.visible(TRY_CAST(regexp_extract(table_name,'(\d+)$',1) AS BIGINT));
