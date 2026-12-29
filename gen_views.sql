-- One view per catalog table, same name and columns, only the rows this user may see. Unknown tables stay empty.
-- LIMIT keeps conditions of the user's query from running before the filter. Links are made outside of it, so only for the
-- files the query asks for.
.mode list
.headers off
.output views.gen.sql
WITH c AS (SELECT table_name t, list(column_name) cols FROM duckdb_columns() WHERE database_name='cat' AND schema_name='main' GROUP BY 1)
SELECT format('CREATE OR REPLACE VIEW main."{}" AS SELECT {} FROM (SELECT {} FROM cat.main."{}" t WHERE {} LIMIT 9223372036854775807);', t,
 CASE WHEN t IN ('ducklake_data_file','ducklake_delete_file') THEN '* REPLACE (sec.link(sec.full_path(table_id, path, path_is_relative)) AS path, false AS path_is_relative)' ELSE '*' END,
 CASE
  -- totals of a table read in part would tell about the other rows; only a hint for the optimizer
  WHEN t='ducklake_table_stats' THEN '* REPLACE (CASE WHEN table_id IN (SELECT table_id FROM sec.row_columns) THEN (SELECT coalesce(sum(f.record_count),0)::BIGINT FROM cat.main.ducklake_data_file f WHERE f.table_id=t.table_id AND f.end_snapshot IS NULL AND sec.readable(f.table_id, f.data_file_id)) ELSE record_count END AS record_count, CASE WHEN table_id IN (SELECT table_id FROM sec.row_columns) THEN 0 ELSE file_size_bytes END AS file_size_bytes)'
  ELSE '*' END, t, CASE
 WHEN t IN ('ducklake_snapshot_changes','ducklake_files_scheduled_for_deletion') THEN 'false'
 WHEN t='ducklake_snapshot' THEN 'true'
 WHEN t='ducklake_metadata' THEN 'scope_id IS NULL OR sec.visible(scope_id)'
 WHEN t='ducklake_schema' THEN 'sec.visible(schema_id)'
 WHEN t IN ('ducklake_macro','ducklake_macro_impl','ducklake_macro_parameters') THEN 'sec.visible(macro_id)'
 WHEN t='ducklake_view' THEN 'sec.visible(view_id)'
 WHEN t='ducklake_tag' THEN 'key NOT IN (FROM sec.policy_keys) AND sec.visible(object_id)'
 WHEN t='ducklake_view_column_tag' THEN 'key NOT IN (FROM sec.policy_keys) AND sec.visible(view_id)'
 WHEN t='ducklake_name_mapping' THEN 'mapping_id IN (SELECT mapping_id FROM cat.main.ducklake_column_mapping WHERE sec.visible(table_id))'
 WHEN list_contains(cols,'table_id') THEN 'sec.visible(table_id)'
   ||CASE WHEN list_contains(cols,'column_id') THEN ' AND (table_id,column_id) NOT IN (SELECT (table_id,column_id) FROM sec.hidden_columns)'||if(t='ducklake_column',' AND sec.decided(begin_snapshot)','') ELSE '' END
   ||CASE WHEN list_contains(cols,'data_file_id') THEN ' AND sec.readable(table_id, data_file_id)' ELSE '' END
   ||CASE t WHEN 'ducklake_column_tag' THEN ' AND key NOT IN (FROM sec.policy_keys)' WHEN 'ducklake_table_column_stats' THEN ' AND table_id NOT IN (SELECT table_id FROM sec.row_columns)' ELSE '' END
 ELSE 'false' END) FROM c WHERE NOT regexp_matches(t,'^ducklake_inlined_(data_\d+_\d+|delete_\d+)$') ORDER BY t; -- those are read through sec.inlined and sec.inlined_delete
-- withheld files are announced as one more inlined table, for every table this user may read in part
SELECT $$CREATE OR REPLACE VIEW main.ducklake_inlined_data_tables AS
 SELECT * FROM cat.main.ducklake_inlined_data_tables WHERE sec.visible(table_id)
 UNION ALL SELECT table_id, 'ducklake_withheld_'||table_id||'_'||v, v FROM (SELECT table_id, max(schema_version) v FROM cat.main.ducklake_schema_versions WHERE table_id IN (FROM sec.partial_tables) GROUP BY 1) LIMIT 9223372036854775807;$$;
.output
