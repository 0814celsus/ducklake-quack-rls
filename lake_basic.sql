-- test lake for matrix.sh; inlining stays at DuckLake's default
CREATE SCHEMA lake.gold; CREATE SCHEMA lake.gold.sales; CREATE SCHEMA lake.gold.finance;
CALL lake.set_option('data_inlining_row_limit', 0);
CREATE TABLE lake.gold.sales.orders AS SELECT 1 id,'x' customer, 10.5 amount,'ssn1' ssn;
CREATE TABLE lake.gold.finance.balances AS SELECT 'x' customer, 99 balance,'AT00' iban;
CREATE VIEW lake.gold.finance.v_bal AS SELECT customer,balance FROM lake.gold.finance.balances;
CREATE TABLE lake.main.big AS SELECT range i FROM range(1000);
CALL lake.set_option('data_inlining_row_limit', 10);
CREATE TABLE lake.main.regions AS SELECT unnest(['EU','US','XX']) region;
DELETE FROM lake.main.big WHERE i=5;
DELETE FROM lake.main.regions WHERE region='XX';
DETACH lake;
ATTACH 'cat.db' AS cat (TYPE duckdb);
-- every table and view has its own tag; the tags on the two schemas hold in addition
INSERT INTO cat.main.ducklake_tag (object_id,begin_snapshot,key,value)
 SELECT schema_id,0,'access',schema_name FROM cat.main.ducklake_schema WHERE schema_name IN ('sales','finance')
 UNION ALL SELECT id,0,'access',if(schema_name='main','public',schema_name) FROM (SELECT table_id id, schema_id FROM cat.main.ducklake_table UNION SELECT view_id, schema_id FROM cat.main.ducklake_view) JOIN cat.main.ducklake_schema USING (schema_id);
INSERT INTO cat.main.ducklake_column_tag (table_id,column_id,begin_snapshot,key,value) SELECT table_id,column_id,0,'pii','restricted' FROM cat.main.ducklake_column WHERE column_name IN ('ssn','iban');
