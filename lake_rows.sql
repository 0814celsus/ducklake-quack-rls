-- test lake for test_rows.py: every way a row can be stored, changed and renamed. Values of forbidden rows and columns
-- carry the marks us_, nil_ and SSN-, so that a leak is easy to find.
CALL lake.set_option('data_inlining_row_limit', 10);
CREATE TABLE lake.main.orders(id BIGINT, region VARCHAR, customer VARCHAR, amount FLOAT);
CREATE MACRO reg(i) AS CASE i%4 WHEN 0 THEN 'US' WHEN 1 THEN NULL ELSE 'EU' END;
CREATE MACRO who(i) AS CASE i%4 WHEN 0 THEN 'us_' WHEN 1 THEN 'nil_' ELSE 'eu_' END||i;
INSERT INTO lake.main.orders SELECT i, reg(i), who(i), i FROM range(0,300) t(i);            -- one mixed file
DELETE FROM lake.main.orders WHERE id BETWEEN 100 AND 139;                                    -- delete file
DELETE FROM lake.main.orders WHERE id IN (150,151);                                           -- inlined deletes
INSERT INTO lake.main.orders SELECT i, reg(i), who(i), i FROM range(1000,1004) t(i);          -- inlined rows
ALTER TABLE lake.main.orders ADD COLUMN "no""te" VARCHAR DEFAULT 'n/a';
INSERT INTO lake.main.orders SELECT i, reg(i), who(i), i, 'x' FROM range(1010,1014) t(i);     -- inlined, newer columns
ALTER TABLE lake.main.orders RENAME COLUMN customer TO client;
ALTER TABLE lake.main.orders ALTER COLUMN amount SET DATA TYPE DOUBLE;
UPDATE lake.main.orders SET amount=-1 WHERE id IN (2,4,1002,1004,1010);
ALTER TABLE lake.main.orders SET PARTITIONED BY (region);
INSERT INTO lake.main.orders SELECT i, reg(i), who(i), i, 'p' FROM range(2000,5000) t(i);      -- one file per region
DELETE FROM lake.main.orders WHERE id BETWEEN 3000 AND 3040;                                  -- delete files for some of them
ALTER TABLE lake.main.orders RENAME COLUMN region TO "Region x";
INSERT INTO lake.main.orders SELECT i, reg(i), who(i), i, 'r' FROM range(6000,6004) t(i);
-- small files, merged: rows of several snapshots in one file. The row column is a number, the table gets renamed
CREATE TABLE lake.main.tenants_old(tenant INT, v VARCHAR);
CALL lake.set_option('data_inlining_row_limit', 0);
INSERT INTO lake.main.tenants_old SELECT 1+i%2, CASE i%2 WHEN 0 THEN 'eu_' ELSE 'us_' END||i FROM range(20) t(i);
INSERT INTO lake.main.tenants_old SELECT 1+i%2, CASE i%2 WHEN 0 THEN 'eu_' ELSE 'us_' END||i FROM range(20,40) t(i);
CALL ducklake_merge_adjacent_files('lake', 'tenants_old');
INSERT INTO lake.main.tenants_old SELECT 1, 'eu_'||i FROM range(40,60) t(i);
ALTER TABLE lake.main.tenants_old RENAME TO tenants;
-- hidden columns, one of them inside a struct; with files and inlined rows
CREATE TABLE lake.main.people(id INT, name VARCHAR, ssn VARCHAR, addr STRUCT(city VARCHAR, street VARCHAR), tags VARCHAR[], m MAP(VARCHAR, INT));
INSERT INTO lake.main.people SELECT i, 'n'||i, 'SSN-'||i, {'city': 'c'||i, 'street': 'SSN-street'||i}, ['t'||i], MAP {'k': i} FROM range(50) t(i);
CALL lake.set_option('data_inlining_row_limit', 10);
INSERT INTO lake.main.people VALUES (100,'n100','SSN-100',{'city':'c100','street':'SSN-street100'}, ['t'], MAP {'k': 1});
DELETE FROM lake.main.people WHERE id=7;
CREATE SCHEMA lake.finance; CREATE TABLE lake.finance.balances AS SELECT i id, 'SSN-'||i iban FROM range(50) t(i); -- hidden as a whole
CREATE TABLE lake.main.open(a INT); INSERT INTO lake.main.open FROM range(100); INSERT INTO lake.main.open VALUES (1000);
DETACH lake;
ATTACH 'cat.db' AS cat (TYPE duckdb);
INSERT INTO cat.main.ducklake_column_tag (table_id,column_id,begin_snapshot,key,value)
 SELECT DISTINCT table_id,column_id,0,'rows',CASE column_name WHEN 'tenant' THEN 'tenant' ELSE 'region' END FROM cat.main.ducklake_column WHERE column_name IN ('region','tenant')
 UNION ALL SELECT DISTINCT table_id,column_id,0,'pii','restricted' FROM cat.main.ducklake_column WHERE column_name IN ('ssn','street');
-- all tables are public, so it is the tag of its schema that hides finance.balances
INSERT INTO cat.main.ducklake_tag (object_id,begin_snapshot,key,value)
 SELECT schema_id,0,'access','secret' FROM cat.main.ducklake_schema WHERE schema_name='finance' UNION ALL SELECT DISTINCT table_id,0,'access','public' FROM cat.main.ducklake_table;
