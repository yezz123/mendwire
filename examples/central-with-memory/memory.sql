-- Prepares a database for the facts that Mendwire's agents learn. Run it once, in a
-- database of its own, as a user who may create roles and extensions. Running it
-- again changes nothing. docs/memory-database.md has every step:
-- https://github.com/yezz123/mendwire/blob/main/docs/memory-database.md
BEGIN;

-- Both have no password yet, so nobody can sign in as them.
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'mendwire_writer') THEN
    CREATE ROLE mendwire_writer LOGIN;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'mendwire_reader') THEN
    CREATE ROLE mendwire_reader LOGIN;
  END IF;
END
$$;

-- Without this, an administrator who is no superuser cannot give the writer
-- anything, as in most clouds.
GRANT mendwire_writer TO CURRENT_USER;

CREATE EXTENSION IF NOT EXISTS vector SCHEMA public;

-- The writer makes its tables here when it first stores something.
CREATE SCHEMA IF NOT EXISTS mendwire AUTHORIZATION mendwire_writer;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- The reader can see the tables of today and those that the writer still makes.
GRANT USAGE ON SCHEMA mendwire TO mendwire_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA mendwire TO mendwire_reader;
ALTER DEFAULT PRIVILEGES FOR ROLE mendwire_writer IN SCHEMA mendwire
  GRANT SELECT ON TABLES TO mendwire_reader;

ALTER ROLE mendwire_writer SET search_path = mendwire, public;
ALTER ROLE mendwire_reader SET search_path = mendwire, public;

-- Without this, every user of the server can connect to a new database.
DO $$
BEGIN
  EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO mendwire_reader, mendwire_writer', current_database());
END
$$;

COMMIT;
