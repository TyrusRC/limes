-- Casts that give NULL for text that is not a valid value, for text that came from a scan. PostgreSQL 16 has
-- pg_input_is_valid for this; 15, which is also supported, does not. Each call opens a subtransaction, so filter with
-- a cheap test first where one exists. The calls cannot run in a parallel worker (the default, PARALLEL UNSAFE).
CREATE FUNCTION limes_try_inet(input text) RETURNS inet
LANGUAGE plpgsql IMMUTABLE STRICT AS $$
BEGIN
    RETURN input::inet;
EXCEPTION WHEN data_exception THEN
    RETURN NULL;
END
$$;

-- STABLE, not IMMUTABLE: text without a zone is read in the session's time zone.
CREATE FUNCTION limes_try_timestamptz(input text) RETURNS timestamptz
LANGUAGE plpgsql STABLE STRICT AS $$
BEGIN
    RETURN input::timestamptz;
EXCEPTION WHEN data_exception THEN
    RETURN NULL;
END
$$;
