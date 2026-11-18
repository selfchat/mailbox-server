# PostgreSQL migrations

Community servers can use PostgreSQL instead of SQLite (phase 2). Personal
nodes always use SQLite. Migrations here mirror `../sqlite` in portable SQL,
and CI runs the test suite against both.
