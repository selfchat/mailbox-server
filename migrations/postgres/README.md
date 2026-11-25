# PostgreSQL migrations

Community servers can use PostgreSQL instead of SQLite (Phase 5: Spaces).
Mailbox servers always use SQLite. Migrations here mirror `../sqlite` in
portable SQL, and CI runs the test suite against both.
