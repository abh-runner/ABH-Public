"""Shared check: INSERT OR REPLACE must never rewrite an existing row."""
import sqlite3


def assert_replace_refused(case, connection, table, where, changes):
    query = f"SELECT * FROM {table} WHERE {where}"
    before = dict(connection.execute(query).fetchone())
    row = {**before, **changes}
    with case.assertRaises(sqlite3.DatabaseError):
        connection.execute(
            f"INSERT OR REPLACE INTO {table} ({','.join(row)}) "
            f"VALUES ({','.join('?' * len(row))})", list(row.values()))
    case.assertEqual(dict(connection.execute(query).fetchone()), before)
