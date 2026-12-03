import sqlite3
import unittest

from bowl_store import ensure_bowl_schema, save_bowl_pick


class BowlStoreTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("CREATE TABLE entries (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL)")
        self.conn.execute("INSERT INTO entries VALUES (1, 10)")
        ensure_bowl_schema(self.conn)
        self.conn.execute("""INSERT INTO bowl_games
            (id, away_team, home_team, kickoff, spread_text, points, display_order)
            VALUES (1, 'Away', 'Home', '2026-12-31T12:00', 'Home -3.5', 5, 1)""")

    def tearDown(self):
        self.conn.close()

    def test_autosave_updates_only_own_entry(self):
        save_bowl_pick(self.conn, 10, 1, 1, "Away", "now", False)
        save_bowl_pick(self.conn, 10, 1, 1, "Home", "later", False)
        self.assertEqual(self.conn.execute("SELECT selected_team FROM bowl_picks").fetchone()[0], "Home")
        with self.assertRaises(ValueError):
            save_bowl_pick(self.conn, 11, 1, 1, "Away", "later", False)

    def test_locked_or_invalid_picks_are_rejected(self):
        with self.assertRaises(ValueError):
            save_bowl_pick(self.conn, 10, 1, 1, "Home", "now", True)
        with self.assertRaises(ValueError):
            save_bowl_pick(self.conn, 10, 1, 1, "Other", "now", False)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM bowl_picks").fetchone()[0], 0)

    def test_point_values_and_championship_are_constrained(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("UPDATE bowl_games SET points = 4")
        self.conn.execute("UPDATE bowl_games SET is_championship = 1")
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute("""INSERT INTO bowl_games
                (away_team, home_team, kickoff, spread_text, display_order, is_championship)
                VALUES ('A', 'B', '2027-01-01T12:00', 'A -1', 2, 1)""")


if __name__ == "__main__":
    unittest.main()
