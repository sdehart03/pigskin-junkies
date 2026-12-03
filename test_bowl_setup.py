import sqlite3
import unittest

import app
from bowl_store import ensure_bowl_schema


class BowlSetupTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("CREATE TABLE entries (id INTEGER PRIMARY KEY, account_id INTEGER)")
        self.conn.execute("CREATE TABLE games (id INTEGER PRIMARY KEY, name TEXT)")
        self.conn.execute("INSERT INTO games VALUES (1, 'Regular season')")
        ensure_bowl_schema(self.conn)
        self.form = {"away_team": "Alabama", "home_team": "Texas", "kickoff": "2026-12-20T12:00",
                     "favorite_side": "home", "spread": "3.5", "points": "5", "is_championship": "1"}

    def tearDown(self):
        self.conn.close()

    def test_add_is_separate_and_duplicate_championship_is_rejected(self):
        self.assertTrue(app.add_bowl_game(self.conn, self.form))
        self.assertFalse(app.add_bowl_game(self.conn, self.form))
        self.assertEqual(self.conn.execute("SELECT name FROM games").fetchone()[0], "Regular season")
        game = self.conn.execute("SELECT * FROM bowl_games").fetchone()
        self.assertEqual((game["points"], game["spread_text"]), (5, "Texas -3.5"))

    def test_bad_values_do_not_save(self):
        for field, value in (("points", "4"), ("kickoff", "not a date"), ("away_team", "Texas")):
            form = dict(self.form, **{field: value})
            self.assertFalse(app.add_bowl_game(self.conn, form))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM bowl_games").fetchone()[0], 0)

    def test_edit_scores_and_championship_totals(self):
        self.assertTrue(app.add_bowl_game(self.conn, self.form))
        form = dict(self.form, score_away="14", score_home="21", passing_yards="550", rushing_yards="230")
        self.assertIsNone(app.update_bowl_game(self.conn, 1, form))
        game = self.conn.execute("SELECT * FROM bowl_games").fetchone()
        self.assertEqual((game["winner"], game["score_away"], game["score_home"]), ("Texas", 14, 21))
        result = self.conn.execute("SELECT * FROM bowl_championship_result").fetchone()
        self.assertEqual((result["total_points"], result["passing_yards"], result["rushing_yards"]), (35, 550, 230))
        self.assertIsNotNone(app.update_bowl_game(self.conn, 1, dict(form, score_away="")))

    def test_rejects_team_changes_after_picks(self):
        self.conn.execute("INSERT INTO entries VALUES (1, 10)")
        self.assertTrue(app.add_bowl_game(self.conn, self.form))
        self.conn.execute("INSERT INTO bowl_picks VALUES (1, 1, 'Alabama', 'now')")
        form = dict(self.form, away_team="Georgia", score_away="", score_home="")
        self.assertIsNotNone(app.update_bowl_game(self.conn, 1, form))
        self.assertEqual(self.conn.execute("SELECT away_team FROM bowl_games").fetchone()[0], "Alabama")


if __name__ == "__main__":
    unittest.main()
