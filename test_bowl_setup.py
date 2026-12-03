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

    def test_batch_adds_all_games_without_touching_regular_season(self):
        batch = {"bulk_game_count": "2"}
        for index in (1, 2):
            for key, value in self.form.items():
                if key != "is_championship" or index == 2:
                    batch[f"game_{index}_{key}"] = value
        batch["game_2_points"] = "7"
        self.assertTrue(app.add_bulk_bowl_games(self.conn, batch))
        games = self.conn.execute("SELECT * FROM bowl_games ORDER BY display_order").fetchall()
        self.assertEqual([(game["points"], game["is_championship"]) for game in games], [(5, 0), (7, 1)])
        self.assertEqual(self.conn.execute("SELECT name FROM games").fetchone()[0], "Regular season")

    def test_invalid_batch_adds_nothing_and_keeps_form_values(self):
        batch = {"bulk_game_count": "2"}
        for index in (1, 2):
            for key, value in self.form.items():
                batch[f"game_{index}_{key}"] = value
        self.assertFalse(app.add_bulk_bowl_games(self.conn, batch))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM bowl_games").fetchone()[0], 0)
        account = {"name": "Commissioner", "is_commissioner": 1}
        page = app.render_bowl_setup(self.conn, account, "Check games", 2, batch)
        self.assertIn('name="game_2_away_team" list="bowl-teams" value="Alabama"', page)

    def test_full_47_game_slate(self):
        batch = {"bulk_game_count": "47"}
        for index in range(1, 48):
            for key, value in self.form.items():
                if key != "is_championship" or index == 47:
                    batch[f"game_{index}_{key}"] = value
        self.assertTrue(app.add_bulk_bowl_games(self.conn, batch))
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM bowl_games").fetchone()[0], 47)
        self.assertEqual(self.conn.execute("SELECT display_order FROM bowl_games WHERE is_championship=1").fetchone()[0], 47)
        account = {"name": "Commissioner", "is_commissioner": 1}
        page = app.render_bowl_setup(self.conn, account, bulk_game_count=47)
        self.assertIn('name="game_47_away_team"', page)
        self.assertIn('Add 47 bowl games', page)
        self.assertFalse(app.add_bulk_bowl_games(self.conn, {"bulk_game_count": "51"}))
        self.assertEqual(app.bulk_game_count_from_value(47), 25)


if __name__ == "__main__":
    unittest.main()
