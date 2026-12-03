import sqlite3
import unittest
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime
from unittest.mock import patch

import app
from bowl_store import ensure_bowl_schema


class BowlIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys=ON")
        self.conn.execute("CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT, email TEXT, is_commissioner INTEGER)")
        self.conn.execute("CREATE TABLE entries (id INTEGER PRIMARY KEY, account_id INTEGER, display_name TEXT)")
        self.conn.execute("INSERT INTO accounts VALUES (1, 'Alice', 'a@example.com', 0)")
        self.conn.execute("INSERT INTO accounts VALUES (2, 'Bob', 'b@example.com', 0)")
        self.conn.execute("INSERT INTO entries VALUES (1, 1, 'Alice')")
        self.conn.execute("INSERT INTO entries VALUES (2, 2, 'Bob')")
        ensure_bowl_schema(self.conn)
        self.form = {"away_team": "Alabama", "home_team": "Texas", "kickoff": "2026-12-20T12:00",
                     "favorite_side": "home", "spread": "3.5", "points": "5", "is_championship": "1"}
        app.add_bowl_game(self.conn, self.form)
        self.account = self.conn.execute("SELECT * FROM accounts WHERE id=1").fetchone()
        self.pick = {"entry_id": "1", "game_id": "1", "selected_team": "Texas", "total_points": "55", "passing_yards": "567", "rushing_yards": "234"}

    def tearDown(self):
        self.conn.close()

    def test_picks_lock_and_championship_values_required(self):
        with patch.object(app, "contest_now", return_value=datetime(2026, 12, 20, 11, 58)):
            with self.assertRaises(ValueError):
                app.autosave_bowl_pick(self.conn, self.account, dict(self.pick, passing_yards=""))
            with self.assertRaises(ValueError):
                app.autosave_bowl_pick(self.conn, self.account, dict(self.pick, entry_id="2"))
            app.autosave_bowl_pick(self.conn, self.account, self.pick)
            self.assertIn("Texas", app.render_bowl_picks(self.conn, self.account))
            self.assertNotIn("567", app.render_bowl_leaderboard(self.conn, self.account))
            table = app.render_bowl_all_picks(self.conn, self.account)
            self.assertIn('<td>Private</td>', table)
            self.assertNotIn('567', table)
        with patch.object(app, "contest_now", return_value=datetime(2026, 12, 20, 11, 59)):
            with self.assertRaises(ValueError):
                app.autosave_bowl_pick(self.conn, self.account, self.pick)

    def test_bowl_leaderboard_uses_weighted_score(self):
        with patch.object(app, "contest_now", return_value=datetime(2026, 12, 20, 11, 58)):
            app.autosave_bowl_pick(self.conn, self.account, self.pick)
        app.update_bowl_game(self.conn, 1, dict(self.form, score_away="14", score_home="21", passing_yards="550", rushing_yards="230"))
        with patch.object(app, "contest_now", return_value=datetime(2026, 12, 21)):
            page = app.render_bowl_leaderboard(self.conn, self.account)
            table = app.render_bowl_all_picks(self.conn, self.account)
        self.assertIn("<td>Alice</td><td>5</td>", page)
        self.assertIn("<td>Bob</td><td>0</td>", page)
        self.assertIn('>567</td>', table)
        self.assertIn('pick-result--correct', table)

    def test_bowl_results_pages_highlight_bowl_navigation(self):
        for page in (app.render_bowl_leaderboard(self.conn, self.account), app.render_bowl_all_picks(self.conn, self.account)):
            self.assertIn('class="main-nav__link is-active" href="/bowl"', page)
            self.assertNotIn('class="main-nav__link is-active" href="/leaderboard"', page)

    def test_bowl_trends_stay_private_until_kickoff(self):
        with patch.object(app, "contest_now", return_value=datetime(2026, 12, 20, 11, 58)):
            app.autosave_bowl_pick(self.conn, self.account, self.pick)
        self.conn.execute("INSERT INTO bowl_picks VALUES (2, 1, 'Alabama', 'now')")
        with patch.object(app, "fetch_current_week", return_value={"id": 7, "label": "Week 7"}), patch.object(app, "contest_now", return_value=datetime(2026, 12, 20, 11, 59)):
            before = app.render_trends(self.conn, self.account, "bowl")
        self.assertIn("Pick trends unlock at kickoff", before)
        self.assertNotIn('class="trend-scale"', before)
        with patch.object(app, "fetch_current_week", return_value={"id": 7, "label": "Week 7"}), patch.object(app, "contest_now", return_value=datetime(2026, 12, 20, 12, 0)):
            after = app.render_trends(self.conn, self.account, "bowl")
        self.assertIn('class="trend-scale"', after)
        self.assertIn('width: 25.0%', after)
        self.assertIn('href="/trends?contest=bowl"', after)

    def test_commissioner_routes_reject_participants(self):
        response = {}
        def start_response(status, headers):
            response['status'] = status
            response['headers'] = dict(headers)
        environ = {'PATH_INFO': '/commissioner/bowl', 'REQUEST_METHOD': 'GET',
                   'QUERY_STRING': '', 'wsgi.input': BytesIO()}
        with patch.object(app, 'init_db'), patch.object(app, 'get_conn', return_value=self.conn), patch.object(app, 'get_current_account', return_value=self.account):
            app.app(environ, start_response)
        self.assertEqual(response['status'], '302 Found')
        self.assertEqual(response['headers']['Location'], '/picks')
        self.conn = sqlite3.connect(':memory:')

    def test_commissioner_can_enter_partial_picks_after_lock(self):
        form = {"entry_id": "2", "pick_1": "Texas", "total_points": "", "passing_yards": "", "rushing_yards": ""}
        with patch.object(app, "contest_now", return_value=datetime(2026, 12, 21)):
            self.assertIsNone(app.save_bowl_commissioner_picks(self.conn, form))
        self.assertEqual(self.conn.execute("SELECT selected_team FROM bowl_picks WHERE entry_id=2").fetchone()[0], "Texas")
        self.assertIsNotNone(app.save_bowl_commissioner_picks(self.conn, dict(form, pick_1="Not a team")))

    def test_home_next_lock_uses_kickoff_not_card_order(self):
        games = [
            {"kickoff": "2026-12-20T18:00", "away_team": "Late", "home_team": "Home", "away_rank": None, "home_rank": None},
            {"kickoff": "2026-12-20T12:00", "away_team": "Early", "home_team": "Home", "away_rank": None, "home_rank": None},
        ]
        with patch.object(app, "contest_now", return_value=datetime(2026, 12, 20, 11, 0)):
            lock, matchup, count = app.home_lock_summary(games, "None")
            self.assertIn("11:59 AM", lock)
            self.assertEqual(matchup, "Early at Home")
            self.assertEqual(count, 2)
        with patch.object(app, "contest_now", return_value=datetime(2026, 12, 21)):
            self.assertEqual(app.home_lock_summary(games, "None"), ("All games are locked", "None", 0))
        self.assertEqual(app.home_lock_summary([], "None"), ("No games scheduled", "None", 0))


class ContestOverlapTests(unittest.TestCase):
    def test_regular_season_totals_remain_unchanged_when_bowl_is_scored(self):
        with TemporaryDirectory() as directory, patch.object(app, 'DB_PATH', Path(directory) / 'contest.db'):
            app.init_db()
            conn = app.get_conn()
            before = [(r['entry_id'], r['total']) for r in app.compute_season_results(conn)]
            week_before = app.fetch_current_week(conn)['id']
            account = conn.execute('SELECT * FROM accounts ORDER BY id LIMIT 1').fetchone()
            entry = conn.execute('SELECT * FROM entries WHERE account_id=? LIMIT 1', (account['id'],)).fetchone()
            form = {'away_team': 'Alabama', 'home_team': 'Texas', 'kickoff': '2026-12-20T12:00',
                    'favorite_side': 'home', 'spread': '3.5', 'points': '7'}
            self.assertTrue(app.add_bowl_game(conn, form))
            with patch.object(app, 'contest_now', return_value=datetime(2026, 12, 20, 11, 0)):
                app.autosave_bowl_pick(conn, account, {'entry_id': str(entry['id']), 'game_id': '1', 'selected_team': 'Texas'})
            app.update_bowl_game(conn, 1, dict(form, score_away='14', score_home='21'))
            with patch.object(app, 'contest_now', return_value=datetime(2026, 12, 21)):
                self.assertIn('<td>7</td>', app.render_bowl_leaderboard(conn, account))
            self.assertEqual(week_before, app.fetch_current_week(conn)['id'])
            self.assertEqual(before, [(r['entry_id'], r['total']) for r in app.compute_season_results(conn)])
            conn.close()


if __name__ == "__main__":
    unittest.main()
