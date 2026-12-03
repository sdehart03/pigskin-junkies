import unittest

from bowl_scoring import bowl_score, championship_gaps, rank_bowl_entries


class BowlScoringTests(unittest.TestCase):
    def test_only_started_games_with_correct_submitted_picks_score(self):
        games = [
            {"id": 1, "winner": "A", "points": 1, "started": True},
            {"id": 2, "winner": "B", "points": 7, "started": True},
            {"id": 3, "winner": "C", "points": 5, "started": False},
            {"id": 4, "winner": None, "points": 3, "started": True},
            {"id": 5, "winner": "E", "points": 2, "started": True},
        ]
        self.assertEqual(bowl_score(games, {1: "A", 2: "wrong", 3: "C"}), 1)

    def test_weighted_points_are_added(self):
        games = [{"id": i, "winner": "A", "points": i, "started": True} for i in (1, 2, 3, 5, 7)]
        self.assertEqual(bowl_score(games, {i: "A" for i in (1, 2, 3, 5, 7)}), 18)

    def test_tiebreakers_apply_in_order_and_leave_exact_ties(self):
        entries = [
            {"name": "A", "selections": {}, "tiebreakers": (50, 400, 250)},
            {"name": "B", "selections": {}, "tiebreakers": (50, 410, 200)},
            {"name": "C", "selections": {}, "tiebreakers": (50, 400, 250)},
            {"name": "D", "selections": {}, "tiebreakers": (None, None, None)},
        ]
        results = rank_bowl_entries(entries, [], (50, 400, 240))
        self.assertEqual([(r["name"], r["rank"]) for r in results], [("A", 1), ("C", 1), ("B", 3), ("D", 4)])

    def test_unavailable_actuals_do_not_break_ties(self):
        self.assertEqual(championship_gaps((1, 2, 3), (None, None, None)), championship_gaps((4, 5, 6), (None, None, None)))
        self.assertEqual(championship_gaps((1, 2, 3), (1, None, 3)), championship_gaps((1, 9, 9), (1, None, 3)))


if __name__ == "__main__":
    unittest.main()
