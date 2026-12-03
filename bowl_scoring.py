"""Pure scoring helpers for the separate bowl contest."""

from math import inf


def bowl_score(games, selections):
    """Total points for submitted picks with a confirmed ATS winner."""
    total = 0
    for game in games:
        winner = game.get("winner")
        selection = selections.get(game["id"])
        if game.get("started") and winner and selection and selection == winner:
            total += game["points"]
    return total


def championship_gaps(guesses, actuals):
    """Return gaps in points, combined passing yards, combined rushing yards order."""
    if len(guesses) != 3 or len(actuals) != 3:
        raise ValueError("Championship tiebreakers require exactly three values")
    gaps = []
    prior_result_missing = False
    for guess, actual in zip(guesses, actuals):
        prior_result_missing = prior_result_missing or actual is None
        gaps.append(abs(guess - actual) if not prior_result_missing and guess is not None else inf)
    return tuple(gaps)


def rank_bowl_entries(entries, games, championship_actuals):
    """Rank entries by earned points, then each available championship tiebreaker."""
    ranked = []
    for entry in entries:
        score = bowl_score(games, entry["selections"])
        gaps = championship_gaps(entry["tiebreakers"], championship_actuals)
        ranked.append({**entry, "score": score, "tiebreaker_gaps": gaps})
    ranked.sort(key=lambda entry: (-entry["score"], *entry["tiebreaker_gaps"]))
    previous_key = None
    rank = 0
    for index, entry in enumerate(ranked, 1):
        key = (-entry["score"], *entry["tiebreaker_gaps"])
        if key != previous_key:
            rank = index
        entry["rank"] = rank
        previous_key = key
    return ranked
