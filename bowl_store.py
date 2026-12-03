"""Isolated storage for the bowl contest; no regular-season rows are changed."""

def ensure_bowl_schema(conn):
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS bowl_games (
            id INTEGER PRIMARY KEY,
            away_team TEXT NOT NULL,
            home_team TEXT NOT NULL,
            away_rank INTEGER,
            home_rank INTEGER,
            kickoff TEXT NOT NULL,
            site_note TEXT NOT NULL DEFAULT '',
            spread_text TEXT NOT NULL,
            points INTEGER NOT NULL DEFAULT 1 CHECK (points IN (1, 2, 3, 5, 7)),
            display_order INTEGER NOT NULL,
            is_championship INTEGER NOT NULL DEFAULT 0 CHECK (is_championship IN (0, 1)),
            winner TEXT,
            score_away INTEGER,
            score_home INTEGER
        );
        CREATE UNIQUE INDEX IF NOT EXISTS bowl_one_championship
            ON bowl_games(is_championship) WHERE is_championship = 1;
        CREATE TABLE IF NOT EXISTS bowl_picks (
            entry_id INTEGER NOT NULL REFERENCES entries(id) ON DELETE CASCADE,
            game_id INTEGER NOT NULL REFERENCES bowl_games(id) ON DELETE CASCADE,
            selected_team TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (entry_id, game_id)
        );
        CREATE TABLE IF NOT EXISTS bowl_tiebreakers (
            entry_id INTEGER PRIMARY KEY REFERENCES entries(id) ON DELETE CASCADE,
            total_points INTEGER,
            passing_yards INTEGER,
            rushing_yards INTEGER
        );
        CREATE TABLE IF NOT EXISTS bowl_championship_result (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            total_points INTEGER,
            passing_yards INTEGER,
            rushing_yards INTEGER
        );
    """)
    columns = {row[1] for row in conn.execute("PRAGMA table_info(bowl_games)")}
    for name in ("away_rank", "home_rank"):
        if name not in columns:
            conn.execute("ALTER TABLE bowl_games ADD COLUMN " + name + " INTEGER")


def save_bowl_pick(conn, account_id, entry_id, game_id, team, updated_at, locked):
    """Save one authorized selection; caller determines the current game lock."""
    entry = conn.execute(
        "SELECT id FROM entries WHERE id = ? AND account_id = ?", (entry_id, account_id)
    ).fetchone()
    game = conn.execute(
        "SELECT away_team, home_team FROM bowl_games WHERE id = ?", (game_id,)
    ).fetchone()
    if not entry:
        raise ValueError("That entry does not belong to this account")
    if not game or team not in (game[0], game[1]):
        raise ValueError("That selection is not available")
    if locked:
        raise ValueError("This game is locked")
    conn.execute(
        """INSERT INTO bowl_picks (entry_id, game_id, selected_team, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(entry_id, game_id) DO UPDATE SET
               selected_team = excluded.selected_team, updated_at = excluded.updated_at""",
        (entry_id, game_id, team, updated_at),
    )
