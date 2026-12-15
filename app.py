import hashlib
import hmac
import html
import csv
import os
import re
import secrets
import sqlite3
import urllib.parse
from io import StringIO
from datetime import datetime, timedelta
from http import cookies
from pathlib import Path
from wsgiref.simple_server import make_server
from zoneinfo import ZoneInfo
from bowl_store import ensure_bowl_schema, save_bowl_pick
from bowl_scoring import rank_bowl_entries


BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("PIGSKIN_JUNKIES_DB_PATH", str(BASE_DIR / "pigskin_junkies.db")))
STATIC_DIR = BASE_DIR / "static"
SECRET_KEY = os.environ.get("PIGSKIN_JUNKIES_SECRET")
if not SECRET_KEY:
    if os.environ.get("RENDER"):
        raise RuntimeError("PIGSKIN_JUNKIES_SECRET must be configured on Render")
    SECRET_KEY = secrets.token_urlsafe(32)
HOST = os.environ.get("PIGSKIN_JUNKIES_HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8001"))
COOKIE_SECURE = os.environ.get("PIGSKIN_JUNKIES_COOKIE_SECURE", "1" if os.environ.get("RENDER") else "0") == "1"
REGISTRATION_PASSWORD = os.environ.get("PIGSKIN_JUNKIES_REGISTRATION_PASSWORD", "")
CONTEST_TIME_ZONE = ZoneInfo("America/New_York")
BOWL_BATCH_LIMIT = 50

# Searchable suggestions for the weekly game builder. Commissioners can still type a
# custom team name for FCS, neutral-site, or future realignment matchups.
NCAA_TEAMS = (
    "Air Force", "Akron", "Alabama", "Appalachian State", "Arizona", "Arizona State", "Arkansas", "Arkansas State",
    "Army", "Auburn", "Ball State", "Baylor", "Boise State", "Boston College", "Bowling Green", "Buffalo",
    "BYU", "California", "Central Michigan", "Charlotte", "Cincinnati", "Clemson", "Coastal Carolina", "Colorado",
    "Colorado State", "Connecticut", "Duke", "East Carolina", "Eastern Michigan", "Florida", "Florida Atlantic",
    "Florida International", "Florida State", "Fresno State", "Georgia", "Georgia Southern", "Georgia State",
    "Georgia Tech", "Hawaii", "Houston", "Illinois", "Indiana", "Iowa", "Iowa State", "Jacksonville State",
    "James Madison", "Kansas", "Kansas State", "Kennesaw State", "Kent State", "Kentucky", "Liberty", "Louisiana",
    "Louisiana Tech", "Louisiana-Monroe", "Louisville", "LSU", "Marshall", "Maryland", "Memphis", "Miami (FL)",
    "Miami (OH)", "Michigan", "Michigan State", "Middle Tennessee", "Minnesota", "Mississippi State", "Missouri",
    "Missouri State", "Navy", "NC State", "Nebraska", "Nevada", "New Mexico", "New Mexico State", "North Carolina",
    "North Texas", "Northern Illinois", "Northwestern", "Notre Dame", "Ohio", "Ohio State", "Oklahoma", "Oklahoma State",
    "Old Dominion", "Ole Miss", "Oregon", "Oregon State", "Penn State", "Pittsburgh", "Purdue", "Rice", "Rutgers",
    "Sam Houston", "San Diego State", "San Jose State", "SMU", "South Alabama", "South Carolina", "South Florida",
    "Southern Mississippi", "Stanford", "Syracuse", "TCU", "Temple", "Tennessee", "Texas", "Texas A&M", "Texas State",
    "Texas Tech", "Toledo", "Troy", "Tulane", "Tulsa", "UAB", "UCF", "UCLA", "UConn", "ULM", "UMass", "UNLV",
    "USC", "UTEP", "UTSA", "Utah", "Utah State", "Vanderbilt", "Virginia", "Virginia Tech", "Wake Forest",
    "Washington", "Washington State", "West Virginia", "Western Kentucky", "Western Michigan", "Wisconsin", "Wyoming"
)


def esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def now_iso():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M")


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return f"{salt}${digest.hex()}"


def verify_password(password, stored):
    salt, digest = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt), stored)


def sign_session(account_id):
    payload = str(account_id)
    sig = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{sig}"


def unsign_session(value):
    try:
        payload, sig = value.rsplit("|", 1)
    except ValueError:
        return None
    expected = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if hmac.compare_digest(sig, expected):
        return payload
    return None


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_conn()
    conn.executescript(
        """
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            is_commissioner INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id INTEGER NOT NULL,
            display_name TEXT NOT NULL,
            FOREIGN KEY (account_id) REFERENCES accounts(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS weeks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slug TEXT NOT NULL UNIQUE,
            label TEXT NOT NULL,
            lock_time TEXT NOT NULL,
            is_current INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS tiebreakers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            week_id INTEGER NOT NULL,
            position INTEGER NOT NULL,
            prompt TEXT NOT NULL,
            FOREIGN KEY (week_id) REFERENCES weeks(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS games (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            week_id INTEGER NOT NULL,
            code TEXT NOT NULL,
            away_team TEXT NOT NULL,
            home_team TEXT NOT NULL,
            away_rank INTEGER,
            home_rank INTEGER,
            kickoff TEXT NOT NULL,
            site_note TEXT NOT NULL DEFAULT '',
            spread_text TEXT NOT NULL,
            display_order INTEGER NOT NULL DEFAULT 0,
            tiebreaker_position INTEGER NOT NULL DEFAULT 0,
            winner TEXT,
            score_away INTEGER NOT NULL DEFAULT 0,
            score_home INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (week_id) REFERENCES weeks(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS picks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            week_id INTEGER NOT NULL,
            entry_id INTEGER NOT NULL,
            submitted_at TEXT NOT NULL,
            tiebreaker_1 INTEGER,
            tiebreaker_2 INTEGER,
            tiebreaker_3 INTEGER,
            UNIQUE (week_id, entry_id),
            FOREIGN KEY (week_id) REFERENCES weeks(id) ON DELETE CASCADE,
            FOREIGN KEY (entry_id) REFERENCES entries(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS pick_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pick_id INTEGER NOT NULL,
            game_id INTEGER NOT NULL,
            selected_team TEXT NOT NULL,
            UNIQUE (pick_id, game_id),
            FOREIGN KEY (pick_id) REFERENCES picks(id) ON DELETE CASCADE,
            FOREIGN KEY (game_id) REFERENCES games(id) ON DELETE CASCADE
        );
        """
    )
    ensure_schema(conn)
    ensure_bowl_schema(conn)

    existing = conn.execute("SELECT COUNT(*) AS count FROM accounts").fetchone()["count"]
    if existing == 0:
        seed_database(conn)
        ensure_schema(conn)
    conn.commit()
    conn.close()


def ensure_schema(conn):
    columns = [row["name"] for row in conn.execute("PRAGMA table_info(games)").fetchall()]
    if "site_note" not in columns:
        conn.execute("ALTER TABLE games ADD COLUMN site_note TEXT NOT NULL DEFAULT ''")
    if "display_order" not in columns:
        conn.execute("ALTER TABLE games ADD COLUMN display_order INTEGER NOT NULL DEFAULT 0")
    if "tiebreaker_position" not in columns:
        conn.execute("ALTER TABLE games ADD COLUMN tiebreaker_position INTEGER NOT NULL DEFAULT 0")
    if "away_rank" not in columns:
        conn.execute("ALTER TABLE games ADD COLUMN away_rank INTEGER")
    if "home_rank" not in columns:
        conn.execute("ALTER TABLE games ADD COLUMN home_rank INTEGER")
    for week in conn.execute("SELECT DISTINCT week_id FROM games").fetchall():
        unordered = conn.execute(
            "SELECT COUNT(*) AS count FROM games WHERE week_id = ? AND display_order = 0",
            (week["week_id"],),
        ).fetchone()["count"]
        if unordered:
            game_ids = [row["id"] for row in conn.execute(
                "SELECT id FROM games WHERE week_id = ? ORDER BY id", (week["week_id"],)
            ).fetchall()]
            set_game_order(conn, week["week_id"], game_ids)
    for week in conn.execute("SELECT id FROM weeks").fetchall():
        if conn.execute(
            "SELECT COUNT(*) AS count FROM games WHERE week_id = ? AND tiebreaker_position > 0",
            (week["id"],),
        ).fetchone()["count"]:
            continue
        games = fetch_week_games(conn, week["id"])
        for tiebreaker in fetch_week_tiebreakers(conn, week["id"]):
            game = matching_tiebreaker_game(tiebreaker["prompt"], games)
            if game:
                conn.execute(
                    "UPDATE games SET tiebreaker_position = ? WHERE id = ?",
                    (tiebreaker["position"], game["id"]),
                )
    # Early databases did not consistently enforce one pick record per entry
    # per week. Keep the most recently saved record and discard stale copies so
    # a leaderboard never combines picks from multiple versions of one card.
    duplicate_groups = conn.execute(
        """
        SELECT week_id, entry_id
        FROM picks
        GROUP BY week_id, entry_id
        HAVING COUNT(*) > 1
        """
    ).fetchall()
    for group in duplicate_groups:
        pick_rows = conn.execute(
            """
            SELECT id FROM picks
            WHERE week_id = ? AND entry_id = ?
            ORDER BY submitted_at DESC, id DESC
            """,
            (group["week_id"], group["entry_id"]),
        ).fetchall()
        stale_pick_ids = [row["id"] for row in pick_rows[1:]]
        if stale_pick_ids:
            placeholders = ", ".join("?" for _ in stale_pick_ids)
            conn.execute(f"DELETE FROM pick_items WHERE pick_id IN ({placeholders})", stale_pick_ids)
            conn.execute(f"DELETE FROM picks WHERE id IN ({placeholders})", stale_pick_ids)
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS picks_one_per_entry_week ON picks(week_id, entry_id)")


def seed_database(conn):
    accounts = [
        ("Scott", "scott@pigskin-junkies.com", 1),
        ("Alex", "alex@pigskin-junkies.com", 1),
        ("Jamie", "jamie@pigskin-junkies.com", 0),
        ("Morgan", "morgan@pigskin-junkies.com", 0),
        ("Taylor", "taylor@pigskin-junkies.com", 0),
        ("Casey", "casey@pigskin-junkies.com", 0),
    ]
    account_ids = {}
    for name, email, is_commissioner in accounts:
        password = os.environ.get("PIGSKIN_JUNKIES_DEMO_PASSWORD") or secrets.token_urlsafe(32)
        cur = conn.execute(
            "INSERT INTO accounts (name, email, password_hash, is_commissioner) VALUES (?, ?, ?, ?)",
            (name, email, hash_password(password), is_commissioner),
        )
        account_ids[email] = cur.lastrowid

    entries = [
        (account_ids["scott@pigskin-junkies.com"], "Scott Entry 1"),
        (account_ids["scott@pigskin-junkies.com"], "Scott Entry 2"),
        (account_ids["alex@pigskin-junkies.com"], "Alex Entry 1"),
        (account_ids["alex@pigskin-junkies.com"], "Alex Entry 2"),
        (account_ids["jamie@pigskin-junkies.com"], "Jamie"),
        (account_ids["morgan@pigskin-junkies.com"], "Morgan"),
        (account_ids["taylor@pigskin-junkies.com"], "Taylor"),
        (account_ids["casey@pigskin-junkies.com"], "Casey"),
    ]
    entry_ids = {}
    for account_id, display_name in entries:
        cur = conn.execute(
            "INSERT INTO entries (account_id, display_name) VALUES (?, ?)",
            (account_id, display_name),
        )
        entry_ids[display_name] = cur.lastrowid

    weeks = [
        ("kickoff-week", "Kickoff Week", "2026-08-22T12:00", 0),
        ("week-1", "Week 1", "2026-08-29T12:00", 1),
    ]
    week_ids = {}
    for slug, label, lock_time, is_current in weeks:
        cur = conn.execute(
            "INSERT INTO weeks (slug, label, lock_time, is_current) VALUES (?, ?, ?, ?)",
            (slug, label, lock_time, is_current),
        )
        week_ids[slug] = cur.lastrowid

    for position, prompt in enumerate(
        [
            "SMU vs Florida State total points",
            "Louisville vs Ole Miss total points",
            "Washington State vs Washington total points",
        ],
        start=1,
    ):
        conn.execute(
            "INSERT INTO tiebreakers (week_id, position, prompt) VALUES (?, ?, ?)",
            (week_ids["week-1"], position, prompt),
        )
    for position, prompt in enumerate(
        ["Total points game 1", "Total points game 2", "Total points game 3"],
        start=1,
    ):
        conn.execute(
            "INSERT INTO tiebreakers (week_id, position, prompt) VALUES (?, ?, ?)",
            (week_ids["kickoff-week"], position, prompt),
        )

    kickoff_games = [
        ("Game 01", "Team A", "Team B", "Sat Aug 22 12:00 PM", "", "Team B -3.5", "Team B", 20, 24),
        ("Game 02", "Team C", "Team D", "Sat Aug 22 3:30 PM", "", "Team D -1.5", "Team C", 28, 24),
    ]
    week1_games = [
        ("Game 01", "North Carolina", "Tcu", "Sat Aug 29 12:00 PM", "Dublin, Ireland", "Tcu -7.5", "Tcu", 24, 34),
        ("Game 02", "N.C. State", "VIRGINIA", "Sat Aug 29 3:30 PM", "", "VIRGINIA -5.5", "VIRGINIA", 17, 24),
        ("Game 03", "Colorado", "GEORGIA TECH", "Thu Sep 3 8:00 PM", "", "GEORGIA TECH -7.5", "Colorado", 27, 21),
        ("Game 04", "Toledo", "MICHIGAN STATE", "Fri Sep 4 8:00 PM", "", "MICHIGAN STATE -10.5", "MICHIGAN STATE", 16, 28),
        ("Game 05", "Miami", "STANFORD", "Fri Sep 4 9:00 PM", "", "Miami -23.5", "Miami", 35, 13),
        ("Game 06", "Fresno State", "USC", "Fri Sep 4 9:00 PM", "", "USC -22.5", "USC", 20, 42),
        ("Game 07", "East Carolina", "ALABAMA", "Sat Sep 5 12:00 PM", "", "ALABAMA -28.5", "ALABAMA", 10, 38),
        ("Game 08", "Oregon State", "HOUSTON", "Sat Sep 5 12:00 PM", "", "HOUSTON -20.5", "HOUSTON", 14, 30),
        ("Game 09", "North Texas", "INDIANA", "Sat Sep 5 12:00 PM", "", "INDIANA -40.5", "INDIANA", 10, 41),
        ("Game 10", "Boston College", "CINCINNATI", "Sat Sep 5 3:30 PM", "", "CINCINNATI -7.5", "Boston College", 27, 21),
        ("Game 11", "Boise State", "OREGON", "Sat Sep 5 3:30 PM", "", "OREGON -24.5", "OREGON", 17, 38),
        ("Game 12", "Baylor", "AUBURN", "Sat Sep 5 3:30 PM", "", "AUBURN -7.5", "AUBURN", 21, 30),
        ("Game 13", "Missouri State", "TEXAS A&M", "Sat Sep 5 7:00 PM", "", "TEXAS A&M -39.5", "TEXAS A&M", 7, 45),
        ("Game 14", "Clemson", "LSU", "Sat Sep 5 7:30 PM", "", "LSU -9.5", "Clemson", 31, 28),
        ("Game 15", "Western Michigan", "MICHIGAN", "Sat Sep 5 7:30 PM", "", "MICHIGAN -26.5", "MICHIGAN", 9, 34),
        ("Game 16", "Ucla", "CALIFORNIA", "Sat Sep 5 10:30 PM", "", "Ucla -1.5", "CALIFORNIA", 20, 24),
        ("Game 17", "Washington State", "WASHINGTON", "Sun Sep 6 4:00 PM", "APPLE CUP", "WASHINGTON -22.5", "WASHINGTON", 13, 35),
        ("Game 18", "Louisville", "OLE MISS", "Sun Sep 6 4:00 PM", "Nashville, TN", "OLE MISS -6.5", "OLE MISS", 17, 26),
        ("Game 19", "Notre Dame", "Wisconsin", "Sun Sep 6 7:30 PM", "Green Bay, WI", "Notre Dame -20.5", "Notre Dame", 33, 14),
        ("Game 20", "Smu", "FLORIDA STATE", "Mon Sep 7 7:30 PM", "", "Smu -1.5", "FLORIDA STATE", 24, 27),
    ]

    game_ids = {}
    for week_slug, games in (("kickoff-week", kickoff_games), ("week-1", week1_games)):
        for code, away, home, kickoff, site_note, spread, winner, score_away, score_home in games:
            cur = conn.execute(
                """
                INSERT INTO games
                    (week_id, code, away_team, home_team, kickoff, site_note, spread_text, winner, score_away, score_home)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (week_ids[week_slug], code, away, home, kickoff, site_note, spread, winner, score_away, score_home),
            )
            game_ids[(week_slug, code)] = cur.lastrowid

    kickoff_picks = {
        "Scott Entry 1": {"Game 01": "Team B", "Game 02": "Team C", "tb": [44, 47, 0]},
        "Scott Entry 2": {"Game 01": "Team A", "Game 02": "Team C", "tb": [42, 45, 0]},
        "Alex Entry 1": {"Game 01": "Team B", "Game 02": "Team D", "tb": [45, 52, 0]},
        "Alex Entry 2": {"Game 01": "Team B", "Game 02": "Team C", "tb": [43, 49, 0]},
        "Jamie": {"Game 01": "Team A", "Game 02": "Team C", "tb": [41, 49, 0]},
        "Morgan": {"Game 01": "Team B", "Game 02": "Team C", "tb": [46, 48, 0]},
        "Taylor": {"Game 01": "Team B", "Game 02": "Team C", "tb": [40, 46, 0]},
        "Casey": {"Game 01": "Team A", "Game 02": "Team D", "tb": [43, 44, 0]},
    }

    week1_picks = {
        "Scott Entry 1": {
            "Game 01": "TCU", "Game 02": "Virginia", "Game 03": "Colorado", "Game 04": "Michigan State",
            "Game 05": "Miami", "Game 06": "USC", "Game 07": "Alabama", "Game 08": "Houston",
            "Game 09": "Indiana", "Game 10": "Boston College", "Game 11": "Oregon", "Game 12": "Auburn",
            "Game 13": "Texas A&M", "Game 14": "Clemson", "Game 15": "Michigan", "Game 16": "California",
            "Game 17": "Washington", "Game 18": "Ole Miss", "Game 19": "Notre Dame", "Game 20": "Florida State",
            "tb": [58, 43, 48],
        },
        "Scott Entry 2": {
            "Game 01": "North Carolina", "Game 02": "Virginia", "Game 03": "Colorado", "Game 04": "Michigan State",
            "Game 05": "Miami", "Game 06": "USC", "Game 07": "Alabama", "Game 08": "Oregon State",
            "Game 09": "Indiana", "Game 10": "Cincinnati", "Game 11": "Oregon", "Game 12": "Auburn",
            "Game 13": "Texas A&M", "Game 14": "LSU", "Game 15": "Michigan", "Game 16": "California",
            "Game 17": "Washington", "Game 18": "Ole Miss", "Game 19": "Notre Dame", "Game 20": "Florida State",
            "tb": [55, 40, 46],
        },
        "Alex Entry 1": {
            "Game 01": "TCU", "Game 02": "NC State", "Game 03": "Colorado", "Game 04": "Michigan State",
            "Game 05": "Miami", "Game 06": "USC", "Game 07": "Alabama", "Game 08": "Houston",
            "Game 09": "Indiana", "Game 10": "Cincinnati", "Game 11": "Oregon", "Game 12": "Auburn",
            "Game 13": "Texas A&M", "Game 14": "LSU", "Game 15": "Michigan", "Game 16": "UCLA",
            "Game 17": "Washington", "Game 18": "Ole Miss", "Game 19": "Notre Dame", "Game 20": "Florida State",
            "tb": [54, 50, 45],
        },
        "Alex Entry 2": {
            "Game 01": "TCU", "Game 02": "Virginia", "Game 03": "Georgia Tech", "Game 04": "Michigan State",
            "Game 05": "Miami", "Game 06": "USC", "Game 07": "Alabama", "Game 08": "Houston",
            "Game 09": "Indiana", "Game 10": "Boston College", "Game 11": "Oregon", "Game 12": "Baylor",
            "Game 13": "Texas A&M", "Game 14": "Clemson", "Game 15": "Michigan", "Game 16": "California",
            "Game 17": "Washington", "Game 18": "Louisville", "Game 19": "Notre Dame", "Game 20": "Florida State",
            "tb": [51, 44, 52],
        },
        "Jamie": {
            "Game 01": "North Carolina", "Game 02": "Virginia", "Game 03": "Georgia Tech", "Game 04": "Michigan State",
            "Game 05": "Miami", "Game 06": "USC", "Game 07": "Alabama", "Game 08": "Houston",
            "Game 09": "Indiana", "Game 10": "Boston College", "Game 11": "Oregon", "Game 12": "Baylor",
            "Game 13": "Texas A&M", "Game 14": "Clemson", "Game 15": "Michigan", "Game 16": "California",
            "Game 17": "Washington", "Game 18": "Louisville", "Game 19": "Notre Dame", "Game 20": "Florida State",
            "tb": [50, 45, 49],
        },
        "Morgan": {
            "Game 01": "TCU", "Game 02": "Virginia", "Game 03": "Colorado", "Game 04": "Toledo",
            "Game 05": "Miami", "Game 06": "Fresno State", "Game 07": "Alabama", "Game 08": "Houston",
            "Game 09": "Indiana", "Game 10": "Cincinnati", "Game 11": "Oregon", "Game 12": "Auburn",
            "Game 13": "Texas A&M", "Game 14": "LSU", "Game 15": "Michigan", "Game 16": "California",
            "Game 17": "Washington", "Game 18": "Ole Miss", "Game 19": "Wisconsin", "Game 20": "SMU",
            "tb": [47, 41, 50],
        },
    }

    insert_pick_set(conn, week_ids["kickoff-week"], kickoff_picks, entry_ids, game_ids, "kickoff-week")
    insert_pick_set(conn, week_ids["week-1"], week1_picks, entry_ids, game_ids, "week-1")


def insert_pick_set(conn, week_id, pick_map, entry_ids, game_ids, week_slug):
    for display_name, payload in pick_map.items():
        cur = conn.execute(
            """
            INSERT INTO picks (week_id, entry_id, submitted_at, tiebreaker_1, tiebreaker_2, tiebreaker_3)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (week_id, entry_ids[display_name], now_iso(), payload["tb"][0], payload["tb"][1], payload["tb"][2]),
        )
        pick_id = cur.lastrowid
        for game_code, team in payload.items():
            if game_code == "tb":
                continue
            conn.execute(
                "INSERT INTO pick_items (pick_id, game_id, selected_team) VALUES (?, ?, ?)",
                (pick_id, game_ids[(week_slug, game_code)], team),
            )


def sync_reference_weeks(conn):
    week = conn.execute("SELECT id FROM weeks WHERE slug = 'week-1'").fetchone()
    if not week:
        return
    week1_reference = {
        "Game 01": ("North Carolina", "Tcu", "Sat Aug 29 12:00 PM", "Dublin, Ireland", "Tcu -7.5"),
        "Game 02": ("N.C. State", "VIRGINIA", "Sat Aug 29 3:30 PM", "", "VIRGINIA -5.5"),
        "Game 03": ("Colorado", "GEORGIA TECH", "Thu Sep 3 8:00 PM", "", "GEORGIA TECH -7.5"),
        "Game 04": ("Toledo", "MICHIGAN STATE", "Fri Sep 4 8:00 PM", "", "MICHIGAN STATE -10.5"),
        "Game 05": ("Miami", "STANFORD", "Fri Sep 4 9:00 PM", "", "Miami -23.5"),
        "Game 06": ("Fresno State", "USC", "Fri Sep 4 9:00 PM", "", "USC -22.5"),
        "Game 07": ("East Carolina", "ALABAMA", "Sat Sep 5 12:00 PM", "", "ALABAMA -28.5"),
        "Game 08": ("Oregon State", "HOUSTON", "Sat Sep 5 12:00 PM", "", "HOUSTON -20.5"),
        "Game 09": ("North Texas", "INDIANA", "Sat Sep 5 12:00 PM", "", "INDIANA -40.5"),
        "Game 10": ("Boston College", "CINCINNATI", "Sat Sep 5 3:30 PM", "", "CINCINNATI -7.5"),
        "Game 11": ("Boise State", "OREGON", "Sat Sep 5 3:30 PM", "", "OREGON -24.5"),
        "Game 12": ("Baylor", "AUBURN", "Sat Sep 5 3:30 PM", "", "AUBURN -7.5"),
        "Game 13": ("Missouri State", "TEXAS A&M", "Sat Sep 5 7:00 PM", "", "TEXAS A&M -39.5"),
        "Game 14": ("Clemson", "LSU", "Sat Sep 5 7:30 PM", "", "LSU -9.5"),
        "Game 15": ("Western Michigan", "MICHIGAN", "Sat Sep 5 7:30 PM", "", "MICHIGAN -26.5"),
        "Game 16": ("Ucla", "CALIFORNIA", "Sat Sep 5 10:30 PM", "", "Ucla -1.5"),
        "Game 17": ("Washington State", "WASHINGTON", "Sun Sep 6 4:00 PM", "APPLE CUP", "WASHINGTON -22.5"),
        "Game 18": ("Louisville", "OLE MISS", "Sun Sep 6 4:00 PM", "Nashville, TN", "OLE MISS -6.5"),
        "Game 19": ("Notre Dame", "Wisconsin", "Sun Sep 6 7:30 PM", "Green Bay, WI", "Notre Dame -20.5"),
        "Game 20": ("Smu", "FLORIDA STATE", "Mon Sep 7 7:30 PM", "", "Smu -1.5"),
    }
    for code, values in week1_reference.items():
        conn.execute(
            """
            UPDATE games
            SET away_team = ?, home_team = ?, kickoff = ?, site_note = ?, spread_text = ?
            WHERE week_id = ? AND code = ?
            """,
            (*values, week["id"], code),
        )


def parse_cookies(environ):
    jar = cookies.SimpleCookie()
    if environ.get("HTTP_COOKIE"):
        jar.load(environ["HTTP_COOKIE"])
    return jar


def get_current_account(environ, conn):
    jar = parse_cookies(environ)
    morsel = jar.get("pigskin_session")
    if not morsel:
        return None
    account_id = unsign_session(morsel.value)
    if not account_id:
        return None
    return conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()


def get_active_entry_id(environ, conn, account):
    jar = parse_cookies(environ)
    requested = jar.get("pigskin_entry")
    if requested:
        value = requested.value
        valid = conn.execute(
            "SELECT id FROM entries WHERE id = ? AND account_id = ?",
            (value, account["id"]),
        ).fetchone()
        if valid:
            return int(value)
    entry = conn.execute(
        "SELECT id FROM entries WHERE account_id = ? ORDER BY id LIMIT 1",
        (account["id"],),
    ).fetchone()
    return entry["id"] if entry else None


def read_post_data(environ):
    try:
        length = int(environ.get("CONTENT_LENGTH") or "0")
    except ValueError:
        length = 0
    raw = environ["wsgi.input"].read(length).decode("utf-8")
    parsed = urllib.parse.parse_qs(raw, keep_blank_values=True)
    return {key: values[-1] for key, values in parsed.items()}


def redirect(start_response, location, headers=None):
    headers = headers or []
    start_response("302 Found", [("Location", location), *headers])
    return [b""]


def cookie_header(name, value, max_age=None):
    parts = [f"{name}={value}", "Path=/", "HttpOnly", "SameSite=Lax"]
    if COOKIE_SECURE:
      parts.append("Secure")
    if max_age is not None:
      parts.append(f"Max-Age={max_age}")
    return ("Set-Cookie", "; ".join(parts))


def html_response(start_response, body, status="200 OK", headers=None):
    payload = body.encode("utf-8")
    base_headers = [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(payload)))]
    start_response(status, base_headers + (headers or []))
    return [payload]


def text_response(start_response, body, content_type="text/plain; charset=utf-8", status="200 OK"):
    payload = body.encode("utf-8")
    start_response(status, [("Content-Type", content_type), ("Content-Length", str(len(payload)))])
    return [payload]


def serve_static(start_response, filename):
    path = STATIC_DIR / filename
    if not path.exists():
        return text_response(start_response, "Not found", status="404 Not Found")
    content = path.read_bytes()
    mime = "text/css; charset=utf-8" if path.suffix == ".css" else "application/octet-stream"
    start_response("200 OK", [("Content-Type", mime), ("Content-Length", str(len(content)))])
    return [content]


def fetch_current_week(conn):
    week = conn.execute("SELECT * FROM weeks WHERE is_current = 1 LIMIT 1").fetchone()
    if week:
        return week
    return conn.execute("SELECT * FROM weeks ORDER BY id DESC LIMIT 1").fetchone()


def fetch_week(conn, week_id):
    try:
        return conn.execute("SELECT * FROM weeks WHERE id = ?", (int(week_id),)).fetchone()
    except (TypeError, ValueError):
        return None


def form_week(conn, form):
    return fetch_week(conn, form.get("week_id")) or fetch_current_week(conn)


def commissioner_week_url(form):
    week = form.get("week_id", "")
    return f"/commissioner/weekly?week_id={urllib.parse.quote(str(week))}" if fetch_week_id(week) else "/commissioner/weekly"


def bulk_game_count_from_value(value):
    """Keep the bulk builder practical while allowing a full weekly slate."""
    try:
        count = int(value)
    except (TypeError, ValueError):
        return 1
    return min(25, max(1, count))


def bowl_game_count_from_value(value):
    try:
        count = int(value)
    except (TypeError, ValueError):
        return 1
    return min(BOWL_BATCH_LIMIT, max(1, count))


def fetch_week_id(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def fetch_week_tiebreakers(conn, week_id):
    return conn.execute(
        "SELECT * FROM tiebreakers WHERE week_id = ? ORDER BY position",
        (week_id,),
    ).fetchall()


def fetch_week_games(conn, week_id):
    return conn.execute(
        "SELECT * FROM games WHERE week_id = ? ORDER BY display_order, id",
        (week_id,),
    ).fetchall()


def fetch_week_tiebreaker_games(conn, week_id):
    return conn.execute(
        "SELECT * FROM games WHERE week_id = ? AND tiebreaker_position BETWEEN 1 AND 3 ORDER BY tiebreaker_position",
        (week_id,),
    ).fetchall()


def contest_now():
    return datetime.now(CONTEST_TIME_ZONE).replace(tzinfo=None)


def game_kickoff(game):
    kickoff = game["kickoff"]
    try:
        return datetime.fromisoformat(kickoff)
    except ValueError:
        for pattern in ("%a %b %d %I:%M %p",):
            try:
                return datetime.strptime(kickoff, pattern).replace(year=contest_now().year)
            except ValueError:
                pass
    return None


def is_game_locked(game):
    kickoff = game_kickoff(game)
    return contest_now() >= kickoff.replace(second=0, microsecond=0) - timedelta(minutes=1) if kickoff else is_locked_for_legacy_game(game)


def has_game_started(game):
    kickoff = game_kickoff(game)
    return contest_now() >= kickoff if kickoff else is_locked_for_legacy_game(game)


def is_locked_for_legacy_game(game):
    return True


def locked_game_count(games):
    return sum(1 for game in games if is_game_locked(game))


def game_lock_label(game):
    kickoff = game_kickoff(game)
    if not kickoff:
        return "Lock time unavailable"
    return (kickoff - timedelta(minutes=1)).strftime("%a %b %-d at %-I:%M %p")


def game_meta(game):
    kickoff = game["kickoff"]
    try:
        kickoff = datetime.fromisoformat(kickoff).strftime("%a %b %-d %-I:%M %p")
    except ValueError:
        pass
    parts = [kickoff]
    if game["site_note"]:
        parts.append(game["site_note"])
    parts.append(game["spread_text"])
    return " | ".join(part for part in parts if part)


def ranked_team_name(game, side):
    """Return a team name with its optional AP-style poll rank for display."""
    rank = game[f"{side}_rank"]
    team = game[f"{side}_team"]
    return f"#{rank} {team}" if rank else team


def matchup_name(game):
    return f"{ranked_team_name(game, 'away')} at {ranked_team_name(game, 'home')}"


def pick_option_name(game, side):
    """Show the spread on the favorite's actual pick button."""
    favorite_side, spread = line_values(game["spread_text"], game["away_team"], game["home_team"])
    team_name = ranked_team_name(game, side)
    return f"{team_name} -{spread}" if side == favorite_side else team_name


def pick_card_meta(game):
    """Keep pick cards focused on the kickoff details after the line moves into the heading."""
    kickoff = game["kickoff"]
    try:
        kickoff = datetime.fromisoformat(kickoff).strftime("%a %b %-d %-I:%M %p")
    except ValueError:
        pass
    return " | ".join(part for part in (kickoff, game["site_note"]) if part)


def ranked_selection_name(game, selected_team):
    if selected_team == game["away_team"]:
        return ranked_team_name(game, "away")
    if selected_team == game["home_team"]:
        return ranked_team_name(game, "home")
    return selected_team or ""


def poll_rank_options(selected_rank=None):
    return '<option value="">Unranked</option>' + "".join(
        f'<option value="{rank}" {"selected" if rank == selected_rank else ""}>#{rank}</option>'
        for rank in range(1, 26)
    )


def poll_rank_from_form(form, field_name):
    try:
        rank = int((form.get(field_name) or "").strip())
    except ValueError:
        return None
    return rank if 1 <= rank <= 25 else None


def line_values(spread_text, away_team, home_team):
    if spread_text == "Pick 'em":
        return "none", ""
    try:
        favorite, spread = spread_text.rsplit(" -", 1)
        float(spread)
    except (ValueError, AttributeError):
        return "none", ""
    if favorite == away_team:
        return "away", spread
    if favorite == home_team:
        return "home", spread
    return "none", ""


def ats_winner_for_score(game, score_away, score_home):
    """Return the team that covered the spread, or None for an unfinished game/push."""
    if score_away == 0 and score_home == 0:
        return None
    favorite_side, spread_value = line_values(game["spread_text"], game["away_team"], game["home_team"])
    try:
        spread = float(spread_value or 0)
    except ValueError:
        return None
    adjusted_away = score_away - (spread if favorite_side == "away" else 0)
    adjusted_home = score_home - (spread if favorite_side == "home" else 0)
    if adjusted_away == adjusted_home:
        return None
    return game["away_team"] if adjusted_away > adjusted_home else game["home_team"]


def kickoff_input_value(game):
    """Format kickoff values for the browser's date-and-time input when possible."""
    kickoff = game_kickoff(game)
    return kickoff.strftime("%Y-%m-%dT%H:%M") if kickoff else game["kickoff"]


def fetch_account_entries(conn, account_id):
    return conn.execute(
        "SELECT * FROM entries WHERE account_id = ? ORDER BY id",
        (account_id,),
    ).fetchall()


def fetch_accounts_with_entries(conn):
    accounts = conn.execute("SELECT * FROM accounts ORDER BY is_commissioner DESC, name, id").fetchall()
    payload = []
    for account in accounts:
        payload.append(
            {
                "account": account,
                "entries": fetch_account_entries(conn, account["id"]),
            }
        )
    return payload


def fetch_all_weeks(conn):
    return conn.execute("SELECT * FROM weeks ORDER BY id DESC").fetchall()


def fetch_pick_bundle(conn, week_id, entry_id):
    pick = fetch_current_pick(conn, week_id, entry_id)
    selections = {}
    if pick:
        for row in conn.execute(
            "SELECT game_id, selected_team FROM pick_items WHERE pick_id = ?",
            (pick["id"],),
        ).fetchall():
            selections[row["game_id"]] = row["selected_team"]
    return pick, selections


def fetch_current_pick(conn, week_id, entry_id):
    """Return the newest version of an entry's card for a week."""
    return conn.execute(
        """
        SELECT * FROM picks
        WHERE week_id = ? AND entry_id = ?
        ORDER BY submitted_at DESC, id DESC
        LIMIT 1
        """,
        (week_id, entry_id),
    ).fetchone()


def tiebreaker_value(pick, position):
    if not pick:
        return ""
    return pick[f"tiebreaker_{position}"]


def submitted_tiebreaker_value(pick, position):
    """Return a submitted tiebreaker total; blank guesses stay blank."""
    submitted_value = tiebreaker_value(pick, position)
    if submitted_value not in (None, ""):
        return int(submitted_value)
    return None


def normalized_tiebreaker_text(value):
    return re.sub(r"[^a-z0-9]", "", (value or "").lower())


def tiebreaker_actual_total(prompt, games):
    """Find the card game named by a total-points tiebreaker prompt."""
    normalized_prompt = normalized_tiebreaker_text(prompt)
    for game in games:
        away_team = normalized_tiebreaker_text(game["away_team"])
        home_team = normalized_tiebreaker_text(game["home_team"])
        if away_team and home_team and away_team in normalized_prompt and home_team in normalized_prompt:
            return game["score_away"] + game["score_home"]
    return None


def matching_tiebreaker_game(prompt, games):
    """Find the game named by a legacy tiebreaker prompt during migration."""
    normalized_prompt = normalized_tiebreaker_text(prompt)
    for game in games:
        away_team = normalized_tiebreaker_text(game["away_team"])
        home_team = normalized_tiebreaker_text(game["home_team"])
        if away_team and home_team and away_team in normalized_prompt and home_team in normalized_prompt:
            return game
    return None


def set_game_tiebreaker_position(conn, week_id, game_id, position):
    """Keep each tiebreaker slot unique within a weekly card."""
    conn.execute(
        "UPDATE games SET tiebreaker_position = 0 WHERE week_id = ? AND tiebreaker_position = ? AND id != ?",
        (week_id, position, game_id),
    ) if position else None
    conn.execute("UPDATE games SET tiebreaker_position = ? WHERE id = ?", (position, game_id))


def tiebreaker_position_from_form(form, field_name="tiebreaker_position"):
    try:
        position = int(form.get(field_name) or 0)
    except ValueError:
        return 0
    return position if position in {0, 1, 2, 3} else 0


def rank_results(results, sort_key):
    results.sort(key=sort_key)
    previous_key = None
    for position, result in enumerate(results, start=1):
        current_key = sort_key(result)
        if current_key != previous_key:
            rank = position
            previous_key = current_key
        result["rank"] = rank
    return results


def fetch_all_entries(conn):
    return conn.execute(
        """
        SELECT e.*, a.name AS account_name
        FROM entries e
        JOIN accounts a ON a.id = e.account_id
        ORDER BY e.id
        """
    ).fetchall()


def compute_week_results(conn, week_id):
    games = fetch_week_games(conn, week_id)
    tiebreaker_games = {game["tiebreaker_position"]: game for game in fetch_week_tiebreaker_games(conn, week_id)}
    entries = fetch_all_entries(conn)
    pick_rows = conn.execute(
        """
        SELECT p.*, e.display_name
        FROM picks p
        JOIN entries e ON e.id = p.entry_id
        WHERE p.week_id = ?
        ORDER BY p.submitted_at, p.id
        """,
        (week_id,),
    ).fetchall()
    picks_by_entry = {}
    for row in pick_rows:
        picks_by_entry[row["entry_id"]] = row
    active_pick_ids = [row["id"] for row in picks_by_entry.values()]
    item_rows = []
    if active_pick_ids:
        placeholders = ", ".join("?" for _ in active_pick_ids)
        item_rows = conn.execute(
            f"""
            SELECT p.entry_id, pi.game_id, pi.selected_team
            FROM pick_items pi
            JOIN picks p ON p.id = pi.pick_id
            WHERE pi.pick_id IN ({placeholders})
            """,
            active_pick_ids,
        ).fetchall()
    selections = {}
    for row in item_rows:
        selections.setdefault(row["entry_id"], {})[row["game_id"]] = row["selected_team"]
    results = []
    for entry in entries:
        pick = picks_by_entry.get(entry["id"])
        entry_selections = selections.get(entry["id"], {})
        # Only submitted selections can earn points; blank picks are misses.
        wins = 0
        for game in games:
            selected_team = entry_selections.get(game["id"])
            if (
                has_game_started(game)
                and game["winner"]
                and selected_team == game["winner"]
            ):
                wins += 1
        tiebreaker_values = []
        tiebreaker_gaps = []
        for position in range(1, 4):
            game = tiebreaker_games.get(position)
            value = submitted_tiebreaker_value(pick, position) if game else None
            tiebreaker_values.append(value)
            tiebreaker_gaps.append(
                abs((game["score_away"] + game["score_home"]) - value)
                if game and game["winner"] and value is not None else 9999
            )
        tiebreaker_gaps = tuple(tiebreaker_gaps)
        results.append(
            {
                "entry_id": entry["id"],
                "display_name": entry["display_name"],
                "submitted": bool(entry_selections),
                "complete": len(entry_selections) == len(games),
                "wins": wins,
                "total_games": len(games),
                "tb_gap": tiebreaker_gaps[0],
                "tb_gaps": tiebreaker_gaps,
                "tiebreaker_values": tuple(tiebreaker_values),
                "submitted_at": pick["submitted_at"] if pick else None,
            }
        )
    return rank_results(results, lambda item: (-item["wins"], *item["tb_gaps"]))


def compute_previous_rank(conn, current_week_id, entry_id):
    week = conn.execute(
        "SELECT * FROM weeks WHERE id < ? ORDER BY id DESC LIMIT 1",
        (current_week_id,),
    ).fetchone()
    if not week:
        return None
    prior = compute_week_results(conn, week["id"])
    match = next((row for row in prior if row["entry_id"] == entry_id), None)
    return match["rank"] if match else None


def compute_season_results(conn, through_week_id=None, weekly_results_by_week=None):
    if through_week_id is None:
        weeks = conn.execute("SELECT * FROM weeks ORDER BY id").fetchall()
    else:
        weeks = conn.execute("SELECT * FROM weeks WHERE id <= ? ORDER BY id", (through_week_id,)).fetchall()
    entries = fetch_all_entries(conn)
    per_week = {}
    for week in weeks:
        if weekly_results_by_week and week["id"] in weekly_results_by_week:
            per_week[week["id"]] = weekly_results_by_week[week["id"]]
        else:
            per_week[week["id"]] = compute_week_results(conn, week["id"])
    per_week_by_entry = {
        week_id: {result["entry_id"]: result for result in week_results}
        for week_id, week_results in per_week.items()
    }
    standings = []
    for entry in entries:
        row = {
            "entry_id": entry["id"],
            "display_name": entry["display_name"],
            "weekly": [],
            "total": 0,
            "tiebreaker_gaps": [0, 0, 0],
        }
        for week in weeks:
            result = per_week_by_entry[week["id"]].get(entry["id"])
            wins = result["wins"] if result and result["submitted"] else None
            if wins is not None:
                row["total"] += wins
                for index, gap in enumerate(result["tb_gaps"]):
                    if gap != 9999:
                        row["tiebreaker_gaps"][index] += gap
            row["weekly"].append({"label": week["label"], "wins": wins})
        standings.append(row)
    # Season standings use competition ranking by total points only: tied
    # entries share a place, and the next place accounts for every entry ahead.
    return rank_results(standings, lambda item: (-item["total"],))


def compute_previous_season_rank(conn, current_week_id, entry_id):
    prior_week = conn.execute(
        "SELECT id FROM weeks WHERE id < ? ORDER BY id DESC LIMIT 1", (current_week_id,)
    ).fetchone()
    if not prior_week:
        return None
    prior_standings = compute_season_results(conn, prior_week["id"])
    match = next((row for row in prior_standings if row["entry_id"] == entry_id), None)
    return match["rank"] if match else None


def season_rank_movement(current_rank, previous_rank):
    if previous_rank is None:
        return "New", "rank-movement--new", "New"
    if current_rank < previous_rank:
        return "▲", "rank-movement--up", f"Up {previous_rank - current_rank}"
    if current_rank > previous_rank:
        return "▼", "rank-movement--down", f"Down {current_rank - previous_rank}"
    return "●", "rank-movement--steady", "No change"


def build_nav(active):
    links = [
        ("Home", "/"),
        ("Submit Picks", "/picks"),
        ("Leaderboards", "/leaderboard"),
        ("Bowl contest", "/bowl"),
        ("Pick Trends", "/trends"),
        ("Commissioner", "/commissioner"),
    ]
    return "".join(
        f'<a class="main-nav__link{" is-active" if href == active else ""}" href="{href}">{label}</a>'
        for label, href in links
    )


def build_auth_controls(account):
    if not account:
        return '<a class="auth-chip" href="/login">Sign In</a><a class="auth-chip auth-chip--register" href="/register">Register</a>'
    badge = "Commissioner" if account["is_commissioner"] else "Participant"
    return (
        '<details class="account-menu">'
        f'<summary><span class="account-menu__trigger">{esc(account["name"])}</span><span class="account-menu__chevron" aria-hidden="true">+</span></summary>'
        '<div class="account-menu__panel">'
        f'<div class="account-menu__identity"><strong>{esc(account["name"])}</strong><span>{badge}</span></div>'
        '<a class="button button--ghost button--small" href="/account/password">Change password</a>'
        '<a class="button button--ghost button--small" href="/logout">Log Out</a>'
        "</div></details>"
    )


def render_layout(title, body, active, account):
    return f"""<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>{esc(title)}</title>
    <link rel="preconnect" href="https://fonts.googleapis.com" />
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
    <link href="https://fonts.googleapis.com/css2?family=Space+Grotesk:wght@400;500;700&family=Source+Sans+3:wght@400;600;700&display=swap" rel="stylesheet" />
    <link rel="stylesheet" href="/static/styles.css?v=20261202-home-locks" />
  </head>
  <body>
    <div class="site-shell">
      <header class="site-header">
        <a class="brand" href="/">
          <span class="brand__mark">PJ</span>
          <span><strong>Pigskin Junkies</strong><small>College Football Pick'em Contest</small></span>
        </a>
        <nav class="main-nav">{build_nav(active)}</nav>
        <div class="auth-controls">{build_auth_controls(account)}</div>
      </header>
      <main class="page-shell page-shell--single">{body}</main>
    </div>
  </body>
</html>"""


def home_lock_summary(games, empty_message):
    open_games = [game for game in games if not is_game_locked(game) and game_kickoff(game)]
    next_game = min(open_games, key=game_kickoff) if open_games else None
    if next_game:
        return game_lock_label(next_game), matchup_name(next_game), len(open_games)
    return ("All games are locked" if games else "No games scheduled", empty_message, 0)


def bowl_contest_is_primary(conn):
    week = fetch_current_week(conn)
    games = fetch_week_games(conn, week["id"]) if week else []
    return bool(games and all(is_game_locked(game) for game in games)
                and conn.execute("SELECT 1 FROM bowl_games LIMIT 1").fetchone())


def render_home(conn, account):
    week = fetch_current_week(conn)
    games = fetch_week_games(conn, week["id"])
    results = compute_week_results(conn, week["id"])
    next_lock, next_matchup, open_count = home_lock_summary(games, "No open regular-season games")
    bowl_games = conn.execute("SELECT * FROM bowl_games ORDER BY display_order, id").fetchall()
    bowl_lock, bowl_matchup, bowl_open_count = home_lock_summary(bowl_games, "No open bowl games")
    bowl_focus = bowl_contest_is_primary(conn)
    if bowl_focus:
        bowl_leaders = bowl_results(conn)
        top_three = "".join(
            f'<a class="leader-card" href="/bowl"><strong>#{item["rank"]} {esc(item["name"])}</strong><span>{item["score"]} points</span></a>'
            for item in bowl_leaders[:3]
        ) or '<div class="callout">Standings will appear here as entries are submitted.</div>'
        body = f"""
          <section class="hero">
            <div class="hero__copy">
              <p class="eyebrow">College football pick'em</p>
              <h1>Bowl contest is underway.</h1>
              <p class="hero__lede">Make your bowl picks before each kickoff, then follow the standings throughout bowl season.</p>
              <div class="hero__actions">
                <a class="button button--primary" href="/bowl/picks">Open my bowl pick card</a>
                <a class="button button--ghost" href="/bowl">Check bowl leaderboard</a>
              </div>
            </div>
            <aside class="hero__card home-week-card">
              <div class="home-lock-section">
                <p class="hero__card-label">Bowl contest</p>
                <div class="home-week-card__item"><span>Next lock</span><strong>{esc(bowl_lock)}</strong></div>
                <div class="home-week-card__item"><span>Matchup</span><strong>{esc(bowl_matchup)}</strong></div>
                <span class="pill">{bowl_open_count} games still open</span>
              </div>
            </aside>
          </section>
          <section class="panel">
            <div class="section-heading">
              <div><p class="section-label">Bowl contest</p><h2>Bowl leaders</h2></div>
              <a class="button button--ghost button--small" href="/bowl">Full standings</a>
            </div>
            <div class="leader-grid">{top_three}</div>
          </section>
        """
        return render_layout("Pigskin Junkies | Home", body, "/", account)
    headline = f"{week['label']} is ready." if open_count else f"{week['label']} is underway."
    top_three = "".join(
        f'<a class="leader-card" href="/player?entry_id={item["entry_id"]}&week_id={week["id"]}"><strong>#{item["rank"]} {esc(item["display_name"])}</strong><span>{item["wins"]}/{item["total_games"]} correct</span></a>'
        for item in results[:3]
    ) or '<div class="callout">Standings will appear here as entries are submitted.</div>'
    body = f"""
      <section class="hero">
        <div class="hero__copy">
          <p class="eyebrow">College football pick'em</p>
          <h1>{esc(headline)}</h1>
          <p class="hero__lede">Make your picks before each kickoff, then follow the board as the weekend unfolds.</p>
          <div class="hero__actions">
            <a class="button button--primary" href="/picks">Open my pick card</a>
            <a class="button button--ghost" href="/leaderboard">Check Leaderboard</a>
          </div>
        </div>
        <aside class="hero__card home-week-card">
          <div class="home-lock-section">
            <p class="hero__card-label">Regular season</p>
            <strong class="home-week-card__label">{esc(week["label"])}</strong>
            <div class="home-week-card__item"><span>Next lock</span><strong>{esc(next_lock)}</strong></div>
            <div class="home-week-card__item"><span>Matchup</span><strong>{esc(next_matchup)}</strong></div>
            <span class="pill">{open_count} games still open</span>
          </div>
          <div class="home-lock-section">
            <p class="hero__card-label">Bowl contest</p>
            <div class="home-week-card__item"><span>Next lock</span><strong>{esc(bowl_lock)}</strong></div>
            <div class="home-week-card__item"><span>Matchup</span><strong>{esc(bowl_matchup)}</strong></div>
            <span class="pill">{bowl_open_count} games still open</span>
            <a class="home-bowl-link" href="/bowl/picks">Open bowl picks</a>
          </div>
        </aside>
      </section>

      <section class="panel">
        <div class="section-heading">
          <div><p class="section-label">This week</p><h2>{esc(week["label"])} leaders</h2></div>
          <a class="button button--ghost button--small" href="/leaderboard">Full standings</a>
        </div>
        <div class="leader-grid">{top_three}</div>
      </section>
    """
    return render_layout("Pigskin Junkies | Home", body, "/", account)


def render_login(conn, account, error="", next_page=""):
    if account:
        target = "/commissioner" if next_page == "commissioner" and account["is_commissioner"] else "/picks"
        cta = "Go to commissioner page" if target == "/commissioner" else "Go to your picks"
        body = f"""
        <section class="page-hero"><div><p class="eyebrow">Participant access</p><h1>Sign in to make your picks</h1></div></section>
        <section class="auth-layout">
          <article class="panel">
            <div class="empty-state">
              <div class="account-banner"><div><strong>{esc(account["name"])}</strong><div class="helper-copy">{esc(account["email"])}</div></div><span class="pill">Signed in</span></div>
              <a class="button button--primary" href="{target}">{cta}</a>
            </div>
          </article>
        </section>
        """
        return render_layout("Pigskin Junkies | Sign In", body, "", account)

    callout = "Sign in with a commissioner account to manage games, scores, and standings." if next_page == "commissioner" else "Sign in to load and save only your own contest entries."
    error_html = f'<div class="alert alert--error">{esc(error)}</div>' if error else ""
    hidden = f'<input type="hidden" name="next" value="{esc(next_page)}" />' if next_page else ""
    body = f"""
      <section class="page-hero page-hero--compact"><div><p class="eyebrow">Pigskin Junkies</p><h1>Sign in to make your picks</h1></div></section>
      <section class="auth-layout auth-layout--narrow">
        <article class="panel">
          {error_html}
          <form class="form-card" method="post" action="/login">
            {hidden}
            <label>Email<input type="email" name="email" autocomplete="username" placeholder="you@example.com" required /></label>
            <label>Password<input type="password" name="password" autocomplete="current-password" placeholder="Enter your contest password" required /></label>
            <div class="helper-copy">{esc(callout)}</div>
            <div class="pick-actions"><button class="button button--primary" type="submit">Sign in</button><a class="button button--ghost" href="/register">Register for the contest</a></div>
          </form>
        </article>
      </section>
    """
    return render_layout("Pigskin Junkies | Sign In", body, "", account)


def render_registration(account, error=""):
    error_html = f'<div class="alert alert--error">{esc(error)}</div>' if error else ""
    body = f"""
      <section class="page-hero page-hero--compact"><div><p class="eyebrow">Pigskin Junkies</p><h1>Register for the contest</h1><p class="hero__lede">Use the shared registration code to create your own private account and entry.</p></div></section>
      <section class="auth-layout auth-layout--narrow">
        <article class="panel">
          {error_html}
          <form class="form-card" method="post" action="/register">
            <label>Contest registration code<input type="password" name="registration_password" autocomplete="off" placeholder="Enter the code shared by the commissioners" required /></label>
            <label>Your name<input type="text" name="name" autocomplete="name" placeholder="Your name" required /></label>
            <label>Email<input type="email" name="email" autocomplete="email" placeholder="you@example.com" required /></label>
            <label>Create a private password<input type="password" name="password" autocomplete="new-password" minlength="8" placeholder="At least 8 characters" required /></label>
            <label>Confirm private password<input type="password" name="confirm_password" autocomplete="new-password" minlength="8" required /></label>
            <label>Entry name<input type="text" name="entry_one" placeholder="Name shown on the leaderboard" required /></label>
            <label>Second entry name <span class="helper-copy">(optional)</span><input type="text" name="entry_two" placeholder="Leave blank if you only have one entry" /></label>
            <div class="callout">The registration code only allows contest members to sign up. Your private password is only known to you and is used for future sign-ins.</div>
            <div class="pick-actions"><button class="button button--primary" type="submit">Create my account</button><a class="button button--ghost" href="/login">Back to sign in</a></div>
          </form>
        </article>
      </section>
    """
    return render_layout("Pigskin Junkies | Register", body, "", account)


def render_change_password(account, error="", message=""):
    error_html = f'<div class="alert alert--error">{esc(error)}</div>' if error else ""
    message_html = f'<div class="alert alert--success">{esc(message)}</div>' if message else ""
    body = f"""
      <section class="page-hero"><div><p class="eyebrow">Account security</p><h1>Change your password</h1></div></section>
      <section class="auth-layout">
        <article class="panel">
          <p class="section-label">Private account details</p>
          <h2>Choose a password only you know</h2>
          {error_html}
          {message_html}
          <form class="form-card" method="post" action="/account/password">
            <label>Current password<input type="password" name="current_password" autocomplete="current-password" required /></label>
            <label>New password<input type="password" name="new_password" autocomplete="new-password" minlength="8" required /></label>
            <label>Confirm new password<input type="password" name="confirm_password" autocomplete="new-password" minlength="8" required /></label>
            <div class="callout">Use at least 8 characters. After you save it, commissioners cannot view your new password.</div>
            <div class="pick-actions"><button class="button button--primary" type="submit">Save new password</button></div>
          </form>
        </article>
        <article class="panel">
          <p class="section-label">Your login</p>
          <h2>Keep your entry secure</h2>
          <div class="stack">
            <div class="summary-card"><strong>{esc(account["name"])}</strong><span>{esc(account["email"])}</span></div>
            <div class="summary-card"><strong>Temporary passwords</strong><span>Replace the password given to you by a commissioner as soon as you sign in.</span></div>
          </div>
        </article>
      </section>
    """
    return render_layout("Pigskin Junkies | Change Password", body, "", account)


def render_delete_account_confirmation(account, target):
    body = f"""
      <section class="page-hero"><div><p class="eyebrow">Account removal</p><h1>Delete {esc(target["name"])}?</h1></div></section>
      <section class="auth-layout">
        <article class="panel">
          <p class="section-label">Confirmation required</p>
          <h2>This action cannot be undone</h2>
          <div class="alert alert--error">Deleting this account will permanently remove its entries and all submitted picks.</div>
          <div class="summary-card"><strong>{esc(target["name"])}</strong><span>{esc(target["email"])}</span></div>
          <form class="pick-actions" method="post" action="/commissioner/account/delete">
            <input type="hidden" name="account_id" value="{target["id"]}" />
            <input type="hidden" name="confirm_delete" value="yes" />
            <button class="button button--danger" type="submit">Yes, permanently delete this account</button>
            <a class="button button--ghost" href="/commissioner/participants">Cancel and keep account</a>
          </form>
        </article>
      </section>
    """
    return render_layout("Pigskin Junkies | Confirm Account Deletion", body, "/commissioner", account)


def render_delete_entry_confirmation(account, entry):
    body = f"""
      <section class="page-hero"><div><p class="eyebrow">Entry removal</p><h1>Delete {esc(entry["display_name"])}?</h1></div></section>
      <section class="auth-layout">
        <article class="panel">
          <p class="section-label">Confirmation required</p>
          <h2>This action cannot be undone</h2>
          <div class="alert alert--error">Deleting this entry removes its picks and standings history. The participant account for {esc(entry["account_name"])} will remain active.</div>
          <div class="summary-card"><strong>{esc(entry["display_name"])}</strong><span>{esc(entry["account_name"])}</span></div>
          <form class="pick-actions" method="post" action="/commissioner/entry/delete">
            <input type="hidden" name="entry_id" value="{entry["id"]}" />
            <input type="hidden" name="confirm_delete" value="yes" />
            <button class="button button--danger" type="submit">Yes, permanently delete this entry</button>
            <a class="button button--ghost" href="/commissioner/participants">Cancel and keep entry</a>
          </form>
        </article>
      </section>
    """
    return render_layout("Pigskin Junkies | Confirm Entry Deletion", body, "/commissioner", account)


def render_delete_week_confirmation(account, week):
    body = f"""
      <section class="page-hero"><div><p class="eyebrow">Week removal</p><h1>Delete {esc(week["label"])}?</h1></div></section>
      <section class="auth-layout">
        <article class="panel">
          <p class="section-label">Confirmation required</p>
          <h2>This action cannot be undone</h2>
          <div class="alert alert--error">Deleting a week permanently removes its games, picks, tiebreakers, and results from the contest.</div>
          <div class="summary-card"><strong>{esc(week["label"])}</strong><span>{esc(week["slug"])}</span></div>
          <form class="pick-actions" method="post" action="/commissioner/week/delete">
            <input type="hidden" name="week_id" value="{week["id"]}" />
            <input type="hidden" name="confirm_delete" value="yes" />
            <button class="button button--danger" type="submit">Yes, permanently delete this week</button>
            <a class="button button--ghost" href="/commissioner/weeks">Cancel and keep week</a>
          </form>
        </article>
      </section>
    """
    return render_layout("Pigskin Junkies | Confirm Week Deletion", body, "/commissioner", account)


def render_delete_game_confirmation(account, game):
    body = f"""
      <section class="page-hero"><div><p class="eyebrow">Game removal</p><h1>Delete {esc(game["code"])}?</h1></div></section>
      <section class="auth-layout">
        <article class="panel">
          <p class="section-label">Confirmation required</p>
          <h2>This action cannot be undone</h2>
          <div class="alert alert--error">Deleting this game permanently removes every participant pick made for it. The remaining games will be renumbered automatically.</div>
          <div class="summary-card"><strong>{esc(matchup_name(game))}</strong><span>{esc(game_meta(game))}</span></div>
          <form class="pick-actions" method="post" action="/commissioner/game/delete/{game["id"]}">
            <input type="hidden" name="confirm_delete" value="yes" />
            <button class="button button--danger" type="submit">Yes, permanently delete this game</button>
            <a class="button button--ghost" href="/commissioner/weekly?week_id={game["week_id"]}">Cancel and keep game</a>
          </form>
        </article>
      </section>
    """
    return render_layout("Pigskin Junkies | Confirm Game Deletion", body, "/commissioner", account)


def render_commissioner(conn, account, section="dashboard", week_id=None, bulk_game_count=1):
    if not account:
        return None, redirect  # sentinel handled by caller
    if not account["is_commissioner"]:
        body = """
          <section class="page-hero"><div><p class="eyebrow">Commissioner view</p><h1>Weekly setup and score control</h1></div></section>
          <section class="panel">
            <div class="empty-state">
              <div class="callout">This page is reserved for commissioner accounts.</div>
              <a class="button button--primary" href="/picks">Go to your picks</a>
            </div>
          </section>
        """
        return render_layout("Pigskin Junkies | Commissioner", body, "/commissioner", account), None

    week = fetch_week(conn, week_id) or fetch_current_week(conn)
    bulk_game_count = bulk_game_count_from_value(bulk_game_count)
    games = fetch_week_games(conn, week["id"])
    results = compute_week_results(conn, week["id"])
    accounts_with_entries = fetch_accounts_with_entries(conn)
    weeks = fetch_all_weeks(conn)
    submitted_count = sum(1 for item in results if item["complete"])
    games_open_for_picks = [game for game in games if not is_game_locked(game)]
    missing = []
    for item in results:
        _, selections = fetch_pick_bundle(conn, week["id"], item["entry_id"])
        remaining_picks = sum(1 for game in games_open_for_picks if game["id"] not in selections)
        if remaining_picks:
            missing.append((item, remaining_picks))
    missing_cards = [
        f'<div class="missing-player"><strong>{esc(item["display_name"])}</strong><span>{remaining} open {"pick" if remaining == 1 else "picks"} remaining</span></div>'
        for item, remaining in missing
    ]
    if not missing_cards:
        missing_html = '<div class="missing-player"><strong>Everyone is in</strong><span>No follow-up needed</span></div>'
    elif len(missing_cards) <= 8:
        missing_html = "".join(missing_cards)
    else:
        remaining_count = len(missing_cards) - 8
        entry_word = "entry" if remaining_count == 1 else "entries"
        missing_html = (
            "".join(missing_cards[:8])
            + f'<details class="missing-entries-details"><summary>Show {remaining_count} more {entry_word}</summary>'
            + '<div class="stack compact-stack">'
            + "".join(missing_cards[8:])
            + "</div></details>"
        )
    game_rows = []
    for game in games:
        game_rows.append(
            "<tr>"
            f"<td>{esc(game['code'])}</td>"
            f"<td><strong>{esc(ranked_team_name(game, 'away'))}</strong> at <strong>{esc(ranked_team_name(game, 'home'))}</strong></td>"
            f"<td>{esc(game_meta(game))}</td>"
            f"<td>{esc(game['spread_text'])}</td>"
            f'<td><div class="summary-row"><input form="commissioner-save-form" class="score-input" type="number" inputmode="numeric" pattern="[0-9]*" min="0" onfocus="if (this.value === \'0\') this.select()" aria-label="{esc(game["away_team"])} final score" name="score_away_{game["id"]}" value="{game["score_away"]}" /><input form="commissioner-save-form" class="score-input" type="number" inputmode="numeric" pattern="[0-9]*" min="0" onfocus="if (this.value === \'0\') this.select()" aria-label="{esc(game["home_team"])} final score" name="score_home_{game["id"]}" value="{game["score_home"]}" /></div></td>'
            f'''<td><div class="game-row-actions"><a class="button button--ghost button--small" href="/commissioner/game/{game["id"]}/edit">Edit</a>
              <form method="post" action="/commissioner/game/move/{game["id"]}"><button class="button button--ghost button--small" type="submit" name="direction" value="earlier" {"disabled" if game == games[0] else ""}>Up</button></form>
              <form method="post" action="/commissioner/game/move/{game["id"]}"><button class="button button--ghost button--small" type="submit" name="direction" value="later" {"disabled" if game == games[-1] else ""}>Down</button></form>
              <form method="post" action="/commissioner/game/delete/{game["id"]}"><button class="button button--danger button--small" type="submit">Delete</button></form>
            </div></td>'''
            "</tr>"
        )
    account_rows = []
    account_mobile_cards = []
    for item in accounts_with_entries:
        managed = item["account"]
        entries_html = "".join(
            f'''<div class="entry-pill entry-pill--manageable"><span>{esc(entry["display_name"])}</span>
              <form method="post" action="/commissioner/entry/delete"><input type="hidden" name="entry_id" value="{entry["id"]}" />
                <button class="entry-pill__delete" type="submit" aria-label="Delete {esc(entry["display_name"])} entry">Delete</button></form></div>'''
            for entry in item["entries"]
        ) or '<div class="entry-pill">No entries</div>'
        account_actions = f'''
          <details class="manage-details">
            <summary>Manage account</summary>
            <form class="inline-form" method="post" action="/commissioner/account/update">
              <input type="hidden" name="account_id" value="{managed["id"]}" />
              <label>Name<input type="text" name="name" value="{esc(managed["name"])}" required /></label>
              <label>Email<input type="email" name="email" value="{esc(managed["email"])}" required /></label>
              <label>New password<input type="text" name="password" placeholder="Leave blank to keep current" /></label>
              <label class="checkbox-row"><input type="checkbox" name="is_commissioner" value="1" {'checked' if managed["is_commissioner"] else ''} /> Commissioner</label>
              <button class="button button--ghost button--small" type="submit">Save account</button>
            </form>
            <form class="inline-form inline-form--compact" method="post" action="/commissioner/entry/add">
              <input type="hidden" name="account_id" value="{managed["id"]}" />
              <label>New entry name<input type="text" name="display_name" placeholder="Add another entry" required /></label>
              <button class="button button--ghost button--small" type="submit">Add entry</button>
            </form>
            <form class="inline-form inline-form--compact" method="post" action="/commissioner/account/delete">
              <input type="hidden" name="account_id" value="{managed["id"]}" />
              <button class="button button--danger button--small" type="submit" {'disabled title="You cannot delete the account you are currently using."' if managed["id"] == account["id"] else ''}>Delete account</button>
            </form>
          </details>'''
        account_rows.append(
            f"""
            <tr>
              <td>{esc(managed["name"])}</td>
              <td>{esc(managed["email"])}</td>
              <td>{'Commissioner' if managed["is_commissioner"] else 'Participant'}</td>
              <td><div class="entry-pill-wrap">{entries_html}</div></td>
              <td>{account_actions}</td>
            </tr>
            """
        )
        account_mobile_cards.append(
            f'''<article class="commissioner-account-card">
              <div class="commissioner-account-card__heading"><strong>{esc(managed["name"])}</strong><span class="pill">{'Commissioner' if managed["is_commissioner"] else 'Participant'}</span></div>
              <span class="commissioner-account-card__email">{esc(managed["email"])}</span>
              <div><small>Entries</small><div class="entry-pill-wrap">{entries_html}</div></div>
              {account_actions}
            </article>'''
        )
    week_rows = []
    week_mobile_cards = []
    for listed_week in weeks:
        delete_control = (
            '<span class="helper-copy">Current week</span>'
            if listed_week["is_current"] else
            f'''<form method="post" action="/commissioner/week/delete"><input type="hidden" name="week_id" value="{listed_week["id"]}" />
              <button class="button button--danger button--small" type="submit">Delete</button></form>'''
        )
        week_rows.append(
            "<tr>"
            f"<td>{esc(listed_week['label'])}</td>"
            f"<td>{esc(listed_week['slug'])}</td>"
            f"<td>{'Current' if listed_week['is_current'] else ''}</td>"
            f"<td>{delete_control}</td>"
            "</tr>"
        )
        week_mobile_cards.append(
            f'''<article class="commissioner-week-card">
              <div class="commissioner-week-card__heading"><strong>{esc(listed_week["label"])}</strong><span class="pill">{'Current' if listed_week["is_current"] else 'Upcoming'}</span></div>
              <span><small>Identifier</small>{esc(listed_week["slug"])}</span>
              {delete_control}
            </article>'''
        )
    next_game_number = len(games) + 1
    team_datalist = '<datalist id="ncaa-team-options">' + ''.join(
        f'<option value="{esc(team)}"></option>' for team in NCAA_TEAMS
    ) + "</datalist>"
    bulk_game_count_options = "".join(
        f'<option value="{count}" {"selected" if count == bulk_game_count else ""}>{count}</option>'
        for count in range(1, 26)
    )
    bulk_game_cards = "".join(
        f'''
          <fieldset class="bulk-game-card">
            <legend>Game {next_game_number + index - 1:02d}</legend>
            <div class="game-builder-grid">
              <label>Away team<input list="ncaa-team-options" name="game_{index}_away_team" placeholder="Start typing a team" required /></label>
              <label>Away rank<select name="game_{index}_away_rank">{poll_rank_options()}</select></label>
              <label>Home team<input list="ncaa-team-options" name="game_{index}_home_team" placeholder="Start typing a team" required /></label>
              <label>Home rank<select name="game_{index}_home_rank">{poll_rank_options()}</select></label>
              <label>Kickoff<input type="datetime-local" name="game_{index}_kickoff" required /></label>
              <label>Location or note<input type="text" name="game_{index}_site_note" placeholder="Example: Atlanta, GA or neutral site" /></label>
              <label>Favorite<select name="game_{index}_favorite_side"><option value="away">Away team</option><option value="home" selected>Home team</option><option value="none">Pick 'em</option></select></label>
              <label>Favorite by<input type="number" inputmode="decimal" min="0" step="0.5" name="game_{index}_spread" placeholder="Example: 3.5" /></label>
              <label>Tiebreaker<select name="game_{index}_tiebreaker_position"><option value="0" selected>Not a tiebreaker</option><option value="1">Tiebreaker 1</option><option value="2">Tiebreaker 2</option><option value="3">Tiebreaker 3</option></select></label>
            </div>
          </fieldset>'''
        for index in range(1, bulk_game_count + 1)
    )
    weekly_section = f"""
      <section class="dashboard-grid commissioner-weekly-grid">
        <article class="panel">
          <div class="section-heading"><div><p class="section-label">Weekly setup</p><h2>Week settings and results</h2></div></div>
          <form id="commissioner-save-form" class="form-card" method="post" action="/commissioner/save">
            <input type="hidden" name="week_id" value="{week['id']}" />
            <div class="form-row">
              <label>Week label<input type="text" name="week_label" value="{esc(week['label'])}" /></label>
            </div>
            <div class="callout">Assign tiebreakers directly to games below. Each designated game asks participants for its total points on the same pick card.</div>
          </form>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Game</th><th>Matchup</th><th>Kickoff</th><th>Spread</th><th>Final score</th><th>Manage</th></tr></thead>
              <tbody>{''.join(game_rows)}</tbody>
            </table>
          </div>
          <button form="commissioner-save-form" class="button button--primary" type="submit">Save contest updates</button>
        </article>
        <article class="panel">
          <p class="section-label">Operations</p><h2>Who still needs to pick?</h2>
          <div class="stack compact-stack">{missing_html}</div>
        </article>
      </section>
      <section class="panel game-builder-panel">
        <div class="section-heading"><div><p class="section-label">Game builder</p><h2>Build matchups for {esc(week['label'])}</h2></div><span class="badge">Next: Game {next_game_number:02d}</span></div>
        <div class="callout">Choose how many games to enter, then save the complete slate at once. Choose from the NCAA team suggestions or type any custom team name.</div>
        {team_datalist}
        <form class="bulk-game-count" method="get" action="/commissioner/weekly">
          <input type="hidden" name="week_id" value="{week['id']}" />
          <label>Games to add now<select name="bulk_game_count">{bulk_game_count_options}</select></label>
          <button class="button button--ghost button--small" type="submit">Build entry form</button>
        </form>
        <form class="form-card bulk-game-form" method="post" action="/commissioner/game/bulk-add">
          <input type="hidden" name="week_id" value="{week['id']}" />
          <input type="hidden" name="bulk_game_count" value="{bulk_game_count}" />
          {bulk_game_cards}
          <div class="pick-actions"><button class="button button--primary" type="submit">Add {bulk_game_count} game{"s" if bulk_game_count != 1 else ""} to {esc(week['label'])}</button></div>
        </form>
      </section>
    """

    participants_section = f"""
      <section class="panel">
        <div class="section-heading"><div><p class="section-label">Accounts and entries</p><h2>Participant management</h2></div></div>
        <div class="table-wrap participants-desktop-table">
          <table>
            <thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Entries</th><th>Manage</th></tr></thead>
            <tbody>{''.join(account_rows)}</tbody>
          </table>
        </div>
        <div class="commissioner-mobile-list">{''.join(account_mobile_cards)}</div>
        <details class="commissioner-disclosure panel-subsection">
          <summary>Add participant</summary>
          <form class="form-card" method="post" action="/commissioner/account/add">
            <div class="form-row">
              <label>Name<input type="text" name="name" required /></label>
              <label>Email<input type="email" name="email" required /></label>
            </div>
            <div class="form-row">
              <label>Password<input type="text" name="password" required /></label>
              <label>Primary entry name<input type="text" name="entry_one" required /></label>
            </div>
            <div class="form-row">
              <label>Optional second entry<input type="text" name="entry_two" /></label>
              <label class="checkbox-row"><input type="checkbox" name="is_commissioner" value="1" /> Commissioner account</label>
            </div>
            <button class="button button--primary" type="submit">Create account</button>
          </form>
        </details>
        <details class="commissioner-disclosure panel-subsection">
          <summary>Import participant list</summary>
          <form class="form-card" method="post" action="/commissioner/account/import">
            <div class="callout">Use columns: <code>name,email,password,entry_one,entry_two,is_commissioner</code>. Leave <code>entry_two</code> blank for single-entry participants.</div>
            <label>CSV data
              <textarea name="csv_data" rows="10" class="input-textarea" placeholder="name,email,password,entry_one,entry_two,is_commissioner&#10;Jane,jane@example.com,temp-pass,Jane Entry 1,Jane Entry 2,false"></textarea>
            </label>
            <button class="button button--ghost" type="submit">Import accounts</button>
          </form>
        </details>
      </section>
    """

    weeks_section = f"""
      <section class="panel">
        <div class="section-heading"><div><p class="section-label">Week management</p><h2>Current and upcoming weeks</h2></div></div>
        <form class="form-card" method="post" action="/commissioner/week/select">
          <label>Current week
            <select name="week_id">
              {''.join(f'<option value="{listed_week["id"]}" {"selected" if listed_week["id"] == week["id"] else ""}>{esc(listed_week["label"])}</option>' for listed_week in weeks)}
            </select>
          </label>
          <button class="button button--primary" type="submit">Make current week</button>
        </form>
        <div class="table-wrap weeks-desktop-table">
          <table>
            <thead><tr><th>Week</th><th>Slug</th><th>Status</th><th>Manage</th></tr></thead>
            <tbody>{''.join(week_rows)}</tbody>
          </table>
        </div>
        <div class="commissioner-mobile-list">{''.join(week_mobile_cards)}</div>
        <div class="section-heading panel-subsection"><div><p class="section-label">New week</p><h2>Start the next slate</h2></div></div>
        <form id="new-week" class="form-card" method="post" action="/commissioner/week/add">
          <div class="form-row">
            <label>Week label<input type="text" name="label" placeholder="Week 2" required /></label>
            <label>Slug<input type="text" name="slug" placeholder="week-2" required /></label>
          </div>
          <div class="callout">New weeks begin with a blank game slate and become the active week automatically. Add the new matchups from Weekly Setup.</div>
          <label class="checkbox-row"><input type="checkbox" name="keep_current" value="1" /> Keep the current week active while I build this one for later</label>
          <button class="button button--primary" type="submit">Create new week</button>
        </form>
      </section>
    """

    workspace_nav = """
      <nav class="commissioner-workspace-nav" aria-label="Commissioner workspaces">
        <a class="button button--ghost button--small" href="/commissioner">Overview</a>
        <a class="button button--ghost button--small" href="/commissioner/weekly">Weekly setup</a>
        <a class="button button--ghost button--small" href="/commissioner/picks">Manage picks</a>
        <a class="button button--ghost button--small" href="/commissioner/tracker">Pick tracker</a>
        <a class="button button--ghost button--small" href="/commissioner/participants">Participants</a>
        <a class="button button--ghost button--small" href="/commissioner/weeks">Weeks</a>
      </nav>
    """

    if section == "weekly":
        body = f"""
          <section class="page-hero"><div><p class="eyebrow">Commissioner workspace</p><h1>{esc(week['label'])} setup</h1></div><div class="page-hero__actions"><span class="pill">{submitted_count} of {len(results)} entries received</span><span class="pill pill--accent">{len(games) - locked_game_count(games)} games still open</span></div></section>
          {workspace_nav}
          <form class="week-switcher" method="get" action="/commissioner/weekly">
            <label>Build or review a week
              <select name="week_id">
                {''.join(f'<option value="{listed_week["id"]}" {"selected" if listed_week["id"] == week["id"] else ""}>{esc(listed_week["label"])}{" (current)" if listed_week["is_current"] else ""}</option>' for listed_week in weeks)}
              </select>
            </label>
            <button class="button button--primary button--small" type="submit">Open week</button>
            <span>This only changes the commissioner workspace. It does not change the public contest week.</span>
          </form>
          {weekly_section}
        """
    elif section == "participants":
        body = f"""
          <section class="page-hero"><div><p class="eyebrow">Commissioner workspace</p><h1>Participants and entries</h1></div><div class="page-hero__actions"><span class="pill">{len(accounts_with_entries)} accounts</span></div></section>
          {workspace_nav}{participants_section}
        """
    elif section == "tracker":
        return render_commissioner_pick_tracker(conn, account, week_id), None
    elif section == "weeks":
        body = f"""
          <section class="page-hero"><div><p class="eyebrow">Commissioner workspace</p><h1>Contest weeks</h1></div><div class="page-hero__actions"><span class="pill">{len(weeks)} weeks configured</span></div></section>
          {workspace_nav}{weeks_section}
        """
    else:
        body = f"""
      <section class="page-hero">
        <div><p class="eyebrow">Commissioner view</p><h1>Contest control center</h1></div>
        <div class="page-hero__actions">
          <span class="pill">{submitted_count} of {len(results)} entries received</span>
          <span class="pill pill--accent">{len(games) - locked_game_count(games)} games still open</span>
        </div>
      </section>
      <section class="commissioner-hub">
        <a class="commissioner-hub__card" href="/commissioner/weekly"><p class="section-label">Weekly setup</p><h2>{esc(week['label'])}</h2><span>Update lock time, tiebreakers, game results, and follow up on missing picks.</span><strong>Open weekly setup</strong></a>
        <a class="commissioner-hub__card" href="/commissioner/picks"><p class="section-label">Manage picks</p><h2>{submitted_count} submitted</h2><span>Enter missing selections, make corrections, and post picks received from participants.</span><strong>Manage participant picks</strong></a>
        <a class="commissioner-hub__card" href="/commissioner/tracker"><p class="section-label">Pick tracker</p><h2>View all picks</h2><span>Scan every entry by game and quickly identify who still needs a reminder.</span><strong>Open pick tracker</strong></a>
        <a class="commissioner-hub__card" href="/commissioner/participants"><p class="section-label">Participants</p><h2>{len(accounts_with_entries)} accounts</h2><span>Create, update, and organize participant accounts and their entries.</span><strong>Manage participants</strong></a>
        <a class="commissioner-hub__card" href="/commissioner/weeks"><p class="section-label">Weeks</p><h2>{len(weeks)} configured</h2><span>Switch the active contest week or create the next one when ready.</span><strong>Manage weeks</strong></a>
        <a class="commissioner-hub__card" href="/commissioner/bowl"><p class="section-label">Bowl contest</p><h2>Bowl setup</h2><span>Build the bowl slate separately from the regular season.</span><strong>Manage bowl games</strong></a>
      </section>
    """
    return render_layout("Pigskin Junkies | Commissioner", body, "/commissioner", account), None


def add_bowl_game(conn, form):
    values = game_values_from_form(form)
    try:
        points = int(form.get("points", ""))
        datetime.fromisoformat(values["kickoff"] if values else "")
    except (TypeError, ValueError):
        return False
    if not values or points not in (1, 2, 3, 5, 7):
        return False
    championship = 1 if form.get("is_championship") == "1" else 0
    if championship and conn.execute("SELECT 1 FROM bowl_games WHERE is_championship = 1").fetchone():
        return False
    order = conn.execute("SELECT COALESCE(MAX(display_order), 0) + 1 FROM bowl_games").fetchone()[0]
    conn.execute(
        """INSERT INTO bowl_games (away_team, home_team, away_rank, home_rank, kickoff,
            site_note, spread_text, points, display_order, is_championship)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (values["away_team"], values["home_team"], values["away_rank"], values["home_rank"],
         values["kickoff"], values["site_note"], values["spread_text"], points, order, championship),
    )
    conn.commit()
    return True


def add_bulk_bowl_games(conn, form):
    try:
        count = int(form.get("bulk_game_count", ""))
    except (TypeError, ValueError):
        return False
    if not 1 <= count <= BOWL_BATCH_LIMIT:
        return False
    games = []
    for index in range(1, count + 1):
        prefix = f"game_{index}_"
        values = game_values_from_form(form, prefix)
        try:
            points = int(form.get(prefix + "points", ""))
            datetime.fromisoformat(values["kickoff"] if values else "")
        except (TypeError, ValueError):
            return False
        if not values or points not in (1, 2, 3, 5, 7):
            return False
        games.append((values, points, int(form.get(prefix + "is_championship") == "1")))
    championship_count = sum(game[2] for game in games)
    if championship_count > 1 or (championship_count and conn.execute(
        "SELECT 1 FROM bowl_games WHERE is_championship = 1"
    ).fetchone()):
        return False
    try:
        with conn:
            order = conn.execute("SELECT COALESCE(MAX(display_order), 0) + 1 FROM bowl_games").fetchone()[0]
            for values, points, championship in games:
                conn.execute("""INSERT INTO bowl_games (away_team, home_team, away_rank, home_rank,
                    kickoff, site_note, spread_text, points, display_order, is_championship)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (values["away_team"], values["home_team"], values["away_rank"], values["home_rank"],
                     values["kickoff"], values["site_note"], values["spread_text"], points, order, championship))
                order += 1
    except sqlite3.IntegrityError:
        return False
    return True


def update_bowl_game(conn, game_id, form):
    game = conn.execute("SELECT * FROM bowl_games WHERE id = ?", (game_id,)).fetchone()
    values = game_values_from_form(form)
    try:
        points = int(form.get("points", ""))
        datetime.fromisoformat(values["kickoff"] if values else "")
        scores = tuple(None if not (form.get(key) or "").strip() else int(form[key])
                       for key in ("score_away", "score_home"))
        yards = tuple(None if not (form.get(key) or "").strip() else int(form[key])
                      for key in ("passing_yards", "rushing_yards"))
    except (TypeError, ValueError):
        return "Check the game details and enter whole, nonnegative scores and yards."
    if (not game or not values or points not in (1, 2, 3, 5, 7)
            or any(value is not None and value < 0 for value in scores + yards)
            or ((scores[0] is None) != (scores[1] is None))):
        return "Check the game details and enter both final scores or leave both blank."
    teams_changed = (game["away_team"], game["home_team"]) != (values["away_team"], values["home_team"])
    if teams_changed and conn.execute("SELECT 1 FROM bowl_picks WHERE game_id = ? LIMIT 1", (game_id,)).fetchone():
        return "Teams cannot be changed after picks have been submitted for this game."
    winner = ats_winner_for_score(values, *scores) if scores[0] is not None else None
    conn.execute("""UPDATE bowl_games SET away_team=?, home_team=?, away_rank=?, home_rank=?,
        kickoff=?, site_note=?, spread_text=?, points=?, score_away=?, score_home=?, winner=? WHERE id=?""",
        (values["away_team"], values["home_team"], values["away_rank"], values["home_rank"],
         values["kickoff"], values["site_note"], values["spread_text"], points, *scores, winner, game_id))
    if game["is_championship"]:
        total = sum(scores) if scores[0] is not None else None
        conn.execute("""INSERT INTO bowl_championship_result (id, total_points, passing_yards, rushing_yards)
            VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET total_points=excluded.total_points,
            passing_yards=excluded.passing_yards, rushing_yards=excluded.rushing_yards""", (total, *yards))
    conn.commit()
    return None


def render_bowl_editor(conn, account, game, error=""):
    favorite, spread = line_values(game["spread_text"], game["away_team"], game["home_team"])
    actuals = conn.execute("SELECT * FROM bowl_championship_result WHERE id = 1").fetchone()
    options = "".join(f'<option value="{esc(team)}"></option>' for team in NCAA_TEAMS)
    error_html = f'<div class="alert alert--error">{esc(error)}</div>' if error else ""
    yards_html = ""
    if game["is_championship"]:
        passing = actuals["passing_yards"] if actuals else ""
        rushing = actuals["rushing_yards"] if actuals else ""
        yards_html = f'''<label>Combined passing yards<input type="number" inputmode="numeric" min="0" name="passing_yards" value="{esc(passing)}" /></label>
            <label>Combined rushing yards<input type="number" inputmode="numeric" min="0" name="rushing_yards" value="{esc(rushing)}" /></label>'''
    body = f'''<section class="page-hero"><div><p class="eyebrow">Commissioner workspace</p><h1>Edit bowl game</h1></div>
        <a class="button button--ghost" href="/commissioner/bowl">Back to bowl setup</a></section>
      <section class="panel">{error_html}<datalist id="bowl-teams">{options}</datalist>
      <form class="form-card" method="post"><div class="game-builder-grid">
        <label>Away team<input name="away_team" list="bowl-teams" value="{esc(game["away_team"])}" required /></label>
        <label>Away rank<select name="away_rank">{poll_rank_options(game["away_rank"])}</select></label>
        <label>Home team<input name="home_team" list="bowl-teams" value="{esc(game["home_team"])}" required /></label>
        <label>Home rank<select name="home_rank">{poll_rank_options(game["home_rank"])}</select></label>
        <label>Kickoff<input type="datetime-local" name="kickoff" value="{esc(game["kickoff"])}" required /></label>
        <label>Bowl name or location<input name="site_note" value="{esc(game["site_note"])}" /></label>
        <label>Favorite<select name="favorite_side">{''.join(f'<option value="{side}" {"selected" if side == favorite else ""}>{label}</option>' for side, label in (("away", "Away team"), ("home", "Home team"), ("none", "Pick em")))}</select></label>
        <label>Favorite by<input type="number" inputmode="decimal" name="spread" min="0" step="0.5" value="{esc(spread)}" /></label>
        <label>Points<select name="points">{''.join(f'<option value="{n}" {"selected" if n == game["points"] else ""}>{n}</option>' for n in (1, 2, 3, 5, 7))}</select></label>
        <label>Away final score<input type="number" inputmode="numeric" min="0" name="score_away" value="{esc(game["score_away"])}" /></label>
        <label>Home final score<input type="number" inputmode="numeric" min="0" name="score_home" value="{esc(game["score_home"])}" /></label>
        {yards_html}</div><button class="button button--primary" type="submit">Save bowl game</button></form></section>'''
    return render_layout("Pigskin Junkies | Edit bowl game", body, "/commissioner", account)


def render_bowl_setup(conn, account, error="", bulk_game_count=1, form=None):
    games = conn.execute("SELECT * FROM bowl_games ORDER BY display_order, id").fetchall()
    bulk_game_count = bowl_game_count_from_value(bulk_game_count)
    form = form or {}
    rows = "".join(
        f'<tr><td>{esc(game["away_team"])} at {esc(game["home_team"])}</td>'
        f'<td>{esc(game["kickoff"])}</td><td>{esc(game["spread_text"])}</td>'
        f'<td>{game["points"]}</td><td>{"Yes" if game["is_championship"] else ""}</td>'
        f'<td><a class="button button--ghost button--small" href="/commissioner/bowl/game/{game["id"]}">Edit / score</a> '
        f'<a class="button button--danger button--small" href="/commissioner/bowl/delete/{game["id"]}">Delete</a></td></tr>'
        for game in games
    )
    options = "".join(f'<option value="{esc(team)}"></option>' for team in NCAA_TEAMS)
    error_html = f'<div class="alert alert--error">{esc(error)}</div>' if error else ""
    count_options = ''.join(f'<option value="{n}" {"selected" if n == bulk_game_count else ""}>{n}</option>' for n in range(1, BOWL_BATCH_LIMIT + 1))
    cards = []
    for index in range(1, bulk_game_count + 1):
        prefix = f"game_{index}_"
        def value(name):
            return esc(form.get(prefix + name, ""))
        favorite = form.get(prefix + "favorite_side", "away")
        points = form.get(prefix + "points", "1")
        away_rank = poll_rank_from_form(form, prefix + "away_rank")
        home_rank = poll_rank_from_form(form, prefix + "home_rank")
        favorites = ''.join(f'<option value="{side}" {"selected" if side == favorite else ""}>{label}</option>' for side, label in (("away", "Away team"), ("home", "Home team"), ("none", "Pick em")))
        point_options = ''.join(f'<option value="{n}" {"selected" if str(n) == points else ""}>{n}</option>' for n in (1, 2, 3, 5, 7))
        checked = 'checked' if form.get(prefix + "is_championship") == "1" else ''
        cards.append(f'''<fieldset class="bulk-game-card"><legend>Game {len(games) + index:02d}</legend><div class="game-builder-grid">
          <label>Away team<input name="{prefix}away_team" list="bowl-teams" value="{value("away_team")}" required /></label>
          <label>Away rank<select name="{prefix}away_rank">{poll_rank_options(away_rank)}</select></label>
          <label>Home team<input name="{prefix}home_team" list="bowl-teams" value="{value("home_team")}" required /></label>
          <label>Home rank<select name="{prefix}home_rank">{poll_rank_options(home_rank)}</select></label>
          <label>Kickoff<input type="datetime-local" name="{prefix}kickoff" value="{value("kickoff")}" required /></label>
          <label>Bowl name or location<input name="{prefix}site_note" value="{value("site_note")}" /></label>
          <label>Favorite<select name="{prefix}favorite_side">{favorites}</select></label>
          <label>Favorite by<input type="number" inputmode="decimal" name="{prefix}spread" min="0" step="0.5" value="{value("spread")}" /></label>
          <label>Points<select name="{prefix}points">{point_options}</select></label>
          <label class="checkbox-row"><input type="checkbox" name="{prefix}is_championship" value="1" {checked} /> Championship game</label>
        </div></fieldset>''')
    body = f'''<section class="page-hero"><div><p class="eyebrow">Commissioner workspace</p><h1>Bowl contest setup</h1></div>
        <a class="button button--ghost" href="/commissioner">Back to commissioner</a></section>
      <section class="panel"><div class="summary-row"><h2>Bowl games</h2><a class="button button--ghost" href="/commissioner/bowl/picks">Manage participant bowl picks</a></div><div class="table-wrap"><table><thead><tr>
        <th>Matchup</th><th>Kickoff</th><th>Spread</th><th>Points</th><th>Championship</th><th>Manage</th>
        </tr></thead><tbody>{rows}</tbody></table></div></section>
      <section class="panel"><h2>Add bowl games</h2>{error_html}
        <datalist id="bowl-teams">{options}</datalist>
        <form class="bulk-game-count" method="get" action="/commissioner/bowl">
          <label>Games to add now<select name="bulk_game_count">{count_options}</select></label>
          <button class="button button--ghost button--small" type="submit">Build entry form</button>
        </form>
        <form class="form-card bulk-game-form" method="post" action="/commissioner/bowl/bulk-add">
          <input type="hidden" name="bulk_game_count" value="{bulk_game_count}" />
          {''.join(cards)}<button class="button button--primary" type="submit">Add {bulk_game_count} bowl game{"s" if bulk_game_count != 1 else ""}</button>
        </form></section>'''
    return render_layout("Pigskin Junkies | Bowl setup", body, "/commissioner", account)


def save_bowl_commissioner_picks(conn, form):
    entry_id = fetch_week_id(form.get("entry_id"))
    if not conn.execute("SELECT 1 FROM entries WHERE id = ?", (entry_id,)).fetchone():
        return "Choose a valid entry."
    games = conn.execute("SELECT * FROM bowl_games ORDER BY display_order, id").fetchall()
    selected = []
    for game in games:
        team = form.get(f'pick_{game["id"]}', "")
        if team and team not in (game["away_team"], game["home_team"]):
            return "One of the selected teams is not valid."
        selected.append((game["id"], team))
    try:
        guesses = tuple(None if not (form.get(k) or "").strip() else int(form[k])
                        for k in ("total_points", "passing_yards", "rushing_yards"))
    except ValueError:
        return "Tiebreaker guesses must be whole, nonnegative numbers."
    if any(value is not None and value < 0 for value in guesses):
        return "Tiebreaker guesses cannot be negative."
    for game_id, team in selected:
        if team:
            conn.execute("""INSERT INTO bowl_picks (entry_id, game_id, selected_team, updated_at)
                VALUES (?, ?, ?, ?) ON CONFLICT(entry_id, game_id) DO UPDATE SET
                selected_team=excluded.selected_team, updated_at=excluded.updated_at""", (entry_id, game_id, team, now_iso()))
        else:
            conn.execute("DELETE FROM bowl_picks WHERE entry_id = ? AND game_id = ?", (entry_id, game_id))
    conn.execute("""INSERT INTO bowl_tiebreakers (entry_id, total_points, passing_yards, rushing_yards)
        VALUES (?, ?, ?, ?) ON CONFLICT(entry_id) DO UPDATE SET total_points=excluded.total_points,
        passing_yards=excluded.passing_yards, rushing_yards=excluded.rushing_yards""", (entry_id, *guesses))
    conn.commit()
    return None


def render_bowl_commissioner_picks(conn, account, entry_id=None, message=""):
    entries = fetch_all_entries(conn)
    active = next((entry for entry in entries if entry["id"] == entry_id), entries[0] if entries else None)
    if not active:
        return render_layout("Pigskin Junkies | Manage bowl picks", '<section class="panel">No entries found.</section>', "/commissioner", account)
    games = conn.execute("SELECT * FROM bowl_games ORDER BY display_order, id").fetchall()
    picks = {row["game_id"]: row["selected_team"] for row in conn.execute("SELECT * FROM bowl_picks WHERE entry_id = ?", (active["id"],))}
    guesses = conn.execute("SELECT * FROM bowl_tiebreakers WHERE entry_id = ?", (active["id"],)).fetchone()
    options = ''.join(f'<option value="{entry["id"]}" {"selected" if entry["id"] == active["id"] else ""}>{esc(entry["display_name"])}</option>' for entry in entries)
    fields = ''.join(f'''<label>{esc(matchup_name(game))} ({game["points"]} points)<select name="pick_{game["id"]}">
        <option value="">No pick</option><option value="{esc(game["away_team"])}" {"selected" if picks.get(game["id"]) == game["away_team"] else ""}>{esc(game["away_team"])}</option>
        <option value="{esc(game["home_team"])}" {"selected" if picks.get(game["id"]) == game["home_team"] else ""}>{esc(game["home_team"])}</option></select></label>''' for game in games)
    tie_fields = ''.join(f'<label>{label}<input type="number" min="0" inputmode="numeric" name="{key}" value="{esc(guesses[key] if guesses else None)}" /></label>' for key, label in (("total_points", "Championship total points"), ("passing_yards", "Combined passing yards"), ("rushing_yards", "Combined rushing yards")))
    notice = f'<div class="callout">{esc(message)}</div>' if message else ''
    body = f'''<section class="page-hero"><div><p class="eyebrow">Commissioner workspace</p><h1>Manage bowl picks</h1></div><a class="button button--ghost" href="/commissioner/bowl">Back to bowl setup</a></section>
      <section class="panel">{notice}<p>Commissioners can enter partial picks or make corrections after lock. Saving replaces the selections shown for this entry.</p>
      <label>Entry<select onchange="location.href='/commissioner/bowl/picks?entry_id='+encodeURIComponent(this.value)">{options}</select></label>
      <form method="post" action="/commissioner/bowl/picks"><input type="hidden" name="entry_id" value="{active["id"]}" />
      <div class="game-builder-grid">{fields}{tie_fields}</div><button class="button button--primary" type="submit">Save bowl picks</button></form></section>'''
    return render_layout("Pigskin Junkies | Manage bowl picks", body, "/commissioner", account)


def render_commissioner_pick_tracker(conn, account, week_id=None):
    """Show commissioners a complete, private matrix of picks for reminder follow-up."""
    week = fetch_week(conn, week_id) or fetch_current_week(conn)
    games = fetch_week_games(conn, week["id"])
    entries = conn.execute(
        """
        SELECT e.id, e.display_name, a.name AS account_name, a.email
        FROM entries e
        JOIN accounts a ON a.id = e.account_id
        ORDER BY e.display_name COLLATE NOCASE, e.id
        """
    ).fetchall()
    pick_rows = conn.execute(
        "SELECT id, entry_id FROM picks WHERE week_id = ?",
        (week["id"],),
    ).fetchall()
    pick_ids = {row["id"]: row["entry_id"] for row in pick_rows}
    selections = {}
    if pick_ids:
        placeholders = ", ".join("?" for _ in pick_ids)
        item_rows = conn.execute(
            f"SELECT pick_id, game_id, selected_team FROM pick_items WHERE pick_id IN ({placeholders})",
            tuple(pick_ids),
        ).fetchall()
        for item in item_rows:
            selections.setdefault(pick_ids[item["pick_id"]], {})[item["game_id"]] = item["selected_team"]

    tracker_headers = "".join(
        f'<th><strong>{esc(game["code"])}</strong><small>{esc(matchup_name(game))}</small></th>'
        for game in games
    )
    tracker_rows = []
    for entry in entries:
        entry_selections = selections.get(entry["id"], {})
        picked_count = len(entry_selections)
        pick_cells = []
        for game in games:
            selected_team = entry_selections.get(game["id"])
            if selected_team:
                pick_cells.append(
                    f'<td class="pick-tracker__pick pick-tracker__pick--submitted" title="Picked {esc(selected_team)}"><strong>{esc(ranked_selection_name(game, selected_team))}</strong><span>Picked</span></td>'
                )
                continue
            pick_cells.append('<td class="pick-tracker__pick pick-tracker__pick--missing"><strong>Missing</strong><span>No pick</span></td>')
        tracker_rows.append(
            f'''<tr>
              <td><strong>{esc(entry["display_name"])}</strong><small>{esc(entry["account_name"])}</small></td>
              <td><a class="pick-tracker__email" href="mailto:{esc(entry["email"])}">{esc(entry["email"])}</a></td>
              <td><strong>{picked_count}/{len(games)}</strong></td>
              {''.join(pick_cells)}
            </tr>'''
        )
    games_open_for_picks = [game for game in games if not is_game_locked(game)]
    missing_entries = sum(
        1 for entry in entries
        if any(game["id"] not in selections.get(entry["id"], {}) for game in games_open_for_picks)
    )
    body = f"""
      <section class="page-hero"><div><p class="eyebrow">Commissioner workspace</p><h1>Pick tracker</h1><p class="hero__lede">Private commissioner view of every entry, every game, and the picks still missing.</p></div><div class="page-hero__actions"><span class="pill">{len(entries)} entries</span><span class="pill pill--accent">{missing_entries} need follow-up</span></div></section>
      <nav class="commissioner-workspace-nav" aria-label="Commissioner workspaces">
        <a class="button button--ghost button--small" href="/commissioner">Overview</a><a class="button button--ghost button--small" href="/commissioner/weekly">Weekly setup</a><a class="button button--ghost button--small" href="/commissioner/picks">Manage picks</a><a class="button button--primary button--small" href="/commissioner/tracker">Pick tracker</a><a class="button button--ghost button--small" href="/commissioner/participants">Participants</a><a class="button button--ghost button--small" href="/commissioner/weeks">Weeks</a>
      </nav>
      <form class="week-switcher" method="get" action="/commissioner/tracker">
        <label>Week<select name="week_id">{''.join(f'<option value="{listed_week["id"]}" {"selected" if listed_week["id"] == week["id"] else ""}>{esc(listed_week["label"])}</option>' for listed_week in fetch_all_weeks(conn))}</select></label>
        <button class="button button--primary button--small" type="submit">Open week</button>
        <span>Swipe or scroll the table to review every game. Blank selections remain missing picks and do not earn points.</span>
      </form>
      <section class="panel">
        <div class="section-heading"><div><p class="section-label">{esc(week["label"])}</p><h2>All participant picks</h2></div><span class="badge">Commissioners only</span></div>
        <div class="table-wrap pick-tracker-table"><table><thead><tr><th>Entry</th><th>Email</th><th>Picked</th>{tracker_headers}</tr></thead><tbody>{''.join(tracker_rows)}</tbody></table></div>
      </section>
    """
    return render_layout("Pigskin Junkies | Pick Tracker", body, "/commissioner", account)


def render_commissioner_picks(conn, account, week_id=None, entry_id=None, message=""):
    week = fetch_week(conn, week_id) or fetch_current_week(conn)
    entries = fetch_all_entries(conn)
    selected_entry = next((entry for entry in entries if entry["id"] == fetch_week_id(entry_id)), entries[0] if entries else None)
    if not selected_entry:
        body = """
          <section class="panel empty-state"><h1>No entries available</h1><a class="button button--primary" href="/commissioner/participants">Add a participant first</a></section>
        """
        return render_layout("Pigskin Junkies | Manage Picks", body, "/commissioner", account)

    pick, selections = fetch_pick_bundle(conn, week["id"], selected_entry["id"])
    games = fetch_week_games(conn, week["id"])
    cards = []
    for game in games:
        options = "".join(
            f'<label class="pick-option"><input type="radio" name="pick_{game["id"]}" value="{esc(team)}" {"checked" if selections.get(game["id"]) == team else ""} /><span>{esc(pick_option_name(game, side))}</span></label>'
            for side, team in (("away", game["away_team"]), ("home", game["home_team"]))
        )
        tiebreaker_field = (
            f'<label class="tiebreaker-game-field">Tiebreaker {game["tiebreaker_position"]}: total points<input type="number" min="0" name="tb_{game["tiebreaker_position"]}" value="{esc(tiebreaker_value(pick, game["tiebreaker_position"]))}" /></label>'
            if game["tiebreaker_position"] else ""
        )
        cards.append(
            f'<fieldset class="pick-game-card"><legend>{esc(game["code"])}: {esc(matchup_name(game))}</legend><div class="pick-game-card__meta">{esc(pick_card_meta(game))}</div><div class="pick-options">{options}</div>{tiebreaker_field}</fieldset>'
        )
    notice = f'<div class="alert alert--success">{esc(message)}</div>' if message else ""
    body = f"""
      <section class="page-hero"><div><p class="eyebrow">Commissioner workspace</p><h1>Manage participant picks</h1><p class="hero__lede">Enter missing picks, correct reported mistakes, or post picks received by phone.</p></div><span class="badge">Commissioner override</span></section>
      <nav class="commissioner-workspace-nav" aria-label="Commissioner workspaces">
        <a class="button button--ghost button--small" href="/commissioner">Overview</a><a class="button button--ghost button--small" href="/commissioner/weekly">Weekly setup</a><a class="button button--primary button--small" href="/commissioner/picks">Manage picks</a><a class="button button--ghost button--small" href="/commissioner/tracker">Pick tracker</a><a class="button button--ghost button--small" href="/commissioner/participants">Participants</a><a class="button button--ghost button--small" href="/commissioner/weeks">Weeks</a>
      </nav>
      <form class="week-switcher" method="get" action="/commissioner/picks">
        <label>Week<select name="week_id">{''.join(f'<option value="{listed_week["id"]}" {"selected" if listed_week["id"] == week["id"] else ""}>{esc(listed_week["label"])}</option>' for listed_week in fetch_all_weeks(conn))}</select></label>
        <label>Participant entry<select name="entry_id">{''.join(f'<option value="{entry["id"]}" {"selected" if entry["id"] == selected_entry["id"] else ""}>{esc(entry["display_name"])} ({esc(entry["account_name"])})</option>' for entry in entries)}</select></label>
        <button class="button button--primary button--small" type="submit">Open pick card</button>
      </form>
      <section class="panel">
        {notice}
        <div class="commissioner-pick-banner"><div><p class="section-label">Editing picks for</p><h2>{esc(selected_entry['display_name'])}</h2><span>{esc(selected_entry['account_name'])} | {esc(week['label'])}</span></div><div class="callout">Save any portion of a card, including locked games entered after kickoff. Leave unknown picks blank and return later without overwriting saved selections.</div></div>
        <form class="pick-form" method="post" action="/commissioner/picks/save">
          <input type="hidden" name="week_id" value="{week['id']}" /><input type="hidden" name="entry_id" value="{selected_entry['id']}" />
          <div class="pick-game-grid">{''.join(cards)}</div>
          <div class="pick-actions"><button class="button button--primary" type="submit">Save available picks</button><span class="pill">{esc(selected_entry['display_name'])} is selected</span></div>
        </form>
      </section>
    """
    return render_layout("Pigskin Junkies | Manage Picks", body, "/commissioner", account)


def render_game_editor(conn, account, game_id):
    game = conn.execute(
        """SELECT games.*, weeks.label AS week_label
           FROM games JOIN weeks ON weeks.id = games.week_id
           WHERE games.id = ?""",
        (game_id,),
    ).fetchone()
    if not game:
        body = """
          <section class="panel empty-state">
            <h1>Game not found</h1>
            <a class="button button--primary" href="/commissioner/weekly">Return to weekly setup</a>
          </section>
        """
        return render_layout("Pigskin Junkies | Game not found", body, "/commissioner", account)

    favorite_side, spread_value = line_values(game["spread_text"], game["away_team"], game["home_team"])
    kickoff_value = kickoff_input_value(game)
    ordered_games = fetch_week_games(conn, game["week_id"])
    game_position = next(index for index, listed_game in enumerate(ordered_games, start=1) if listed_game["id"] == game["id"])
    team_datalist = '<datalist id="ncaa-team-options">' + ''.join(
        f'<option value="{esc(team)}"></option>' for team in NCAA_TEAMS
    ) + "</datalist>"
    body = f"""
      <section class="page-hero game-editor-hero">
        <div><p class="eyebrow">{esc(game['week_label'])} | {esc(game['code'])}</p><h1>Edit matchup</h1><p class="hero__lede">Update the game details participants see on their pick card.</p></div>
        <a class="button button--ghost" href="/commissioner/weekly?week_id={game['week_id']}">Back to weekly setup</a>
      </section>
      <section class="panel game-editor-panel">
        <div class="game-editor-matchup"><span class="game-editor-matchup__team">{esc(ranked_team_name(game, 'away'))}</span><span class="game-editor-matchup__at">at</span><span class="game-editor-matchup__team">{esc(ranked_team_name(game, 'home'))}</span></div>
        <div class="game-editor-meta"><span>{esc(game_meta(game))}</span><span>Game locks one minute before kickoff.</span></div>
        {team_datalist}
        <form class="game-editor-form" method="post" action="/commissioner/game/update/{game['id']}">
          <fieldset class="game-editor-group"><legend>Matchup</legend><div class="game-editor-grid game-editor-grid--teams">
            <label>Away team<input list="ncaa-team-options" name="away_team" value="{esc(game['away_team'])}" required /></label>
            <label>Away rank<select name="away_rank">{poll_rank_options(game['away_rank'])}</select></label>
            <label>Home team<input list="ncaa-team-options" name="home_team" value="{esc(game['home_team'])}" required /></label>
            <label>Home rank<select name="home_rank">{poll_rank_options(game['home_rank'])}</select></label>
          </div></fieldset>
          <fieldset class="game-editor-group"><legend>Kickoff and location</legend><div class="game-editor-grid">
            <label>Kickoff<input type="datetime-local" name="kickoff" value="{esc(kickoff_value)}" required /></label>
            <label>Location or note<input type="text" name="site_note" value="{esc(game['site_note'])}" placeholder="Example: Atlanta, GA or neutral site" /></label>
          </div></fieldset>
          <fieldset class="game-editor-group"><legend>Point spread</legend><div class="game-editor-grid">
            <label>Favorite<select name="favorite_side"><option value="away" {"selected" if favorite_side == "away" else ""}>Away team</option><option value="home" {"selected" if favorite_side == "home" else ""}>Home team</option><option value="none" {"selected" if favorite_side == "none" else ""}>Pick 'em</option></select></label>
            <label>Favorite by<input type="number" inputmode="decimal" min="0" step="0.5" name="spread" value="{esc(spread_value)}" placeholder="Example: 3.5" /></label>
          </div></fieldset>
          <fieldset class="game-editor-group"><legend>Tiebreaker</legend><div class="game-editor-grid">
            <label>Use this game for<select name="tiebreaker_position"><option value="0" {"selected" if not game["tiebreaker_position"] else ""}>Not a tiebreaker</option><option value="1" {"selected" if game["tiebreaker_position"] == 1 else ""}>Tiebreaker 1</option><option value="2" {"selected" if game["tiebreaker_position"] == 2 else ""}>Tiebreaker 2</option><option value="3" {"selected" if game["tiebreaker_position"] == 3 else ""}>Tiebreaker 3</option></select></label>
            <div class="game-editor-help">Assigning a slot moves it from any other game in this week.</div>
          </div></fieldset>
          <fieldset class="game-editor-group"><legend>Card order</legend><div class="game-editor-grid">
            <label>Place this game as
              <select name="position">{''.join(f'<option value="{position}" {"selected" if position == game_position else ""}>Game {position:02d}</option>' for position in range(1, len(ordered_games) + 1))}</select>
            </label>
            <div class="game-editor-help">The rest of the card will renumber automatically when you save.</div>
          </div></fieldset>
          <div class="game-editor-actions"><a class="button button--ghost" href="/commissioner/weekly?week_id={game['week_id']}">Cancel</a><button class="button button--primary" type="submit">Save game changes</button></div>
        </form>
      </section>
    """
    return render_layout(f"Pigskin Junkies | Edit {game['code']}", body, "/commissioner", account)


def movement_text(current_rank, previous_rank):
    if not previous_rank:
        return "New this week"
    if current_rank < previous_rank:
        return "Moving up"
    if current_rank > previous_rank:
        return "Moved down"
    return "Holding position"


def render_picks(conn, account, message="", active_entry_id=None):
    week = fetch_current_week(conn)
    if not account:
        body = """
          <section class="page-hero"><div><p class="eyebrow">Participant view</p><h1>Submit your Pigskin Junkies picks</h1></div></section>
          <section class="panel">
            <div class="empty-state">
              <div class="callout">Sign in first so the site knows exactly which picks belong to you.</div>
              <a class="button button--primary" href="/login">Go to sign in</a>
            </div>
          </section>
        """
        return render_layout("Pigskin Junkies | Submit Picks", body, "/picks", account)

    entries = fetch_account_entries(conn, account["id"])
    active_entry_id = active_entry_id or get_active_entry_id_from_query_or_default(entries)
    active_entry = next((entry for entry in entries if entry["id"] == active_entry_id), entries[0] if entries else None)
    pick, selections = fetch_pick_bundle(conn, week["id"], active_entry["id"])
    games = fetch_week_games(conn, week["id"])
    weekly_result = next(
        (item for item in compute_week_results(conn, week["id"]) if item["entry_id"] == active_entry["id"]),
        None,
    )
    if weekly_result and weekly_result["submitted"]:
        standing_html = (
            f'<div class="account-standing"><span>Weekly standing</span>'
            f'<strong>#{weekly_result["rank"]} <small>{weekly_result["wins"]}/{weekly_result["total_games"]} points</small></strong></div>'
        )
    else:
        standing_html = '<div class="account-standing"><span>Weekly standing</span><strong>Pending picks</strong></div>'
    cards = []
    for game in games:
        game_locked = is_game_locked(game)
        tiebreaker_field = ""
        if game["tiebreaker_position"]:
            position = game["tiebreaker_position"]
            if game_locked:
                value = submitted_tiebreaker_value(pick, position)
                tiebreaker_display = value if value is not None else "No guess submitted"
                tiebreaker_field = f'<div class="tiebreaker-game-value"><span>Tiebreaker {position} total points</span><strong>{esc(tiebreaker_display)}</strong></div>'
            else:
                tiebreaker_field = f'<label class="tiebreaker-game-field">Tiebreaker {position}: total points<input type="number" min="0" name="tb_{position}" value="{esc(tiebreaker_value(pick, position))}" data-tiebreaker-game="{game["id"]}" data-tiebreaker-position="{position}" required /></label>'
        options = []
        if game_locked:
            locked_pick = selections.get(game["id"])
            pick_notice = f'<strong>{esc(ranked_selection_name(game, locked_pick)) if locked_pick else "No pick submitted"}</strong><span>This game locked at {esc(game_lock_label(game))}.</span>'
            options.append(
                f'<div class="pick-lock-notice">{pick_notice}</div>'
            )
        else:
            for side, team in (("away", game["away_team"]), ("home", game["home_team"])):
                checked = "checked" if selections.get(game["id"]) == team else ""
                options.append(
                    f'<label class="pick-option"><input type="radio" name="pick_{game["id"]}" value="{esc(team)}" {checked} /><span>{esc(pick_option_name(game, side))}</span></label>'
                )
        cards.append(
            f'<fieldset class="pick-game-card {"pick-game-card--locked" if game_locked else ""}"><legend>{esc(game["code"])}: {esc(matchup_name(game))}</legend><div class="pick-game-card__meta">{esc(pick_card_meta(game))}</div><div class="pick-options">{"".join(options)}</div>{tiebreaker_field}</fieldset>'
        )
    entry_select = ""
    if len(entries) > 1:
        entry_select = (
            '<div class="form-row"><label>Entry<select name="entry_id">'
            + "".join(
                f'<option value="{entry["id"]}" {"selected" if entry["id"] == active_entry["id"] else ""}>{esc(entry["display_name"])}</option>'
                for entry in entries
            )
            + "</select></label></div>"
        )
    notice = f'<div class="alert alert--success">{esc(message)}</div>' if message else ""
    autosave_script = """
      <script>
        (() => {
          const form = document.querySelector(".pick-form");
          const status = document.querySelector(".autosave-status");
          if (!form || !status || !window.fetch) return;

          let saveQueue = Promise.resolve();
          const saveGame = (gameId, selectedTeam) => {
              const tiebreakerField = form.querySelector(`[data-tiebreaker-game="${gameId}"]`);
              if (tiebreakerField && !tiebreakerField.value.trim()) {
                status.textContent = "Enter the total-points tiebreaker to save this pick.";
                status.classList.add("autosave-status--error");
                return;
              }
              const entryField = form.querySelector('[name="entry_id"]');
              const payload = new URLSearchParams({
                entry_id: entryField ? entryField.value : form.dataset.entryId,
                game_id: gameId,
                selected_team: selectedTeam,
              });
              if (tiebreakerField) payload.set("tiebreaker_value", tiebreakerField.value);
              status.textContent = "Saving pick...";
              status.classList.remove("autosave-status--error");
              saveQueue = saveQueue.catch(() => {}).then(async () => {
                const response = await fetch("/picks/autosave", {
                  method: "POST",
                  headers: {"Content-Type": "application/x-www-form-urlencoded;charset=UTF-8"},
                  body: payload.toString(),
                });
                const message = await response.text();
                if (!response.ok) throw new Error(message || "Unable to save that pick.");
                status.textContent = message;
              }).catch((error) => {
                status.textContent = error.message || "Unable to save that pick. Please try again.";
                status.classList.add("autosave-status--error");
              });
          };
          form.querySelectorAll('input[type="radio"][name^="pick_"]').forEach((input) => {
            input.addEventListener("change", () => saveGame(input.name.replace("pick_", ""), input.value));
          });
          form.querySelectorAll("[data-tiebreaker-game]").forEach((input) => {
            input.addEventListener("change", () => {
              const selected = form.querySelector(`input[name="pick_${input.dataset.tiebreakerGame}"]:checked`);
              if (selected) saveGame(input.dataset.tiebreakerGame, selected.value);
              else status.textContent = "Choose a team to save this tiebreaker.";
            });
          });
        })();
      </script>
    """
    body = f"""
      <section class="page-hero">
        <div><p class="eyebrow">Participant view</p><h1>Submit your Pigskin Junkies picks</h1></div>
        <div class="page-hero__actions"><span class="badge">{esc(week["label"])}</span><span class="pill pill--accent">{len(games) - locked_game_count(games)} game locks remaining</span></div>
      </section>
      <section class="panel">
        <nav class="contest-switch" aria-label="Choose contest"><a class="button button--primary" aria-current="page" href="/picks">Regular season</a><a class="button button--ghost" href="/bowl/picks">Bowl contest</a></nav>
        {notice}
        <form class="pick-form" method="post" action="/picks" data-entry-id="{active_entry['id']}">
          <div class="form-row">
            <div class="account-banner"><div><strong>{esc(account["name"])}</strong><div class="helper-copy">{esc(account["email"])}</div></div>{standing_html}<span class="pill">{len(entries)} entries linked</span></div>
            <div class="callout">Each game locks one minute before its own kickoff. Your picks stay private from everyone else until that game begins.</div>
          </div>
          {entry_select}
          <div class="pick-game-grid">{''.join(cards)}</div>
          <div class="pick-actions"><span class="autosave-status" aria-live="polite">Picks save automatically once a team and any required total are selected.</span><span class="pill">{esc(active_entry["display_name"])} is active</span></div>
        </form>
      </section>
      {autosave_script}
    """
    return render_layout("Pigskin Junkies | Submit Picks", body, "/picks", account)


def autosave_bowl_pick(conn, account, form):
    game_id = fetch_week_id(form.get("game_id"))
    entry_id = fetch_week_id(form.get("entry_id"))
    game = conn.execute("SELECT * FROM bowl_games WHERE id = ?", (game_id,)).fetchone()
    if not game:
        raise ValueError("This game is no longer available.")
    if game["is_championship"]:
        try:
            guesses = tuple(int(form.get(key, "")) for key in ("total_points", "passing_yards", "rushing_yards"))
        except ValueError:
            raise ValueError("Enter all three championship tiebreaker guesses.")
        if any(value < 0 for value in guesses):
            raise ValueError("Tiebreaker guesses cannot be negative.")
    save_bowl_pick(conn, account["id"], entry_id, game_id, form.get("selected_team"), now_iso(), is_game_locked(game))
    if game["is_championship"]:
        conn.execute("""INSERT INTO bowl_tiebreakers (entry_id, total_points, passing_yards, rushing_yards)
            VALUES (?, ?, ?, ?) ON CONFLICT(entry_id) DO UPDATE SET total_points=excluded.total_points,
            passing_yards=excluded.passing_yards, rushing_yards=excluded.rushing_yards""", (entry_id, *guesses))
    conn.commit()


def render_bowl_picks(conn, account, entry_id=None):
    entries = fetch_account_entries(conn, account["id"])
    active = next((e for e in entries if e["id"] == entry_id), entries[0] if entries else None)
    if not active:
        return render_layout("Pigskin Junkies | Bowl picks", '<section class="panel">No entry is linked to your account. Contact a commissioner.</section>', "/picks", account)
    games = conn.execute("SELECT * FROM bowl_games ORDER BY display_order, id").fetchall()
    picks = {row["game_id"]: row["selected_team"] for row in conn.execute("SELECT * FROM bowl_picks WHERE entry_id = ?", (active["id"],))}
    guesses = conn.execute("SELECT * FROM bowl_tiebreakers WHERE entry_id = ?", (active["id"],)).fetchone()
    cards = []
    for game in games:
        locked = is_game_locked(game)
        choice = picks.get(game["id"])
        options = ''.join(f'<label class="pick-option"><input type="radio" name="pick_{game["id"]}" value="{esc(team)}" {"checked" if choice == team else ""} {"disabled" if locked else ""} /><span>{esc(pick_option_name(game, side))}</span></label>' for side, team in (("away", game["away_team"]), ("home", game["home_team"])))
        tiebreak = ""
        if game["is_championship"]:
            tiebreak = ''.join(f'<label class="tiebreaker-game-field">{label}<input type="number" min="0" inputmode="numeric" data-bowl-tiebreak="{key}" value="{esc(guesses[key] if guesses else None)}" {"disabled" if locked else ""} /></label>' for key, label in (("total_points", "Total points"), ("passing_yards", "Combined passing yards"), ("rushing_yards", "Combined rushing yards")))
        point_label = 'point' if game["points"] == 1 else 'points'
        cards.append(f'<fieldset class="pick-game-card" data-bowl-game="{game["id"]}"><legend>{esc(matchup_name(game))} | {game["points"]} {point_label}</legend><div class="pick-game-card__meta">{esc(pick_card_meta(game))}</div><div class="pick-options">{options}</div>{tiebreak}{"<span>Locked</span>" if locked else ""}</fieldset>')
    entry_options = ''.join(f'<option value="{entry["id"]}" {"selected" if entry["id"] == active["id"] else ""}>{esc(entry["display_name"])}</option>' for entry in entries)
    body = f'''<section class="page-hero"><div><p class="eyebrow">Bowl contest</p><h1>Make your bowl picks</h1></div></section>
      <section class="panel"><nav class="contest-switch" aria-label="Choose contest"><a class="button button--ghost" href="/picks?contest=regular">Regular season</a><a class="button button--primary" aria-current="page" href="/bowl/picks">Bowl contest</a></nav>
      <p><a href="/bowl">View bowl leaderboard</a></p>
      <p>Each game locks one minute before kickoff. Championship guesses save with the championship pick.</p>
      <label>Entry<select id="bowl-entry" onchange="location.href='/bowl/picks?entry_id='+encodeURIComponent(this.value)">{entry_options}</select></label>
      <div class="pick-game-grid">{''.join(cards) or '<p>No bowl games have been added yet.</p>'}</div>
      <p id="bowl-save-status" aria-live="polite">Picks save automatically.</p></section>
      <script>(() => {{ let queue = Promise.resolve(); const status = document.getElementById('bowl-save-status');
        document.querySelectorAll('[data-bowl-game]').forEach(card => {{
          const save = () => {{ const selected = card.querySelector('input[type=radio]:checked'); if (!selected) return;
            const data = new URLSearchParams({{entry_id: '{active["id"]}', game_id: card.dataset.bowlGame, selected_team: selected.value}});
            const fields = card.querySelectorAll('[data-bowl-tiebreak]');
            for (const field of fields) {{ if (!field.value.trim()) {{ status.textContent = 'Enter all three championship guesses to save this pick.'; return; }} data.set(field.dataset.bowlTiebreak, field.value); }}
            status.textContent = 'Saving...'; queue = queue.catch(() => {{}}).then(async () => {{ const response = await fetch('/bowl/picks/autosave', {{method:'POST', body:data}}); const message = await response.text(); if (!response.ok) throw new Error(message); status.textContent = message; }}).catch(error => {{ status.textContent = 'Not saved: ' + error.message; }});
          }}; card.querySelectorAll('input').forEach(input => input.addEventListener('change', save));
        }});
      }})();</script>'''
    return render_layout("Pigskin Junkies | Bowl picks", body, "/picks", account)


def bowl_results(conn):
    games = conn.execute("SELECT * FROM bowl_games ORDER BY display_order, id").fetchall()
    score_games = [{"id": game["id"], "winner": game["winner"], "points": game["points"],
                    "started": has_game_started(game)} for game in games]
    all_picks = {}
    for pick in conn.execute("SELECT * FROM bowl_picks"):
        all_picks.setdefault(pick["entry_id"], {})[pick["game_id"]] = pick["selected_team"]
    guesses = {row["entry_id"]: row for row in conn.execute("SELECT * FROM bowl_tiebreakers")}
    actual = conn.execute("SELECT * FROM bowl_championship_result WHERE id=1").fetchone()
    championship = next((game for game in games if game["is_championship"]), None)
    if not championship or not has_game_started(championship):
        actual = None
    actuals = tuple(actual[key] if actual else None for key in ("total_points", "passing_yards", "rushing_yards"))
    entries = [{"entry_id": entry["id"], "name": entry["display_name"], "selections": all_picks.get(entry["id"], {}),
                "tiebreakers": tuple(guesses[entry["id"]][key] if entry["id"] in guesses else None for key in ("total_points", "passing_yards", "rushing_yards"))} for entry in fetch_all_entries(conn)]
    return rank_bowl_entries(entries, score_games, actuals)


def render_bowl_leaderboard(conn, account):
    ranked = bowl_results(conn)
    rows = ''.join(f'<tr><td>#{row["rank"]}</td><td>{esc(row["name"])}</td><td>{row["score"]}</td></tr>' for row in ranked)
    body = f'''<section class="page-hero"><div><p class="eyebrow">Bowl contest</p><h1>Bowl leaderboard</h1></div><div class="summary-row"><a class="button button--primary" href="/bowl/picks">Make bowl picks</a><a class="button button--ghost" href="/bowl/all-picks">View full pick table</a></div></section>
      <section class="panel"><h2>Standings</h2><p>Correct picks earn the point value assigned to each game.</p><div class="table-wrap bowl-standings-table"><table><thead><tr><th>Rank</th><th>Entry</th><th>Points</th></tr></thead><tbody>{rows}</tbody></table></div></section>'''
    return render_layout("Pigskin Junkies | Bowl leaderboard", body, "/bowl", account)


def render_bowl_all_picks(conn, account):
    games = conn.execute("SELECT * FROM bowl_games ORDER BY display_order, id").fetchall()
    results = bowl_results(conn)
    championship = next((game for game in games if game["is_championship"]), None)
    visible_guesses = championship and has_game_started(championship)
    headers = ''.join(
        f'<th><small>{esc((game["site_note"] or "").split(" | ", 1)[0])}</small><br />'
        f'{esc(matchup_name(game))}<br /><small>{esc(game["spread_text"])} | {game["points"]} pts</small></th>'
        for game in games
    )
    headers += '<th>Championship points</th><th>Passing yards</th><th>Rushing yards</th><th>Total</th>'
    rows = []
    for entry in results:
        cells = []
        for game in games:
            selection = entry["selections"].get(game["id"])
            if not has_game_started(game):
                cells.append('<td>Private</td>')
            elif not selection:
                cells.append('<td>—</td>')
            else:
                status = 'pick-result--pending' if not game["winner"] else ('pick-result--correct' if selection == game["winner"] else 'pick-result--incorrect')
                cells.append(f'<td class="pick-result {status}">{esc(selection)}</td>')
        for guess in entry["tiebreakers"]:
            value = (guess if guess is not None else '—') if visible_guesses else 'Private'
            cells.append(f'<td>{esc(value)}</td>')
        rows.append(f'<tr><td>#{entry["rank"]}</td><td>{esc(entry["name"])}</td>{"".join(cells)}<td>{entry["score"]}</td></tr>')
    body = f'''<section class="page-hero"><div><p class="eyebrow">Bowl contest</p><h1>Full pick table</h1></div><a class="button button--ghost" href="/bowl">Back to bowl leaderboard</a></section>
      <section class="panel"><p>Selections and championship guesses remain private until the relevant game begins. Scroll horizontally to see every game.</p>
      <div class="table-wrap full-picks-table bowl-full-picks" style="width:100%;max-width:100%;min-width:0;overflow-x:auto;overflow-y:hidden"><table><thead><tr><th>Rank</th><th>Entry</th>{headers}</tr></thead><tbody>{''.join(rows)}</tbody></table></div></section>'''
    return render_layout("Pigskin Junkies | Bowl pick table", body, "/bowl", account)


def get_active_entry_id_from_query_or_default(entries):
    if not entries:
        return None
    return entries[0]["id"]


def render_leaderboard(conn, account):
    standings_limit = 10
    week = fetch_current_week(conn)
    results = compute_week_results(conn, week["id"])
    weeks = conn.execute("SELECT * FROM weeks ORDER BY id").fetchall()
    weekly_results_by_week = {week["id"]: results}
    for listed_week in weeks:
        if listed_week["id"] != week["id"]:
            weekly_results_by_week[listed_week["id"]] = compute_week_results(conn, listed_week["id"])
    tiebreaker_games = {game["tiebreaker_position"]: game for game in fetch_week_tiebreaker_games(conn, week["id"])}
    visible_tiebreaker_positions = [
        position for position in range(1, 4)
        if tiebreaker_games.get(position) and has_game_started(tiebreaker_games[position])
    ]
    season = compute_season_results(conn, weekly_results_by_week=weekly_results_by_week)
    previous_week = next((listed_week for listed_week in reversed(weeks) if listed_week["id"] < week["id"]), None)
    previous_ranks = {
        row["entry_id"]: row["rank"]
        for row in compute_season_results(conn, previous_week["id"], weekly_results_by_week)
    } if previous_week else {}
    weekly_rows = []
    weekly_mobile_cards = []
    for item in results:
        tiebreaker_values = {
            position: item["tiebreaker_values"][position - 1] if item["tiebreaker_values"][position - 1] is not None else "-"
            for position in visible_tiebreaker_positions
        }
        weekly_rows.append(
            "<tr>"
            f"<td>#{item['rank']}</td>"
            f'<td><a class="leaderboard-link" href="/player?entry_id={item["entry_id"]}&week_id={week["id"]}">{esc(item["display_name"])}</a></td>'
            f"<td>{item['wins']}/{item['total_games']}</td>"
            + "".join(f"<td>{esc(tiebreaker_values[position])}</td>" for position in visible_tiebreaker_positions)
            + "</tr>"
        )
        weekly_mobile_cards.append(
            f'''<a class="leaderboard-mobile-card" href="/player?entry_id={item["entry_id"]}&week_id={week["id"]}">
              <div><span class="leaderboard-mobile-card__rank">#{item["rank"]}</span><strong>{esc(item["display_name"])}</strong></div>
              <div class="leaderboard-mobile-card__score"><span>Weekly points</span><strong>{item["wins"]}/{item["total_games"]}</strong></div>
              {f'<div class="leaderboard-mobile-tiebreakers">{"".join(f"<span>TB{position} <strong>{esc(tiebreaker_values[position])}</strong></span>" for position in visible_tiebreaker_positions)}</div>' if visible_tiebreaker_positions else ''}
            </a>'''
        )
    season_rows = []
    season_mobile_cards = []
    for row in season:
        previous_rank = previous_ranks.get(row["entry_id"])
        movement_icon, movement_class, movement_label = season_rank_movement(row["rank"], previous_rank)
        movement_html = f'<span class="rank-movement {movement_class}" title="{movement_label}" aria-label="{movement_label}">{movement_icon}</span>'
        season_rows.append(
            "<tr>"
            f"<td>#{row['rank']} {movement_html}</td>"
            f'<td><a class="leaderboard-link" href="/player?entry_id={row["entry_id"]}&week_id={week["id"]}">{esc(row["display_name"])}</a></td>'
            + f"<td><strong>{row['total']}</strong></td></tr>"
        )
        season_mobile_cards.append(
            f'''<article class="leaderboard-mobile-card leaderboard-mobile-card--season">
              <div><span class="leaderboard-mobile-card__rank">#{row["rank"]}</span><strong>{esc(row["display_name"])}</strong>{movement_html}</div>
              <div class="leaderboard-mobile-card__score"><span>Season total</span><strong>{row["total"]}</strong></div>
            </article>'''
        )

    def standings_remainder(table_header, rows, mobile_cards, label, table_class=""):
        remaining_count = len(rows) - standings_limit
        if remaining_count <= 0:
            return ""
        return f'''<details class="standings-expand">
          <summary>Show remaining {remaining_count} {label}</summary>
          <div class="leaderboard-desktop-table table-wrap {table_class}"><table><thead><tr>{table_header}</tr></thead><tbody>{''.join(rows[standings_limit:])}</tbody></table></div>
          <div class="leaderboard-mobile-list">{''.join(mobile_cards[standings_limit:])}</div>
        </details>'''

    weekly_table_header = f"<th>Rank</th><th>Entry</th><th>Weekly points</th>{''.join(f'<th>Tiebreaker {position}</th>' for position in visible_tiebreaker_positions)}"
    season_table_header = "<th>Rank</th><th>Entry</th><th>Total</th>"
    weekly_remainder = standings_remainder(weekly_table_header, weekly_rows, weekly_mobile_cards, "entries")
    season_remainder = standings_remainder(season_table_header, season_rows, season_mobile_cards, "entries", "season-standings-table")
    previous_week_recaps = []
    for past_week in weeks:
        if past_week["id"] == week["id"]:
            continue
        recap_rows = "".join(
            f'<a href="/player?entry_id={item["entry_id"]}&week_id={past_week["id"]}"><span>#{item["rank"]} {esc(item["display_name"])}</span><strong>{item["wins"]}/{item["total_games"]}</strong></a>'
            for item in weekly_results_by_week[past_week["id"]]
        )
        previous_week_recaps.append(
            f'''<details class="season-history-week"><summary>{esc(past_week["label"])} recap</summary>
              <div class="season-history-week__actions"><a class="button button--ghost button--small" href="/all-picks?week_id={past_week['id']}">View full pick table</a></div>
              <div class="season-history-week__list">{recap_rows}</div>
            </details>'''
        )
    history_html = "".join(previous_week_recaps) or '<p class="helper-copy">Completed weekly recaps will appear here as the season progresses.</p>'
    body = f"""
      <section class="page-hero">
        <div><p class="eyebrow">Participant view</p><h1>Weekly leaderboard and season standings</h1></div>
        <div class="page-hero__actions"><span class="badge">{esc(week["label"])}</span></div>
      </section>
      <section class="dashboard-grid">
        <article class="panel">
          <div class="section-heading"><div><p class="section-label">This week</p><h2>Weekly leaderboard</h2></div><div class="section-heading__actions"><a class="button button--ghost button--small" href="/all-picks">View full pick table</a></div></div>
          <div class="leaderboard-desktop-table table-wrap"><table><thead><tr>{weekly_table_header}</tr></thead><tbody>{''.join(weekly_rows[:standings_limit])}</tbody></table></div>
          <div class="leaderboard-mobile-list">{''.join(weekly_mobile_cards[:standings_limit])}</div>
          {weekly_remainder}
        </article>
        <article class="panel">
          <div class="section-heading"><div><p class="section-label">Whole season</p><h2>Season standings</h2></div><span class="badge">Auto-totaled</span></div>
          <div class="leaderboard-desktop-table table-wrap season-standings-table"><table><thead><tr>{season_table_header}</tr></thead><tbody>{''.join(season_rows[:standings_limit])}</tbody></table></div>
          <div class="leaderboard-mobile-list">{''.join(season_mobile_cards[:standings_limit])}</div>
          {season_remainder}
          <div class="season-history"><p class="section-label">Previous weeks</p><h3>Weekly recaps</h3>{history_html}</div>
        </article>
      </section>
    """
    return render_layout("Pigskin Junkies | Leaderboards", body, "/leaderboard", account)


def render_all_picks(conn, account, week_id=None):
    """Show a weekly card across the field without exposing unstarted picks."""
    week = fetch_week(conn, week_id) if week_id else None
    week = week or fetch_current_week(conn)
    games = fetch_week_games(conn, week["id"])
    results = compute_week_results(conn, week["id"])
    pick_rows = []
    for result in results:
        _, selections = fetch_pick_bundle(conn, week["id"], result["entry_id"])
        game_cells = []
        for game in games:
            if not has_game_started(game):
                pick, result_class = "Private", "pick-result--private"
            else:
                selected_team = selections.get(game["id"])
                pick = ranked_selection_name(game, selected_team) if selected_team else "-"
                if not game["winner"]:
                    result_class = "pick-result--pending"
                elif pick == "-":
                    result_class = "pick-result--missing"
                elif selected_team == game["winner"]:
                    result_class = "pick-result--correct"
                else:
                    result_class = "pick-result--incorrect"
            game_cells.append(f'<td class="pick-result {result_class}">{esc(pick)}</td>')
        pick_rows.append(
            "<tr>"
            f"<td>#{result['rank']}</td>"
            f'<td><a class="leaderboard-link" href="/player?entry_id={result["entry_id"]}&week_id={week["id"]}">{esc(result["display_name"])}</a></td>'
            + "".join(game_cells)
            + f"<td><strong>{result['wins']}/{result['total_games']}</strong></td></tr>"
        )
    game_headers = "".join(
        f'<th><span>{esc(game["code"])}</span><small>{esc(matchup_name(game))}<span class="full-picks-table__line">{esc(game["spread_text"])}</span></small></th>'
        for game in games
    )
    body = f"""
      <section class="page-hero">
        <div><p class="eyebrow">Participant view</p><h1>{esc(week["label"])} full pick table</h1><p class="hero__lede">Every entry, every game, in one place.</p></div>
        <div class="page-hero__actions"><a class="button button--ghost" href="/leaderboard">Back to leaderboard</a></div>
      </section>
      <section class="panel">
        <div class="section-heading"><div><p class="section-label">Full field</p><h2>All participant picks</h2></div><span class="badge">{len(results)} entries</span></div>
        <div class="callout">Each game column unlocks at its own kickoff. Until then, every selection remains private. Blank picks remain misses and do not earn points. Scroll or swipe the table left and right to see every game.</div>
        <div class="table-wrap full-picks-table" style="width: 100%; max-width: 100%; min-width: 0; overflow-x: auto; overflow-y: hidden;"><table><thead><tr><th>Rank</th><th>Entry</th>{game_headers}<th>Weekly total</th></tr></thead><tbody>{''.join(pick_rows)}</tbody></table></div>
      </section>
    """
    return render_layout("Pigskin Junkies | Full Pick Table", body, "/leaderboard", account)


def render_trends(conn, account, contest="regular"):
    is_bowl = contest == "bowl"
    week = fetch_current_week(conn)
    games = (conn.execute("SELECT * FROM bowl_games ORDER BY display_order, id").fetchall()
             if is_bowl else fetch_week_games(conn, week["id"]))
    grouped = {game["id"]: {"counts": {}} for game in games}
    if is_bowl:
        for row in conn.execute("""SELECT game_id, selected_team, COUNT(*) AS count
            FROM bowl_picks GROUP BY game_id, selected_team"""):
            if row["game_id"] in grouped:
                grouped[row["game_id"]]["counts"][row["selected_team"]] = row["count"]
    else:
        for result in compute_week_results(conn, week["id"]):
            _, selections = fetch_pick_bundle(conn, week["id"], result["entry_id"])
            for game in games:
                selected_team = selections.get(game["id"])
                if selected_team:
                    counts = grouped[game["id"]]["counts"]
                    counts[selected_team] = counts.get(selected_team, 0) + 1
    cards = []
    for index, game in enumerate(games, 1):
        game_label = f"Game {index:02d}" if is_bowl else game["code"]
        if not has_game_started(game):
            cards.append(
                f'''<article class="breakdown-card breakdown-card--hidden">
                  <strong>{esc(game_label)}</strong>
                  <span>{esc(matchup_name(game))}</span>
                  <div class="pick-game-card__meta">{esc(game_meta(game))}</div>
                  <div class="pick-lock-notice"><strong>Pick trends unlock at kickoff</strong><span>Selections stay private until this game begins.</span></div>
                </article>'''
            )
            continue
        counts = grouped.get(game["id"], {"counts": {}})["counts"]
        away_count = counts.get(game["away_team"], 0)
        home_count = counts.get(game["home_team"], 0)
        total = max(away_count + home_count, 1)
        away_width = (away_count / total) * 50
        home_width = (home_count / total) * 50
        cards.append(
            f"""
            <article class="breakdown-card">
              <strong>{esc(game_label)}</strong>
              <span>{esc(matchup_name(game))}</span>
              <div class="pick-game-card__meta">{esc(game_meta(game))}</div>
              <div class="trend-scale">
                <span>{away_count}</span>
                <div class="trend-track">
                  <span class="trend-fill trend-fill--away" style="width: {away_width:.1f}%"></span>
                  <span class="trend-fill trend-fill--home" style="width: {home_width:.1f}%"></span>
                </div>
                <span>{home_count}</span>
              </div>
              <div class="trend-labels"><span>{esc(ranked_team_name(game, "away"))}</span><span>{esc(ranked_team_name(game, "home"))}</span></div>
              <span class="winner-tag">Winner: {esc(game["winner"] or "TBD")}</span>
            </article>
            """
        )
    body = f"""
      <section class="page-hero">
        <div><p class="eyebrow">Participant view</p><h1>How the field leaned on each game</h1></div>
        <div class="page-hero__actions"><span class="badge">{esc('Bowl contest' if is_bowl else week["label"])}</span></div>
      </section>
      <section class="panel">
        <nav class="contest-switch" aria-label="Choose contest"><a class="button {'button--ghost' if is_bowl else 'button--primary'}" {'aria-current="page"' if not is_bowl else ''} href="/trends">Regular season</a><a class="button {'button--primary' if is_bowl else 'button--ghost'}" {'aria-current="page"' if is_bowl else ''} href="/trends?contest=bowl">Bowl contest</a></nav>
        <div class="section-heading"><div><p class="section-label">Pick distribution</p><h2>{'Bowl trends' if is_bowl else 'Weekly trends'}</h2></div><span class="badge">Heavier-picked side stretches farther</span></div>
        <div class="breakdown-grid">{''.join(cards) or '<div class="callout">No games have been added yet.</div>'}</div>
      </section>
    """
    return render_layout("Pigskin Junkies | Pick Trends", body, "/trends", account)


def render_player(conn, account, entry_id, week_id):
    week = conn.execute("SELECT * FROM weeks WHERE id = ?", (week_id,)).fetchone() or fetch_current_week(conn)
    entry = conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
    if not entry:
        body = '<section class="panel"><div class="callout">That entry was not found.</div></section>'
        return render_layout("Pigskin Junkies | Entry Detail", body, "/leaderboard", account)
    pick, selections = fetch_pick_bundle(conn, week["id"], entry["id"])
    games = fetch_week_games(conn, week["id"])
    tiebreaker_games = {game["tiebreaker_position"]: game for game in fetch_week_tiebreaker_games(conn, week["id"])}
    result = next((row for row in compute_week_results(conn, week["id"]) if row["entry_id"] == entry["id"]), None)
    rows = []
    mobile_rows = []
    for game in games:
        visible = has_game_started(game)
        selected_team = selections.get(game["id"]) if visible else None
        selected = ranked_selection_name(game, selected_team) if visible and selected_team else ("-" if visible else "Hidden until kickoff")
        winner = game["winner"] if visible else "Hidden until kickoff"
        correct = visible and selected_team == game["winner"]
        status = "Hidden" if not visible else ("No pick" if not selected_team else ("Correct" if correct else "Miss"))
        status_class = "status--good" if correct else "status--warn"
        rows.append(
            "<tr>"
            f"<td>{esc(game['code'])}</td>"
            f"<td>{esc(matchup_name(game))}<div class=\"helper-copy\">{esc(game_meta(game))}</div></td>"
            f"<td>{esc(selected)}</td>"
            f"<td>{esc(winner or 'TBD')}</td>"
            f'<td class="status {status_class}">{status}</td>'
            "</tr>"
        )
        mobile_rows.append(
            f'''<article class="player-pick-card">
              <div class="player-pick-card__heading"><strong>{esc(game["code"])}</strong><span class="status {status_class}">{status}</span></div>
              <strong>{esc(matchup_name(game))}</strong>
              <span class="helper-copy">{esc(game_meta(game))}</span>
              <div class="player-pick-card__details"><span><small>Pick</small>{esc(selected)}</span><span><small>ATS winner</small>{esc(winner or "TBD")}</span></div>
            </article>'''
        )
    tiebreaker_cards = []
    for position in range(1, 4):
        game = tiebreaker_games.get(position)
        if not game:
            continue
        value = submitted_tiebreaker_value(pick, position) if has_game_started(game) else "Hidden until kickoff"
        tiebreaker_cards.append(
            f'<div class="summary-card"><strong>Tiebreaker {position}: {esc(matchup_name(game))}</strong><span>{esc(value or "-")}</span></div>'
        )
    body = f"""
      <section class="page-hero">
        <div><p class="eyebrow">Participant detail</p><h1>{esc(entry["display_name"])} picks</h1></div>
        <div class="page-hero__actions"><a class="button button--ghost button--small" href="/leaderboard">Back to leaderboard</a></div>
      </section>
      <section class="dashboard-grid">
        <article class="panel">
          <p class="section-label">Snapshot</p><h2>Entry summary</h2>
          <div class="stack player-summary">
            <div class="summary-card"><strong>Weekly rank</strong><span>{'#' + str(result['rank']) if result else 'No rank'}</span></div>
            <div class="summary-card"><strong>Weekly points</strong><span>{f"{result['wins']}/{result['total_games']}" if result and result['submitted'] else 'No picks submitted'}</span></div>
            <div class="summary-card"><strong>Submitted</strong><span>{esc(result['submitted_at']) if result and result['submitted_at'] else 'Not submitted'}</span></div>
          </div>
        </article>
        <article class="panel">
          <p class="section-label">Tiebreakers</p><h2>Game totals</h2>
          <div class="stack player-tiebreakers">
            {''.join(tiebreaker_cards) or '<div class="summary-card"><strong>No tiebreaker games assigned</strong><span>-</span></div>'}
          </div>
        </article>
      </section>
      <section class="panel">
        <div class="section-heading"><div><p class="section-label">Every game</p><h2>Weekly picks</h2></div><span class="badge">{esc(week["label"])}</span></div>
        <div class="player-picks-desktop table-wrap"><table><thead><tr><th>Game</th><th>Matchup</th><th>Pick</th><th>Winner</th><th>Result</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
        <div class="player-picks-mobile">{''.join(mobile_rows)}</div>
      </section>
    """
    return render_layout("Pigskin Junkies | Entry Detail", body, "/leaderboard", account)


def save_commissioner_changes(conn, form):
    week = form_week(conn, form)
    conn.execute(
        "UPDATE weeks SET label = ? WHERE id = ?",
        (form.get("week_label", week["label"]).strip() or week["label"], week["id"]),
    )
    for tb in fetch_week_tiebreakers(conn, week["id"]):
        conn.execute(
            "UPDATE tiebreakers SET prompt = ? WHERE id = ?",
            (form.get(f"tb_{tb['position']}", tb["prompt"]).strip() or tb["prompt"], tb["id"]),
        )
    for game in fetch_week_games(conn, week["id"]):
        score_away = int(form.get(f"score_away_{game['id']}", game["score_away"]) or 0)
        score_home = int(form.get(f"score_home_{game['id']}", game["score_home"]) or 0)
        winner = ats_winner_for_score(game, score_away, score_home)
        conn.execute(
            "UPDATE games SET winner = ?, score_away = ?, score_home = ? WHERE id = ?",
            (
                winner,
                score_away,
                score_home,
                game["id"],
            ),
        )
    conn.commit()


def create_account(conn, form):
    name = (form.get("name") or "").strip()
    email = (form.get("email") or "").strip().lower()
    password = (form.get("password") or "").strip()
    entry_one = (form.get("entry_one") or "").strip()
    entry_two = (form.get("entry_two") or "").strip()
    if not all([name, email, password, entry_one]):
        return
    cur = conn.execute(
        "INSERT INTO accounts (name, email, password_hash, is_commissioner) VALUES (?, ?, ?, ?)",
        (name, email, hash_password(password), 1 if form.get("is_commissioner") else 0),
    )
    account_id = cur.lastrowid
    conn.execute("INSERT INTO entries (account_id, display_name) VALUES (?, ?)", (account_id, entry_one))
    if entry_two:
        conn.execute("INSERT INTO entries (account_id, display_name) VALUES (?, ?)", (account_id, entry_two))
    conn.commit()


def register_participant(conn, form):
    registration_password = form.get("registration_password", "")
    name = (form.get("name") or "").strip()
    email = (form.get("email") or "").strip().lower()
    password = (form.get("password") or "").strip()
    confirm_password = (form.get("confirm_password") or "").strip()
    entry_one = (form.get("entry_one") or "").strip()
    entry_two = (form.get("entry_two") or "").strip()

    if not REGISTRATION_PASSWORD or not hmac.compare_digest(registration_password, REGISTRATION_PASSWORD):
        return None, "The contest registration code was not correct."
    if not all([name, email, password, entry_one]):
        return None, "Please complete every required field."
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return None, "Enter a valid email address."
    if len(password) < 8:
        return None, "Your private password must be at least 8 characters."
    if password != confirm_password:
        return None, "Your private passwords did not match."
    if entry_two and entry_two.casefold() == entry_one.casefold():
        return None, "Your two entry names need to be different."
    existing = conn.execute("SELECT id FROM accounts WHERE lower(email) = lower(?)", (email,)).fetchone()
    if existing:
        return None, "An account already uses that email address. Sign in instead."

    cur = conn.execute(
        "INSERT INTO accounts (name, email, password_hash, is_commissioner) VALUES (?, ?, ?, 0)",
        (name, email, hash_password(password)),
    )
    account_id = cur.lastrowid
    entry_id = conn.execute("INSERT INTO entries (account_id, display_name) VALUES (?, ?)", (account_id, entry_one)).lastrowid
    if entry_two:
        conn.execute("INSERT INTO entries (account_id, display_name) VALUES (?, ?)", (account_id, entry_two))
    conn.commit()
    return {"account_id": account_id, "entry_id": entry_id}, ""


def import_accounts_from_csv(conn, csv_text):
    if not (csv_text or "").strip():
        return 0
    created = 0
    reader = csv.DictReader(StringIO(csv_text.strip()))
    for row in reader:
        name = (row.get("name") or "").strip()
        email = (row.get("email") or "").strip().lower()
        password = (row.get("password") or "").strip()
        entry_one = (row.get("entry_one") or "").strip()
        entry_two = (row.get("entry_two") or "").strip()
        is_commissioner = (row.get("is_commissioner") or "").strip().lower() in {"1", "true", "yes", "y"}
        if not all([name, email, password, entry_one]):
            continue
        existing = conn.execute("SELECT id FROM accounts WHERE lower(email) = lower(?)", (email,)).fetchone()
        if existing:
            continue
        cur = conn.execute(
            "INSERT INTO accounts (name, email, password_hash, is_commissioner) VALUES (?, ?, ?, ?)",
            (name, email, hash_password(password), 1 if is_commissioner else 0),
        )
        account_id = cur.lastrowid
        conn.execute("INSERT INTO entries (account_id, display_name) VALUES (?, ?)", (account_id, entry_one))
        if entry_two:
            conn.execute("INSERT INTO entries (account_id, display_name) VALUES (?, ?)", (account_id, entry_two))
        created += 1
    conn.commit()
    return created


def update_account(conn, form):
    account_id = int(form.get("account_id") or 0)
    account = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not account:
        return
    password = (form.get("password") or "").strip()
    password_hash = hash_password(password) if password else account["password_hash"]
    conn.execute(
        "UPDATE accounts SET name = ?, email = ?, password_hash = ?, is_commissioner = ? WHERE id = ?",
        (
            (form.get("name") or account["name"]).strip() or account["name"],
            (form.get("email") or account["email"]).strip().lower() or account["email"],
            password_hash,
            1 if form.get("is_commissioner") else 0,
            account_id,
        ),
    )
    conn.commit()


def delete_account(conn, account_id, acting_account_id):
    target = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
    if not target or target["id"] == acting_account_id:
        return False
    if target["is_commissioner"]:
        commissioner_count = conn.execute("SELECT COUNT(*) AS count FROM accounts WHERE is_commissioner = 1").fetchone()["count"]
        if commissioner_count <= 1:
            return False

    entry_rows = conn.execute("SELECT id FROM entries WHERE account_id = ?", (account_id,)).fetchall()
    for entry in entry_rows:
        conn.execute("DELETE FROM bowl_picks WHERE entry_id = ?", (entry["id"],))
        conn.execute("DELETE FROM bowl_tiebreakers WHERE entry_id = ?", (entry["id"],))
        pick_rows = conn.execute("SELECT id FROM picks WHERE entry_id = ?", (entry["id"],)).fetchall()
        for pick in pick_rows:
            conn.execute("DELETE FROM pick_items WHERE pick_id = ?", (pick["id"],))
        conn.execute("DELETE FROM picks WHERE entry_id = ?", (entry["id"],))
    conn.execute("DELETE FROM entries WHERE account_id = ?", (account_id,))
    conn.execute("DELETE FROM accounts WHERE id = ?", (account_id,))
    conn.commit()
    return True


def delete_entry(conn, entry_id):
    entry = conn.execute("SELECT * FROM entries WHERE id = ?", (entry_id,)).fetchone()
    if not entry:
        return False
    conn.execute("DELETE FROM bowl_picks WHERE entry_id = ?", (entry_id,))
    conn.execute("DELETE FROM bowl_tiebreakers WHERE entry_id = ?", (entry_id,))
    pick_rows = conn.execute("SELECT id FROM picks WHERE entry_id = ?", (entry_id,)).fetchall()
    for pick in pick_rows:
        conn.execute("DELETE FROM pick_items WHERE pick_id = ?", (pick["id"],))
    conn.execute("DELETE FROM picks WHERE entry_id = ?", (entry_id,))
    conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
    conn.commit()
    return True


def add_entry(conn, form):
    account_id = int(form.get("account_id") or 0)
    display_name = (form.get("display_name") or "").strip()
    if not account_id or not display_name:
        return
    conn.execute("INSERT INTO entries (account_id, display_name) VALUES (?, ?)", (account_id, display_name))
    conn.commit()


def set_current_week(conn, form):
    week_id = int(form.get("week_id") or 0)
    if not week_id:
        return
    conn.execute("UPDATE weeks SET is_current = 0")
    conn.execute("UPDATE weeks SET is_current = 1 WHERE id = ?", (week_id,))
    conn.commit()


def create_week(conn, form):
    label = (form.get("label") or "").strip()
    slug = (form.get("slug") or "").strip()
    if not all([label, slug]):
        return
    make_current = form.get("keep_current") != "1"
    if make_current:
        conn.execute("UPDATE weeks SET is_current = 0")
    cur = conn.execute(
        "INSERT INTO weeks (slug, label, lock_time, is_current) VALUES (?, ?, ?, ?)",
        (slug, label, now_iso(), 1 if make_current else 0),
    )
    new_week_id = cur.lastrowid
    for position in range(1, 4):
        conn.execute(
            "INSERT INTO tiebreakers (week_id, position, prompt) VALUES (?, ?, ?)",
            (new_week_id, position, f"Tiebreaker {position}"),
        )
    conn.commit()


def delete_week(conn, week_id):
    week = fetch_week(conn, week_id)
    if not week or week["is_current"]:
        return False
    week_count = conn.execute("SELECT COUNT(*) AS count FROM weeks").fetchone()["count"]
    if week_count <= 1:
        return False
    pick_ids = [row["id"] for row in conn.execute("SELECT id FROM picks WHERE week_id = ?", (week_id,)).fetchall()]
    for pick_id in pick_ids:
        conn.execute("DELETE FROM pick_items WHERE pick_id = ?", (pick_id,))
    conn.execute("DELETE FROM picks WHERE week_id = ?", (week_id,))
    conn.execute("DELETE FROM games WHERE week_id = ?", (week_id,))
    conn.execute("DELETE FROM tiebreakers WHERE week_id = ?", (week_id,))
    conn.execute("DELETE FROM weeks WHERE id = ?", (week_id,))
    conn.commit()
    return True


def delete_game(conn, game_id):
    game = conn.execute("SELECT * FROM games WHERE id = ?", (game_id,)).fetchone()
    if not game:
        return None
    conn.execute("DELETE FROM pick_items WHERE game_id = ?", (game_id,))
    conn.execute("DELETE FROM games WHERE id = ?", (game_id,))
    remaining_game_ids = [listed_game["id"] for listed_game in fetch_week_games(conn, game["week_id"])]
    set_game_order(conn, game["week_id"], remaining_game_ids)
    conn.commit()
    return game["week_id"]


def game_values_from_form(form, prefix=""):
    """Validate one game section from either the single or bulk builder."""
    field = lambda name: f"{prefix}{name}"
    away_team = (form.get(field("away_team")) or "").strip()
    home_team = (form.get(field("home_team")) or "").strip()
    away_rank = poll_rank_from_form(form, field("away_rank"))
    home_rank = poll_rank_from_form(form, field("home_rank"))
    kickoff = (form.get(field("kickoff")) or "").strip()
    site_note = (form.get(field("site_note")) or "").strip()
    favorite_side = form.get(field("favorite_side")) or "none"
    spread_raw = (form.get(field("spread")) or "").strip()
    tiebreaker_position = tiebreaker_position_from_form(form, field("tiebreaker_position"))
    if not all([away_team, home_team, kickoff]) or away_team.lower() == home_team.lower():
        return None
    try:
        spread = abs(float(spread_raw)) if spread_raw else 0
    except ValueError:
        return None
    if favorite_side == "away":
        favorite = away_team
    elif favorite_side == "home":
        favorite = home_team
    else:
        favorite = ""
    spread_text = f"{favorite} -{spread:g}" if favorite and spread else "Pick 'em"
    return {
        "away_team": away_team,
        "home_team": home_team,
        "away_rank": away_rank,
        "home_rank": home_rank,
        "kickoff": kickoff,
        "site_note": site_note,
        "spread_text": spread_text,
        "tiebreaker_position": tiebreaker_position,
    }


def insert_game(conn, week_id, game_number, values):
    game_id = conn.execute(
        """
        INSERT INTO games (week_id, code, away_team, home_team, away_rank, home_rank, kickoff, site_note, spread_text, display_order, winner, score_away, score_home)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 0, 0)
        """,
        (
            week_id,
            f"Game {game_number:02d}",
            values["away_team"],
            values["home_team"],
            values["away_rank"],
            values["home_rank"],
            values["kickoff"],
            values["site_note"],
            values["spread_text"],
            game_number,
        ),
    ).lastrowid
    set_game_tiebreaker_position(conn, week_id, game_id, values["tiebreaker_position"])


def add_game(conn, form):
    week = form_week(conn, form)
    values = game_values_from_form(form)
    if not week or not values:
        return False
    game_count = conn.execute("SELECT COUNT(*) AS count FROM games WHERE week_id = ?", (week["id"],)).fetchone()["count"]
    insert_game(conn, week["id"], game_count + 1, values)
    conn.commit()
    return True


def add_bulk_games(conn, form):
    """Create a completed multi-game card in one transaction."""
    week = form_week(conn, form)
    count = bulk_game_count_from_value(form.get("bulk_game_count"))
    values = [game_values_from_form(form, f"game_{index}_") for index in range(1, count + 1)]
    if not week or any(item is None for item in values):
        return False
    game_count = conn.execute("SELECT COUNT(*) AS count FROM games WHERE week_id = ?", (week["id"],)).fetchone()["count"]
    for index, game_values in enumerate(values, start=1):
        insert_game(conn, week["id"], game_count + index, game_values)
    conn.commit()
    return True


def update_game(conn, form, game_id):
    game = conn.execute("SELECT * FROM games WHERE id = ?", (game_id,)).fetchone()
    away_team = (form.get("away_team") or "").strip()
    home_team = (form.get("home_team") or "").strip()
    away_rank = poll_rank_from_form(form, "away_rank")
    home_rank = poll_rank_from_form(form, "home_rank")
    kickoff = (form.get("kickoff") or "").strip()
    site_note = (form.get("site_note") or "").strip()
    favorite_side = form.get("favorite_side") or "none"
    spread_raw = (form.get("spread") or "").strip()
    tiebreaker_position = tiebreaker_position_from_form(form)
    if not game or not all([away_team, home_team, kickoff]) or away_team.lower() == home_team.lower():
        return None
    try:
        spread = abs(float(spread_raw)) if spread_raw else 0
    except ValueError:
        return None
    favorite = away_team if favorite_side == "away" else home_team if favorite_side == "home" else ""
    spread_text = f"{favorite} -{spread:g}" if favorite and spread else "Pick 'em"
    conn.execute(
        "UPDATE games SET away_team = ?, home_team = ?, away_rank = ?, home_rank = ?, kickoff = ?, site_note = ?, spread_text = ? WHERE id = ?",
        (away_team, home_team, away_rank, home_rank, kickoff, site_note, spread_text, game_id),
    )
    set_game_tiebreaker_position(conn, game["week_id"], game_id, tiebreaker_position)
    ordered_game_ids = [listed_game["id"] for listed_game in fetch_week_games(conn, game["week_id"])]
    ordered_game_ids.remove(game_id)
    try:
        position = int(form.get("position") or len(ordered_game_ids) + 1)
    except ValueError:
        position = len(ordered_game_ids) + 1
    ordered_game_ids.insert(max(0, min(position - 1, len(ordered_game_ids))), game_id)
    set_game_order(conn, game["week_id"], ordered_game_ids)
    conn.commit()
    return game["week_id"]


def set_game_order(conn, week_id, ordered_game_ids):
    for position, listed_game_id in enumerate(ordered_game_ids, start=1):
        conn.execute(
            "UPDATE games SET display_order = ?, code = ? WHERE id = ? AND week_id = ?",
            (position, f"Game {position:02d}", listed_game_id, week_id),
        )


def move_game(conn, game_id, direction):
    game = conn.execute("SELECT * FROM games WHERE id = ?", (game_id,)).fetchone()
    if not game or direction not in {"earlier", "later"}:
        return None
    ordered_game_ids = [listed_game["id"] for listed_game in fetch_week_games(conn, game["week_id"])]
    current_position = ordered_game_ids.index(game_id)
    new_position = current_position - 1 if direction == "earlier" else current_position + 1
    if 0 <= new_position < len(ordered_game_ids):
        ordered_game_ids[current_position], ordered_game_ids[new_position] = ordered_game_ids[new_position], ordered_game_ids[current_position]
        set_game_order(conn, game["week_id"], ordered_game_ids)
        conn.commit()
    return game["week_id"]


def save_picks(conn, account, form):
    week = fetch_current_week(conn)
    entries = fetch_account_entries(conn, account["id"])
    entry_ids = {str(entry["id"]) for entry in entries}
    selected_entry_id = form.get("entry_id") or (str(entries[0]["id"]) if entries else None)
    if selected_entry_id not in entry_ids:
        return "That entry does not belong to the signed-in account."
    tiebreakers = fetch_week_tiebreakers(conn, week["id"])
    games = fetch_week_games(conn, week["id"])
    current = fetch_current_pick(conn, week["id"], selected_entry_id)
    tb_game = next((game for game in games if game["code"] == "Game 20"), games[-1] if games else None)
    tiebreakers_locked = bool(tb_game and is_game_locked(tb_game))
    if current:
        pick_id = current["id"]
        conn.execute(
            "UPDATE picks SET submitted_at = ?, tiebreaker_1 = ?, tiebreaker_2 = ?, tiebreaker_3 = ? WHERE id = ?",
            (
                now_iso(),
                current["tiebreaker_1"] if tiebreakers_locked else int(form.get("tb_1") or 0),
                current["tiebreaker_2"] if tiebreakers_locked else int(form.get("tb_2") or 0),
                current["tiebreaker_3"] if tiebreakers_locked else int(form.get("tb_3") or 0),
                pick_id,
            ),
        )
    else:
        cur = conn.execute(
            """
            INSERT INTO picks (week_id, entry_id, submitted_at, tiebreaker_1, tiebreaker_2, tiebreaker_3)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                week["id"],
                selected_entry_id,
                now_iso(),
                int(form.get("tb_1") or 0),
                int(form.get("tb_2") or 0),
                int(form.get("tb_3") or 0),
            ),
        )
        pick_id = cur.lastrowid
    for game in games:
        if is_game_locked(game):
            continue
        selected = form.get(f"pick_{game['id']}")
        if selected not in {game["away_team"], game["home_team"]}:
            continue
        conn.execute(
            """
            INSERT INTO pick_items (pick_id, game_id, selected_team) VALUES (?, ?, ?)
            ON CONFLICT(pick_id, game_id) DO UPDATE SET selected_team = excluded.selected_team
            """,
            (pick_id, game["id"], selected),
        )
    conn.commit()
    saved_count = conn.execute(
        "SELECT COUNT(*) AS count FROM pick_items WHERE pick_id = ?", (pick_id,)
    ).fetchone()["count"]
    return f"Your progress is saved: {saved_count} of {len(games)} picks recorded."


def autosave_pick(conn, account, form):
    """Save one participant selection without changing the rest of the card."""
    week = fetch_current_week(conn)
    entries = fetch_account_entries(conn, account["id"])
    entry_ids = {str(entry["id"]) for entry in entries}
    entry_id = form.get("entry_id") or (str(entries[0]["id"]) if entries else None)
    if entry_id not in entry_ids:
        return None, "That entry does not belong to the signed-in account."

    game_id = fetch_week_id(form.get("game_id"))
    game = conn.execute(
        "SELECT * FROM games WHERE id = ? AND week_id = ?", (game_id, week["id"])
    ).fetchone()
    selected_team = form.get("selected_team")
    if not game or selected_team not in {game["away_team"], game["home_team"]}:
        return None, "That pick is no longer available."
    if is_game_locked(game):
        return None, "This game is locked, so its pick can no longer be changed."

    tiebreaker_position = game["tiebreaker_position"]
    tiebreaker_value_to_save = None
    if tiebreaker_position:
        try:
            tiebreaker_value_to_save = int(form.get("tiebreaker_value", ""))
        except ValueError:
            return None, "Enter a total-points tiebreaker before saving this pick."
        if tiebreaker_value_to_save < 0:
            return None, "Tiebreaker totals cannot be negative."

    current = fetch_current_pick(conn, week["id"], entry_id)
    if current:
        pick_id = current["id"]
        if tiebreaker_position:
            conn.execute(
                f"UPDATE picks SET submitted_at = ?, tiebreaker_{tiebreaker_position} = ? WHERE id = ?",
                (now_iso(), tiebreaker_value_to_save, pick_id),
            )
        else:
            conn.execute("UPDATE picks SET submitted_at = ? WHERE id = ?", (now_iso(), pick_id))
    else:
        pick_id = conn.execute(
            """INSERT INTO picks (week_id, entry_id, submitted_at, tiebreaker_1, tiebreaker_2, tiebreaker_3)
               VALUES (?, ?, ?, 0, 0, 0)""",
            (week["id"], entry_id, now_iso()),
        ).lastrowid
        if tiebreaker_position:
            conn.execute(
                f"UPDATE picks SET tiebreaker_{tiebreaker_position} = ? WHERE id = ?",
                (tiebreaker_value_to_save, pick_id),
            )
    conn.execute(
        """INSERT INTO pick_items (pick_id, game_id, selected_team) VALUES (?, ?, ?)
           ON CONFLICT(pick_id, game_id) DO UPDATE SET selected_team = excluded.selected_team""",
        (pick_id, game["id"], selected_team),
    )
    conn.commit()
    saved_count = conn.execute(
        "SELECT COUNT(*) AS count FROM pick_items WHERE pick_id = ?", (pick_id,)
    ).fetchone()["count"]
    return True, f"Pick saved. {saved_count} of {len(fetch_week_games(conn, week['id']))} games selected."


def save_commissioner_picks(conn, form):
    week = fetch_week(conn, form.get("week_id"))
    entry_id = fetch_week_id(form.get("entry_id"))
    entry = conn.execute("SELECT id FROM entries WHERE id = ?", (entry_id,)).fetchone() if entry_id else None
    if not week or not entry:
        return None
    games = fetch_week_games(conn, week["id"])
    selections = {}
    for game in games:
        selected_team = form.get(f"pick_{game['id']}")
        if not selected_team:
            continue
        if selected_team not in {game["away_team"], game["home_team"]}:
            return None
        selections[game["id"]] = selected_team
    current = fetch_current_pick(conn, week["id"], entry_id)
    try:
        tiebreakers = [
            int(form[f"tb_{position}"])
            if form.get(f"tb_{position}") not in (None, "")
            else (current[f"tiebreaker_{position}"] if current else 0)
            for position in range(1, 4)
        ]
    except ValueError:
        return None
    if current:
        pick_id = current["id"]
        conn.execute(
            "UPDATE picks SET submitted_at = ?, tiebreaker_1 = ?, tiebreaker_2 = ?, tiebreaker_3 = ? WHERE id = ?",
            (now_iso(), *tiebreakers, pick_id),
        )
    else:
        pick_id = conn.execute(
            """INSERT INTO picks (week_id, entry_id, submitted_at, tiebreaker_1, tiebreaker_2, tiebreaker_3)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (week["id"], entry_id, now_iso(), *tiebreakers),
        ).lastrowid
    for game in games:
        selected_team = selections.get(game["id"])
        if not selected_team:
            continue
        conn.execute(
            """INSERT INTO pick_items (pick_id, game_id, selected_team) VALUES (?, ?, ?)
               ON CONFLICT(pick_id, game_id) DO UPDATE SET selected_team = excluded.selected_team""",
            (pick_id, game["id"], selected_team),
        )
    conn.commit()
    return {"week_id": week["id"], "entry_id": entry_id}


def app(environ, start_response):
    init_db()
    conn = get_conn()
    path = environ.get("PATH_INFO", "/")
    method = environ.get("REQUEST_METHOD", "GET").upper()
    query = urllib.parse.parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True)
    account = get_current_account(environ, conn)

    if path.startswith("/static/"):
        conn.close()
        return serve_static(start_response, path.replace("/static/", "", 1))

    if path == "/" and method == "GET":
        body = render_home(conn, account)
        conn.close()
        return html_response(start_response, body)

    if path == "/register" and method == "GET":
        if account:
            conn.close()
            return redirect(start_response, "/picks")
        body = render_registration(account)
        conn.close()
        return html_response(start_response, body)

    if path == "/register" and method == "POST":
        if account:
            conn.close()
            return redirect(start_response, "/picks")
        registered, error = register_participant(conn, read_post_data(environ))
        if not registered:
            body = render_registration(account, error=error)
            conn.close()
            return html_response(start_response, body, status="400 Bad Request")
        headers = [
            cookie_header("pigskin_session", sign_session(registered["account_id"])),
            cookie_header("pigskin_entry", registered["entry_id"]),
        ]
        conn.close()
        return redirect(start_response, "/picks", headers)

    if path == "/login" and method == "GET":
        next_page = query.get("next", [""])[0]
        body = render_login(conn, account, next_page=next_page)
        conn.close()
        return html_response(start_response, body)

    if path == "/login" and method == "POST":
        form = read_post_data(environ)
        next_page = form.get("next", "")
        user = conn.execute("SELECT * FROM accounts WHERE lower(email) = lower(?)", (form.get("email", "").strip(),)).fetchone()
        if not user or not verify_password(form.get("password", ""), user["password_hash"]):
            body = render_login(conn, account, error="That email/password combination did not match a participant account.", next_page=next_page)
            conn.close()
            return html_response(start_response, body, status="401 Unauthorized")
        if next_page == "commissioner" and not user["is_commissioner"]:
            body = render_login(conn, account, error="That account can sign in for picks, but it does not have commissioner access.", next_page=next_page)
            conn.close()
            return html_response(start_response, body, status="403 Forbidden")
        headers = [cookie_header("pigskin_session", sign_session(user["id"]))]
        first_entry = conn.execute("SELECT id FROM entries WHERE account_id = ? ORDER BY id LIMIT 1", (user["id"],)).fetchone()
        if first_entry:
            headers.append(cookie_header("pigskin_entry", first_entry["id"]))
        target = "/commissioner" if next_page == "commissioner" else "/picks"
        conn.close()
        return redirect(start_response, target, headers)

    if path == "/logout":
        conn.close()
        headers = [
            cookie_header("pigskin_session", "", max_age=0),
            cookie_header("pigskin_entry", "", max_age=0),
        ]
        return redirect(start_response, "/login", headers)

    if path == "/account/password" and method == "GET":
        if not account:
            conn.close()
            return redirect(start_response, "/login")
        body = render_change_password(account)
        conn.close()
        return html_response(start_response, body)

    if path == "/account/password" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login")
        form = read_post_data(environ)
        current_password = form.get("current_password", "")
        new_password = form.get("new_password", "")
        confirm_password = form.get("confirm_password", "")
        if not verify_password(current_password, account["password_hash"]):
            body = render_change_password(account, error="Your current password was not correct.")
            conn.close()
            return html_response(start_response, body, status="400 Bad Request")
        if len(new_password) < 8:
            body = render_change_password(account, error="Your new password must be at least 8 characters.")
            conn.close()
            return html_response(start_response, body, status="400 Bad Request")
        if new_password != confirm_password:
            body = render_change_password(account, error="Your new passwords did not match.")
            conn.close()
            return html_response(start_response, body, status="400 Bad Request")
        conn.execute("UPDATE accounts SET password_hash = ? WHERE id = ?", (hash_password(new_password), account["id"]))
        conn.commit()
        body = render_change_password(account, message="Your password has been updated. Only you know the new one.")
        conn.close()
        return html_response(start_response, body)

    if path == "/commissioner" and method == "GET":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        body, sentinel = render_commissioner(conn, account)
        conn.close()
        return html_response(start_response, body)

    if path in {"/commissioner/bowl", "/commissioner/bowl/add", "/commissioner/bowl/bulk-add"} and method in {"GET", "POST"}:
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        if path == "/commissioner/bowl" and method == "GET":
            body = render_bowl_setup(conn, account, bulk_game_count=query.get("bulk_game_count", [1])[0])
            conn.close()
            return html_response(start_response, body)
        if path == "/commissioner/bowl/add" and method == "POST":
            form = read_post_data(environ)
            if add_bowl_game(conn, form):
                conn.close()
                return redirect(start_response, "/commissioner/bowl")
            body = render_bowl_setup(conn, account, "Check the game details and point value. Only one championship game can be assigned.")
            conn.close()
            return html_response(start_response, body, status="400 Bad Request")
        if path == "/commissioner/bowl/bulk-add" and method == "POST":
            form = read_post_data(environ)
            if add_bulk_bowl_games(conn, form):
                conn.close()
                return redirect(start_response, "/commissioner/bowl")
            body = render_bowl_setup(conn, account, "No games were added. Check all game details and assign only one championship game.", form.get("bulk_game_count"), form)
            conn.close()
            return html_response(start_response, body, status="400 Bad Request")

    if path == "/commissioner/bowl/picks" and method in {"GET", "POST"}:
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        if method == "POST":
            form = read_post_data(environ)
            error = save_bowl_commissioner_picks(conn, form)
            if error:
                body = render_bowl_commissioner_picks(conn, account, fetch_week_id(form.get("entry_id")), error)
                conn.close()
                return html_response(start_response, body, status="400 Bad Request")
            conn.close()
            return redirect(start_response, "/commissioner/bowl/picks?entry_id=" + urllib.parse.quote(form["entry_id"]) + "&saved=1")
        body = render_bowl_commissioner_picks(conn, account, fetch_week_id(query.get("entry_id", [None])[0]), "Picks saved." if query.get("saved", [""])[0] == "1" else "")
        conn.close()
        return html_response(start_response, body)

    if path.startswith("/commissioner/bowl/delete/") and method in {"GET", "POST"}:
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        game_id = fetch_week_id(path[len("/commissioner/bowl/delete/"):])
        game = conn.execute("SELECT * FROM bowl_games WHERE id = ?", (game_id,)).fetchone()
        if not game:
            conn.close()
            return text_response(start_response, "Game not found", status="404 Not Found")
        if method == "POST" and read_post_data(environ).get("confirm_delete") == "yes":
            conn.execute("DELETE FROM bowl_picks WHERE game_id = ?", (game_id,))
            if game["is_championship"]:
                conn.execute("DELETE FROM bowl_tiebreakers")
                conn.execute("DELETE FROM bowl_championship_result")
            conn.execute("DELETE FROM bowl_games WHERE id = ?", (game_id,))
            conn.commit()
            conn.close()
            return redirect(start_response, "/commissioner/bowl")
        warning = " This will also remove all championship guesses and results." if game["is_championship"] else ""
        body = render_layout("Pigskin Junkies | Delete bowl game", f'''<section class="panel"><h1>Delete {esc(matchup_name(game))}?</h1>
            <div class="callout">This permanently removes the game and all picks for it.{warning}</div>
            <form method="post"><input type="hidden" name="confirm_delete" value="yes" />
            <button class="button button--danger" type="submit">Confirm delete</button>
            <a class="button button--ghost" href="/commissioner/bowl">Cancel</a></form></section>''', "/commissioner", account)
        conn.close()
        return html_response(start_response, body)

    if path.startswith("/commissioner/bowl/game/") and method in {"GET", "POST"}:
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        game_id = fetch_week_id(path[len("/commissioner/bowl/game/"):])
        game = conn.execute("SELECT * FROM bowl_games WHERE id = ?", (game_id,)).fetchone()
        if not game:
            conn.close()
            return text_response(start_response, "Game not found", status="404 Not Found")
        if method == "POST":
            error = update_bowl_game(conn, game_id, read_post_data(environ))
            if not error:
                conn.close()
                return redirect(start_response, "/commissioner/bowl")
            body = render_bowl_editor(conn, account, game, error)
            conn.close()
            return html_response(start_response, body, status="400 Bad Request")
        body = render_bowl_editor(conn, account, game)
        conn.close()
        return html_response(start_response, body)

    if path.startswith("/commissioner/game/") and path.endswith("/edit") and method == "GET":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        game_id = fetch_week_id(path.removeprefix("/commissioner/game/").removesuffix("/edit").strip("/"))
        body = render_game_editor(conn, account, game_id) if game_id else render_game_editor(conn, account, -1)
        conn.close()
        return html_response(start_response, body)

    if path == "/commissioner/picks" and method == "GET":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        body = render_commissioner_picks(
            conn, account, query.get("week_id", [None])[0], query.get("entry_id", [None])[0],
            "Picks saved for this entry." if query.get("saved", [""])[0] == "1" else "",
        )
        conn.close()
        return html_response(start_response, body)

    if path in {"/commissioner/weekly", "/commissioner/tracker", "/commissioner/participants", "/commissioner/weeks"} and method == "GET":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        section = path.rsplit("/", 1)[-1]
        body, sentinel = render_commissioner(
            conn,
            account,
            section=section,
            week_id=query.get("week_id", [None])[0],
            bulk_game_count=query.get("bulk_game_count", [1])[0],
        )
        conn.close()
        return html_response(start_response, body)

    if path == "/commissioner/save" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        form = read_post_data(environ)
        save_commissioner_changes(conn, form)
        conn.close()
        return redirect(start_response, commissioner_week_url(form))

    if path == "/commissioner/game/add" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        form = read_post_data(environ)
        add_game(conn, form)
        conn.close()
        return redirect(start_response, commissioner_week_url(form))

    if path == "/commissioner/game/bulk-add" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        form = read_post_data(environ)
        add_bulk_games(conn, form)
        conn.close()
        return redirect(start_response, commissioner_week_url(form))

    if path == "/commissioner/picks/save" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        saved = save_commissioner_picks(conn, read_post_data(environ))
        conn.close()
        if not saved:
            return redirect(start_response, "/commissioner/picks")
        return redirect(start_response, f"/commissioner/picks?week_id={saved['week_id']}&entry_id={saved['entry_id']}&saved=1")

    if path.startswith("/commissioner/game/move/") and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        form = read_post_data(environ)
        game_id = fetch_week_id(path.rsplit("/", 1)[-1])
        updated_week_id = move_game(conn, game_id, form.get("direction")) if game_id else None
        conn.close()
        return redirect(start_response, f"/commissioner/weekly?week_id={updated_week_id}" if updated_week_id else "/commissioner/weekly")

    if path.startswith("/commissioner/game/delete/") and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        game_id = fetch_week_id(path.rsplit("/", 1)[-1])
        target = conn.execute("SELECT * FROM games WHERE id = ?", (game_id,)).fetchone() if game_id else None
        if not target:
            conn.close()
            return redirect(start_response, "/commissioner/weekly")
        form = read_post_data(environ)
        if form.get("confirm_delete") != "yes":
            body = render_delete_game_confirmation(account, target)
            conn.close()
            return html_response(start_response, body)
        updated_week_id = delete_game(conn, target["id"])
        conn.close()
        return redirect(start_response, f"/commissioner/weekly?week_id={updated_week_id}" if updated_week_id else "/commissioner/weekly")

    if path.startswith("/commissioner/game/update/") and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        form = read_post_data(environ)
        game_id = fetch_week_id(path.rsplit("/", 1)[-1])
        updated_week_id = update_game(conn, form, game_id) if game_id else None
        conn.close()
        return redirect(start_response, f"/commissioner/weekly?week_id={updated_week_id}" if updated_week_id else commissioner_week_url(form))

    if path == "/commissioner/account/add" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        create_account(conn, read_post_data(environ))
        conn.close()
        return redirect(start_response, "/commissioner/participants")

    if path == "/commissioner/account/update" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        update_account(conn, read_post_data(environ))
        conn.close()
        return redirect(start_response, "/commissioner/participants")

    if path == "/commissioner/account/delete" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        form = read_post_data(environ)
        target = conn.execute("SELECT * FROM accounts WHERE id = ?", (int(form.get("account_id") or 0),)).fetchone()
        if not target or target["id"] == account["id"]:
            conn.close()
            return redirect(start_response, "/commissioner/participants")
        if form.get("confirm_delete") != "yes":
            body = render_delete_account_confirmation(account, target)
            conn.close()
            return html_response(start_response, body)
        delete_account(conn, target["id"], account["id"])
        conn.close()
        return redirect(start_response, "/commissioner/participants")

    if path == "/commissioner/account/import" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        form = read_post_data(environ)
        import_accounts_from_csv(conn, form.get("csv_data", ""))
        conn.close()
        return redirect(start_response, "/commissioner/participants")

    if path == "/commissioner/entry/add" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        add_entry(conn, read_post_data(environ))
        conn.close()
        return redirect(start_response, "/commissioner/participants")

    if path == "/commissioner/entry/delete" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        form = read_post_data(environ)
        entry_id = fetch_week_id(form.get("entry_id"))
        target = conn.execute(
            "SELECT e.*, a.name AS account_name FROM entries e JOIN accounts a ON a.id = e.account_id WHERE e.id = ?",
            (entry_id,),
        ).fetchone() if entry_id else None
        if not target:
            conn.close()
            return redirect(start_response, "/commissioner/participants")
        if form.get("confirm_delete") != "yes":
            body = render_delete_entry_confirmation(account, target)
            conn.close()
            return html_response(start_response, body)
        delete_entry(conn, target["id"])
        conn.close()
        return redirect(start_response, "/commissioner/participants")

    if path == "/commissioner/week/select" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        set_current_week(conn, read_post_data(environ))
        conn.close()
        return redirect(start_response, "/commissioner/weeks")

    if path == "/commissioner/week/add" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        create_week(conn, read_post_data(environ))
        conn.close()
        return redirect(start_response, "/commissioner/weeks")

    if path == "/commissioner/week/delete" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login?next=commissioner")
        if not account["is_commissioner"]:
            conn.close()
            return redirect(start_response, "/picks")
        form = read_post_data(environ)
        target = fetch_week(conn, form.get("week_id"))
        if not target or target["is_current"]:
            conn.close()
            return redirect(start_response, "/commissioner/weeks")
        if form.get("confirm_delete") != "yes":
            body = render_delete_week_confirmation(account, target)
            conn.close()
            return html_response(start_response, body)
        delete_week(conn, target["id"])
        conn.close()
        return redirect(start_response, "/commissioner/weeks")

    if path == "/bowl/all-picks" and method == "GET":
        body = render_bowl_all_picks(conn, account)
        conn.close()
        return html_response(start_response, body)

    if path == "/bowl" and method == "GET":
        body = render_bowl_leaderboard(conn, account)
        conn.close()
        return html_response(start_response, body)

    if path == "/bowl/picks" and method == "GET":
        if not account:
            conn.close()
            return redirect(start_response, "/login")
        entry_id = fetch_week_id(query.get("entry_id", [None])[0])
        body = render_bowl_picks(conn, account, entry_id)
        conn.close()
        return html_response(start_response, body)

    if path == "/bowl/picks/autosave" and method == "POST":
        if not account:
            conn.close()
            return text_response(start_response, "Please sign in again.", status="401 Unauthorized")
        try:
            autosave_bowl_pick(conn, account, read_post_data(environ))
        except ValueError as error:
            conn.rollback()
            conn.close()
            return text_response(start_response, str(error), status="400 Bad Request")
        conn.close()
        return text_response(start_response, "Pick saved.")

    if path == "/picks" and method == "GET":
        if query.get("contest", [""])[0] != "regular" and not query.get("entry_id", [""])[0] and bowl_contest_is_primary(conn):
            conn.close()
            return redirect(start_response, "/bowl/picks" if account else "/login")
        if account:
            entry_override = query.get("entry_id", [""])[0]
            if entry_override:
                owned = conn.execute("SELECT id FROM entries WHERE id = ? AND account_id = ?", (entry_override, account["id"])).fetchone()
                if owned:
                    headers = [cookie_header("pigskin_entry", owned["id"])]
                    body = render_picks(conn, account, active_entry_id=owned["id"])
                    conn.close()
                    return html_response(start_response, body, headers=headers)
        body = render_picks(conn, account, active_entry_id=get_active_entry_id(environ, conn, account) if account else None)
        conn.close()
        return html_response(start_response, body)

    if path == "/picks" and method == "POST":
        if not account:
            conn.close()
            return redirect(start_response, "/login")
        form = read_post_data(environ)
        message = save_picks(conn, account, form)
        entry_id = form.get("entry_id", "")
        headers = []
        if entry_id:
            headers.append(cookie_header("pigskin_entry", entry_id))
        body = render_picks(conn, account, message=message, active_entry_id=int(entry_id) if entry_id else get_active_entry_id(environ, conn, account))
        conn.close()
        return html_response(start_response, body, headers=headers)

    if path == "/picks/autosave" and method == "POST":
        if not account:
            conn.close()
            return text_response(start_response, "Please sign in again before saving picks.", status="401 Unauthorized")
        saved, message = autosave_pick(conn, account, read_post_data(environ))
        conn.close()
        return text_response(start_response, message, status="200 OK" if saved else "400 Bad Request")

    if path == "/leaderboard" and method == "GET":
        body = render_leaderboard(conn, account)
        conn.close()
        return html_response(start_response, body)

    if path == "/all-picks" and method == "GET":
        body = render_all_picks(conn, account, query.get("week_id", [None])[0])
        conn.close()
        return html_response(start_response, body)

    if path == "/trends" and method == "GET":
        body = render_trends(conn, account, query.get("contest", ["regular"])[0])
        conn.close()
        return html_response(start_response, body)

    if path == "/player" and method == "GET":
        entry_id = int(query.get("entry_id", ["0"])[0] or 0)
        week_id = int(query.get("week_id", [str(fetch_current_week(conn)["id"])])[0])
        body = render_player(conn, account, entry_id, week_id)
        conn.close()
        return html_response(start_response, body)

    conn.close()
    return text_response(start_response, "Not found", status="404 Not Found")


application = app


if __name__ == "__main__":
    init_db()
    print(f"Pigskin Junkies running on http://{HOST}:{PORT}")
    with make_server(HOST, PORT, app) as server:
        server.serve_forever()
