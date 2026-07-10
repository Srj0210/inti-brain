"""inti-brain — an MCP server that connects your AI assistant to Intigriti.

Pulls your accessible Intigriti programs, their scopes (domains) and rules of
engagement into a local SQLite DB, then exposes tools that let any MCP client
(Claude Code / Desktop) search programs, pull scope, and generate an attack
briefing via `hack(handle)`.

It reuses the h1-brain public disclosed-reports database (if present) as a
general weakness-pattern knowledge base — attack techniques transfer across
platforms even though the program handles do not.

Auth: Intigriti Researcher API personal access token (Bearer).
Base:  https://api.intigriti.com/external/researcher/v1
"""
import asyncio
import json
import os
import sqlite3

import httpx
from mcp.server.fastmcp import FastMCP

# --- Config ---
INTI_API_TOKEN = os.environ["INTI_API_TOKEN"]
INTI_USERNAME = os.environ.get("INTI_USERNAME", "srj9075")
INTI_BASE_URL = "https://api.intigriti.com/external/researcher/v1"

_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(_DIR, "inti_data.db")
# Optional public disclosed-reports corpus used as a general weakness-pattern KB.
# Drop a `disclosed_reports.db` in this folder (e.g. from h1-brain) to enable the
# search_disclosed_reports / get_disclosed_report / KB hits in hack(). Absent = those
# tools degrade gracefully. Override the path with the DISCLOSED_DB_FILE env var.
DISCLOSED_DB_FILE = os.environ.get(
    "DISCLOSED_DB_FILE",
    os.path.join(_DIR, "disclosed_reports.db"),
)

mcp = FastMCP("inti-brain")


# --- Database ---

def _get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _init_db():
    conn = _get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS programs (
            id TEXT PRIMARY KEY,
            handle TEXT,
            name TEXT,
            status TEXT,
            ptype TEXT,
            confidentiality TEXT,
            min_bounty REAL,
            max_bounty REAL,
            currency TEXT,
            industry TEXT,
            following INTEGER,
            roe_description TEXT,
            request_header TEXT,
            user_agent TEXT,
            automated_tooling INTEGER,
            intigriti_me INTEGER,
            safe_harbour INTEGER,
            scope_synced INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS scopes (
            id TEXT PRIMARY KEY,
            program_handle TEXT,
            endpoint TEXT,
            asset_type TEXT,
            tier TEXT,
            is_bounty INTEGER,
            description TEXT,
            required_skills TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_programs_handle ON programs(handle);
        CREATE INDEX IF NOT EXISTS idx_scopes_program ON scopes(program_handle);
    """)
    conn.commit()
    conn.close()


def _get_disclosed_db() -> sqlite3.Connection | None:
    if not os.path.exists(DISCLOSED_DB_FILE):
        return None
    conn = sqlite3.connect(f"file:{DISCLOSED_DB_FILE}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


# --- API helpers ---

def _headers() -> dict:
    return {
        "Authorization": f"Bearer {INTI_API_TOKEN}",
        "Accept": "application/json",
    }


async def _api_get(client: httpx.AsyncClient, path: str, params: dict | None = None) -> httpx.Response:
    for _ in range(3):
        resp = await client.get(f"{INTI_BASE_URL}{path}", headers=_headers(), params=params)
        if resp.status_code == 429:
            await asyncio.sleep(30)
            continue
        resp.raise_for_status()
        return resp
    return resp


async def _fetch_all_programs() -> list:
    """Page through /programs (offset+limit) until maxCount reached."""
    records = []
    async with httpx.AsyncClient(timeout=30) as client:
        offset, limit = 0, 100
        while True:
            resp = await _api_get(client, "/programs", {"limit": limit, "offset": offset})
            body = resp.json()
            batch = body.get("records", [])
            records.extend(batch)
            max_count = body.get("maxCount", len(records))
            offset += limit
            if not batch or offset >= max_count:
                break
    return records


async def _fetch_program_detail(handle_or_id: str) -> dict:
    async with httpx.AsyncClient(timeout=30) as client:
        resp = await _api_get(client, f"/programs/{handle_or_id}")
        return resp.json()


def _program_id_for_handle(conn: sqlite3.Connection, handle: str) -> str | None:
    row = conn.execute("SELECT id FROM programs WHERE handle = ?", (handle,)).fetchone()
    return row["id"] if row else None


def _store_scope(conn: sqlite3.Connection, handle: str, detail: dict):
    """Persist domains + ROE for a program detail payload."""
    domains = (detail.get("domains") or {}).get("content", []) or []
    conn.execute("DELETE FROM scopes WHERE program_handle = ?", (handle,))
    rows = []
    for d in domains:
        tier = (d.get("tier") or {}).get("value") or "?"
        tl = tier.lower()
        # Bounty only for real tiers — "No Bounty" and "Out Of Scope" are not.
        is_bounty = 0 if (tl == "no bounty" or "out of scope" in tl) else 1
        rows.append((
            d.get("id"), handle, d.get("endpoint"),
            (d.get("type") or {}).get("value"),
            tier, is_bounty,
            d.get("description"),
            ", ".join(s.get("value", "") for s in d.get("requiredSkills", []) if isinstance(s, dict)),
        ))
    conn.executemany("INSERT OR REPLACE INTO scopes VALUES (?,?,?,?,?,?,?,?)", rows)

    roe = ((detail.get("rulesOfEngagement") or {}).get("content") or {})
    tr = roe.get("testingRequirements") or {}
    conn.execute(
        """UPDATE programs SET roe_description=?, request_header=?, user_agent=?,
           automated_tooling=?, intigriti_me=?, safe_harbour=?, scope_synced=1
           WHERE handle=?""",
        (
            roe.get("description"), tr.get("requestHeader"), tr.get("userAgent"),
            int(tr.get("automatedTooling") or 0), 1 if tr.get("intigritiMe") else 0,
            1 if roe.get("safeHarbour") else 0, handle,
        ),
    )
    return len(rows)


# --- Fetch / sync tools ---

@mcp.tool()
async def fetch_programs() -> str:
    """Sync all Intigriti programs you can access into the local DB. Run once, re-run to update."""
    records = await _fetch_all_programs()
    conn = _get_db()
    # Preserve scope_synced state by upserting program metadata only.
    for p in records:
        conn.execute(
            """INSERT INTO programs (id, handle, name, status, ptype, confidentiality,
                   min_bounty, max_bounty, currency, industry, following)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(id) DO UPDATE SET
                   handle=excluded.handle, name=excluded.name, status=excluded.status,
                   ptype=excluded.ptype, confidentiality=excluded.confidentiality,
                   min_bounty=excluded.min_bounty, max_bounty=excluded.max_bounty,
                   currency=excluded.currency, industry=excluded.industry,
                   following=excluded.following""",
            (
                p.get("id"), p.get("handle"), p.get("name"),
                (p.get("status") or {}).get("value"),
                (p.get("type") or {}).get("value"),
                (p.get("confidentialityLevel") or {}).get("value"),
                (p.get("minBounty") or {}).get("value"),
                (p.get("maxBounty") or {}).get("value"),
                (p.get("maxBounty") or {}).get("currency") or (p.get("minBounty") or {}).get("currency"),
                p.get("industry"), 1 if p.get("following") else 0,
            ),
        )
    conn.commit()
    n = conn.execute("SELECT COUNT(*) FROM programs").fetchone()[0]
    bounty = conn.execute("SELECT COUNT(*) FROM programs WHERE max_bounty > 0").fetchone()[0]
    conn.close()
    return f"Synced {len(records)} programs ({n} total in DB, {bounty} offer bounties)."


@mcp.tool()
async def fetch_program_scope(handle: str) -> str:
    """Fetch scope (domains) and rules of engagement for one program and store them.

    Args:
        handle: The program handle (e.g. 'innovapost').
    """
    conn = _get_db()
    pid = _program_id_for_handle(conn, handle)
    conn.close()
    if not pid:
        return f"Program '{handle}' not in DB. Run fetch_programs() first."
    detail = await _fetch_program_detail(pid)
    conn = _get_db()
    n = _store_scope(conn, handle, detail)
    conn.commit()
    conn.close()
    return f"Stored {n} scope entries for '{handle}'."


@mcp.tool()
async def sync_all_scopes(bounty_only: bool = True, limit: int = 60) -> str:
    """Bulk-fetch scopes+ROE for many programs (heavy: one API call each).

    Args:
        bounty_only: Only sync programs that offer bounties. Default True.
        limit: Max programs to sync this run. Default 60.
    """
    conn = _get_db()
    q = "SELECT id, handle FROM programs WHERE scope_synced = 0"
    if bounty_only:
        q += " AND max_bounty > 0"
    q += " ORDER BY max_bounty DESC LIMIT ?"
    todo = conn.execute(q, (limit,)).fetchall()
    conn.close()
    if not todo:
        return "Nothing to sync (all matching programs already have scope, or none match)."

    sem = asyncio.Semaphore(6)
    results = {}

    async def one(pid, handle):
        async with sem:
            try:
                results[handle] = await _fetch_program_detail(pid)
            except Exception as e:  # noqa: BLE001
                results[handle] = {"_error": str(e)}

    await asyncio.gather(*(one(r["id"], r["handle"]) for r in todo))

    conn = _get_db()
    ok, errs = 0, 0
    for handle, detail in results.items():
        if "_error" in detail:
            errs += 1
            continue
        _store_scope(conn, handle, detail)
        ok += 1
    conn.commit()
    conn.close()
    return f"Synced scope for {ok} programs ({errs} errors) out of {len(todo)} attempted."


# --- Search tools ---

@mcp.tool()
async def search_programs(
    query: str = "",
    bounty_only: bool = False,
    status: str = "",
    industry: str = "",
    min_max_bounty: float = 0,
    limit: int = 30,
) -> str:
    """Search your synced Intigriti programs.

    Args:
        query: Substring match on handle or name.
        bounty_only: Only programs that offer a bounty.
        status: Filter by status value (e.g. 'Open').
        industry: Substring match on industry.
        min_max_bounty: Only programs whose max bounty >= this value.
        limit: Max results.
    """
    conn = _get_db()
    sql = "SELECT * FROM programs WHERE 1=1"
    args: list = []
    if query:
        sql += " AND (handle LIKE ? OR name LIKE ?)"
        args += [f"%{query}%", f"%{query}%"]
    if bounty_only:
        sql += " AND max_bounty > 0"
    if status:
        sql += " AND status LIKE ?"
        args.append(f"%{status}%")
    if industry:
        sql += " AND industry LIKE ?"
        args.append(f"%{industry}%")
    if min_max_bounty:
        sql += " AND max_bounty >= ?"
        args.append(min_max_bounty)
    sql += " ORDER BY max_bounty DESC, handle LIMIT ?"
    args.append(limit)
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    if not rows:
        return "No programs found. Run fetch_programs() if the DB is empty."
    out = [f"{len(rows)} program(s):", ""]
    for r in rows:
        bounty = ""
        if r["max_bounty"]:
            bounty = f" — {r['min_bounty']:.0f}–{r['max_bounty']:.0f} {r['currency'] or ''}".rstrip()
        synced = " [scope synced]" if r["scope_synced"] else ""
        out.append(f"- `{r['handle']}` — {r['name']} [{r['status']}/{r['ptype']}]{bounty} · {r['industry'] or '?'}{synced}")
    return "\n".join(out)


@mcp.tool()
async def search_scopes(
    program: str = "",
    asset: str = "",
    bounty_only: bool = False,
    asset_type: str = "",
    limit: int = 50,
) -> str:
    """Search synced scope entries across programs.

    Args:
        program: Filter by program handle.
        asset: Substring match on the endpoint.
        bounty_only: Only bounty-eligible scope entries.
        asset_type: Filter by type (e.g. 'Wildcard', 'iOS', 'Android', 'Url').
        limit: Max results.
    """
    conn = _get_db()
    sql = "SELECT * FROM scopes WHERE 1=1"
    args: list = []
    if program:
        sql += " AND program_handle = ?"
        args.append(program)
    if asset:
        sql += " AND endpoint LIKE ?"
        args.append(f"%{asset}%")
    if bounty_only:
        sql += " AND is_bounty = 1"
    if asset_type:
        sql += " AND asset_type LIKE ?"
        args.append(f"%{asset_type}%")
    sql += " ORDER BY is_bounty DESC, program_handle LIMIT ?"
    args.append(limit)
    rows = conn.execute(sql, args).fetchall()
    conn.close()
    if not rows:
        return "No scope entries found. Run fetch_program_scope(handle) or sync_all_scopes() first."
    out = [f"{len(rows)} scope entrie(s):", ""]
    for r in rows:
        tag = "💰" if r["is_bounty"] else "∅"
        desc = f" — {r['description']}" if r["description"] else ""
        out.append(f"{tag} [{r['program_handle']}] `{r['endpoint']}` ({r['asset_type']}, {r['tier']}){desc}")
    return "\n".join(out)


@mcp.tool()
async def get_program(handle: str) -> str:
    """Full detail for one program: bounty range, ROE, testing headers, safe harbour, and full scope.

    Auto-fetches scope from the API if not yet synced.

    Args:
        handle: The program handle.
    """
    conn = _get_db()
    prog = conn.execute("SELECT * FROM programs WHERE handle = ?", (handle,)).fetchone()
    conn.close()
    if not prog:
        return f"Program '{handle}' not in DB. Run fetch_programs() first."
    if not prog["scope_synced"]:
        await fetch_program_scope(handle)
        conn = _get_db()
        prog = conn.execute("SELECT * FROM programs WHERE handle = ?", (handle,)).fetchone()
        conn.close()

    conn = _get_db()
    scopes = conn.execute("SELECT * FROM scopes WHERE program_handle = ? ORDER BY is_bounty DESC", (handle,)).fetchall()
    conn.close()

    lines = [f"# {prog['name']} (`{handle}`)", ""]
    lines.append(f"- Status: {prog['status']} · Type: {prog['ptype']} · Confidentiality: {prog['confidentiality']}")
    if prog["max_bounty"]:
        lines.append(f"- Bounty: {prog['min_bounty']:.0f}–{prog['max_bounty']:.0f} {prog['currency'] or ''}")
    lines.append(f"- Industry: {prog['industry'] or '?'}")
    lines.append(f"- Safe harbour: {'YES' if prog['safe_harbour'] else 'no'} · Automated tooling: {'allowed' if prog['automated_tooling'] else 'restricted/no'}")
    if prog["request_header"]:
        lines.append(f"- **Required request header:** `{prog['request_header']}`")
    if prog["user_agent"]:
        lines.append(f"- Required User-Agent: `{prog['user_agent']}`")
    lines.append("")
    lines.append("## Scope")
    for s in scopes:
        if "out of scope" in (s["tier"] or "").lower():
            tag = "⛔ OOS"
        elif s["is_bounty"]:
            tag = "💰"
        else:
            tag = "∅ (no bounty)"
        desc = f" — {s['description']}" if s["description"] else ""
        skills = f" [skills: {s['required_skills']}]" if s["required_skills"] else ""
        lines.append(f"- {tag} `{s['endpoint']}` ({s['asset_type']}, {s['tier']}){desc}{skills}")
    if prog["roe_description"]:
        lines.append("")
        lines.append("## Rules of Engagement")
        lines.append(prog["roe_description"])
    return "\n".join(lines)


# --- Disclosed-report pattern KB (reused from h1-brain) ---

@mcp.tool()
async def search_disclosed_reports(query: str = "", weakness: str = "", limit: int = 15) -> str:
    """Full-text search the public disclosed bounty-report corpus (general weakness-pattern KB).

    Args:
        query: Full-text query over title + write-up.
        weakness: Filter by weakness name substring.
        limit: Max results.
    """
    conn = _get_disclosed_db()
    if conn is None:
        return "Disclosed-reports DB not available (expected h1-brain/disclosed_reports.db)."
    try:
        if query:
            rows = conn.execute(
                """SELECT d.id, d.title, d.weakness_name, d.program_handle, d.bounty_amount
                   FROM disclosed_reports_fts f JOIN disclosed_reports d ON d.id = f.rowid
                   WHERE disclosed_reports_fts MATCH ?
                   ORDER BY rank LIMIT ?""",
                (query, limit),
            ).fetchall()
        else:
            sql = "SELECT id, title, weakness_name, program_handle, bounty_amount FROM disclosed_reports WHERE 1=1"
            args: list = []
            if weakness:
                sql += " AND weakness_name LIKE ?"
                args.append(f"%{weakness}%")
            sql += " ORDER BY bounty_amount DESC LIMIT ?"
            args.append(limit)
            rows = conn.execute(sql, args).fetchall()
    except sqlite3.OperationalError as e:
        conn.close()
        return f"Query error: {e}"
    conn.close()
    if not rows:
        return "No disclosed reports matched."
    out = [f"{len(rows)} disclosed report(s):", ""]
    for r in rows:
        amt = f"${r['bounty_amount']:,.0f}" if r["bounty_amount"] else "$?"
        out.append(f"- #{r['id']} [{r['weakness_name'] or '?'}] {r['title']} — {r['program_handle'] or '?'} ({amt})")
    out.append("\nUse get_disclosed_report(id) for the full write-up.")
    return "\n".join(out)


@mcp.tool()
async def get_disclosed_report(report_id: int) -> str:
    """Full write-up of a disclosed report from the pattern KB.

    Args:
        report_id: The disclosed report id.
    """
    conn = _get_disclosed_db()
    if conn is None:
        return "Disclosed-reports DB not available."
    r = conn.execute("SELECT * FROM disclosed_reports WHERE id = ?", (report_id,)).fetchone()
    conn.close()
    if not r:
        return f"Report #{report_id} not found."
    amt = f"${r['bounty_amount']:,.0f}" if r["bounty_amount"] else "$?"
    return (
        f"# #{r['id']} {r['title']}\n\n"
        f"- Weakness: {r['weakness_name'] or '?'}\n- Program: {r['program_handle'] or '?'}\n"
        f"- Asset: {r['asset_identifier'] or '?'} ({r['asset_type'] or '?'})\n- Bounty: {amt}\n\n"
        f"## Write-up\n{r['vulnerability_information'] or '(empty)'}"
    )


# --- The main entry point: hack(handle) ---

@mcp.tool()
async def hack(handle: str) -> str:
    """Start a hacking session on an Intigriti program. Pulls fresh scope + ROE,
    highlights bounty-eligible untouched assets, mines the disclosed-pattern KB,
    and returns an actionable attack briefing.

    Args:
        handle: The program handle.
    """
    conn = _get_db()
    if conn.execute("SELECT COUNT(*) FROM programs").fetchone()[0] == 0:
        conn.close()
        await fetch_programs()
        conn = _get_db()
    prog = conn.execute("SELECT * FROM programs WHERE handle = ?", (handle,)).fetchone()
    conn.close()
    if not prog:
        return f"Program '{handle}' not found. Run fetch_programs() and check the handle with search_programs()."

    # Fresh scope pull
    detail = await _fetch_program_detail(prog["id"])
    conn = _get_db()
    _store_scope(conn, handle, detail)
    conn.commit()
    prog = conn.execute("SELECT * FROM programs WHERE handle = ?", (handle,)).fetchone()
    scopes = [dict(r) for r in conn.execute(
        "SELECT * FROM scopes WHERE program_handle = ? ORDER BY is_bounty DESC", (handle,)
    ).fetchall()]
    conn.close()

    def _oos(s):
        return "out of scope" in (s["tier"] or "").lower()
    bounty = [s for s in scopes if s["is_bounty"]]
    oos = [s for s in scopes if _oos(s)]
    no_bounty = [s for s in scopes if not s["is_bounty"] and not _oos(s)]

    lines = [f"# Hacking Session: {handle} — {prog['name']}", ""]
    lines.append("## Program")
    if prog["max_bounty"]:
        lines.append(f"- Bounty: **{prog['min_bounty']:.0f}–{prog['max_bounty']:.0f} {prog['currency'] or ''}** · Status: {prog['status']}")
    else:
        lines.append(f"- No bounty (VDP) · Status: {prog['status']}")
    lines.append(f"- Industry: {prog['industry'] or '?'} · Safe harbour: {'YES' if prog['safe_harbour'] else 'no'} · Automated tooling: {'allowed' if prog['automated_tooling'] else 'RESTRICTED — check ROE'}")
    if prog["request_header"]:
        rh = prog["request_header"].replace("{Username}", INTI_USERNAME)
        lines.append(f"- ⚠️ **Send this header on every request:** `{rh}`")
    if prog["user_agent"]:
        lines.append(f"- ⚠️ Required User-Agent: `{prog['user_agent']}`")

    lines.append("")
    lines.append("## Scope — Bounty Eligible (hit these first)")
    if bounty:
        for s in bounty:
            desc = f" — {s['description']}" if s["description"] else ""
            lines.append(f"- 💰 `{s['endpoint']}` ({s['asset_type']}, {s['tier']}){desc}")
    else:
        lines.append("_No bounty-eligible assets — this is a no-bounty/VDP program._")

    if no_bounty:
        lines.append("")
        lines.append("## Scope — No Bounty (lower priority)")
        for s in no_bounty:
            lines.append(f"- ∅ `{s['endpoint']}` ({s['asset_type']})")

    if oos:
        lines.append("")
        lines.append("## ⛔ OUT OF SCOPE — do NOT test these")
        for s in oos:
            desc = f" — {s['description']}" if s["description"] else ""
            lines.append(f"- ⛔ `{s['endpoint']}` ({s['asset_type']}){desc}")

    # Weakness-pattern hints from the KB (matched by program name keyword)
    kb = _get_disclosed_db()
    if kb is not None:
        kw = (prog["name"] or handle).split()[0]
        try:
            rows = kb.execute(
                """SELECT d.id, d.title, d.weakness_name, d.bounty_amount
                   FROM disclosed_reports_fts f JOIN disclosed_reports d ON d.id=f.rowid
                   WHERE disclosed_reports_fts MATCH ? ORDER BY rank LIMIT 8""",
                (kw,),
            ).fetchall()
        except sqlite3.OperationalError:
            rows = []
        kb.close()
        if rows:
            lines.append("")
            lines.append(f"## Pattern KB hits for \"{kw}\" (technique inspiration, not same-program)")
            for r in rows:
                amt = f"${r['bounty_amount']:,.0f}" if r["bounty_amount"] else "$?"
                lines.append(f"- #{r['id']} [{r['weakness_name'] or '?'}] {r['title']} ({amt})")
            lines.append("_Use search_disclosed_reports(query=...) to mine techniques for these asset/weakness types._")

    if prog["roe_description"]:
        lines.append("")
        lines.append("## Rules of Engagement")
        lines.append(prog["roe_description"])

    instr = os.path.join(_DIR, "hack_instructions.md")
    if os.path.exists(instr):
        with open(instr) as f:
            lines.append("")
            lines.append(f.read().replace("{handle}", handle))
    return "\n".join(lines)


_init_db()

if __name__ == "__main__":
    mcp.run()
