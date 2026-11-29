"""Student task: local read-only inspection, no HTTP access or write connection."""
import argparse
import json
import sqlite3
from pathlib import Path
from app.db.connection import DB_PATH
from .events import canonical_request_id


def read_history(path: Path, *, request_id: str | None = None, limit: int = 100) -> list[dict]:
    """Open existing path.resolve().as_uri()+'?mode=ro', uri=True; always close.

    Parameterize request_id, require canonical UUID4 when present, limit int1..100.
    SELECT only explicit grade_audit fields, ORDER BY id, optional request_id.
    Decode old_values/new_values as JSON objects or None in returned dicts.
    Missing DB must fail without creating it. No plaintext SQL construction,
    autocommit writes, real credentials or local-path exception disclosure.
    """
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    if request_id is not None and not canonical_request_id(request_id):
        raise ValueError("invalid request id")
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True) as connection:
        connection.row_factory = sqlite3.Row
        if request_id is None:
            found = connection.execute(
                "SELECT id,actor_id,occurred_at,operation,request_id,old_values,new_values "
                "FROM grade_audit ORDER BY id LIMIT ?", (limit,)
            ).fetchall()
        else:
            found = connection.execute(
                "SELECT id,actor_id,occurred_at,operation,request_id,old_values,new_values "
                "FROM grade_audit WHERE request_id=? ORDER BY id LIMIT ?", (request_id, limit)
            ).fetchall()
    result = []
    for row in found:
        item = dict(row)
        for field in ("old_values", "new_values"):
            item[field] = None if item[field] is None else json.loads(item[field])
        result.append(item)
    return result


def main():
    parser = argparse.ArgumentParser(description="Read local synthetic grade audit")
    parser.add_argument("--database", type=Path, default=DB_PATH)
    parser.add_argument("--request-id")
    parser.add_argument("--limit", type=int, default=100)
    args = parser.parse_args()
    try:
        rows = read_history(args.database, request_id=args.request_id, limit=args.limit)
    except Exception:
        parser.exit(1, "audit inspection failed\n")
    print(json.dumps(rows, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
