""""Versioned reusable skill/workflow memory with provenance and expiry.

Skills are knowledge records only. They cannot authorize capabilities or external
actions; stale/expired skills must be revalidated before use.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone, timedelta
from typing import Any, Iterable
from urllib.parse import urlparse

_ALLOWED = {"ACTIVE", "STALE", "REVOKED"}
_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{1,100}$")
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
_MAX_DESCRIPTION = 4000
_MAX_TAGS = 30
_MAX_SOURCES = 20


def _stamp(value: datetime | None = None) -> str:
    value = value or datetime.now(timezone.utc)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp_must_be_timezone_aware")
    return value.astimezone(timezone.utc).isoformat()


def _clean_text(value: str, field: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"{field}_invalid")
    if re.search(r"(?i)(api[_-]?key|password|secret|bearer|cookie)\s*[:=]", value):
        raise ValueError(f"{field}_secret_like_content")
    return value.strip()


def _skill_id(name: str, version: str) -> str:
    return "skill-" + hashlib.sha256(f"{name}@{version}".encode()).hexdigest()[:24]


class SkillRegistry:
    def __init__(self, connection: sqlite3.Connection):
        self.connection = connection
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS reusable_skills (
                skill_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                description TEXT NOT NULL,
                steps_json TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                source_urls_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_validated_at TEXT,
                expires_at TEXT,
                status TEXT NOT NULL CHECK(status IN ('ACTIVE','STALE','REVOKED')),
                UNIQUE(name,version)
            );
            CREATE TABLE IF NOT EXISTS skill_outcomes (
                outcome_id TEXT PRIMARY KEY,
                skill_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                result TEXT NOT NULL CHECK(result IN ('SUCCESS','FAILURE','PARTIAL')),
                note TEXT NOT NULL,
                observed_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_skill_outcomes_skill
                ON skill_outcomes(skill_id, observed_at);
        """)

    def save_skill(self, *, name: str, version: str, description: str,
                   steps: Iterable[str], tags: Iterable[str] = (),
                   source_urls: Iterable[str] = (), expires_at: datetime | None = None,
                   last_validated_at: datetime | None = None) -> dict[str, Any]:
        name = _clean_text(name, "name", 101).lower()
        if not _NAME.fullmatch(name):
            raise ValueError("skill_name_format_invalid")
        if not isinstance(version, str) or not _VERSION.fullmatch(version):
            raise ValueError("skill_version_semver_required")
        description = _clean_text(description, "description", _MAX_DESCRIPTION)
        step_list = [_clean_text(item, "step", 1000) for item in steps]
        if not 1 <= len(step_list) <= 40:
            raise ValueError("skill_steps_count_invalid")
        tag_list = sorted(set(_clean_text(item, "tag", 80).lower() for item in tags))
        if len(tag_list) > _MAX_TAGS:
            raise ValueError("skill_tags_count_invalid")
        urls = []
        for url in source_urls:
            parsed = urlparse(url)
            if parsed.scheme != "https" or not parsed.hostname:
                raise ValueError("skill_source_must_be_https")
            urls.append(url)
        if len(urls) > _MAX_SOURCES:
            raise ValueError("skill_source_count_invalid")
        now = _stamp()
        validated = _stamp(last_validated_at) if last_validated_at else None
        expiry = _stamp(expires_at) if expires_at else None
        status = "ACTIVE" if validated and (not expiry or datetime.fromisoformat(expiry) > datetime.now(timezone.utc)) else "STALE"
        skill_id = _skill_id(name, version)
        self.connection.execute("""
            INSERT INTO reusable_skills(skill_id,name,version,description,steps_json,tags_json,
                source_urls_json,created_at,last_validated_at,expires_at,status)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(name,version) DO UPDATE SET
              description=excluded.description,steps_json=excluded.steps_json,
              tags_json=excluded.tags_json,source_urls_json=excluded.source_urls_json,
              last_validated_at=excluded.last_validated_at,expires_at=excluded.expires_at,
              status=excluded.status
        """, (skill_id,name,version,description,json.dumps(step_list),json.dumps(tag_list),
              json.dumps(urls),now,validated,expiry,status))
        self.connection.commit()
        return self.get_skill(skill_id)

    def _refresh_staleness(self) -> None:
        now = datetime.now(timezone.utc)
        rows = self.connection.execute("SELECT skill_id,last_validated_at,expires_at,status FROM reusable_skills WHERE status='ACTIVE'").fetchall()
        for row in rows:
            expired = bool(row["expires_at"] and datetime.fromisoformat(row["expires_at"]) <= now)
            aged = bool(row["last_validated_at"] and now - datetime.fromisoformat(row["last_validated_at"]) > timedelta(days=30))
            if expired or aged or not row["last_validated_at"]:
                self.connection.execute("UPDATE reusable_skills SET status='STALE' WHERE skill_id=?", (row["skill_id"],))
        self.connection.commit()

    def get_skill(self, skill_id: str) -> dict[str, Any]:
        self._refresh_staleness()
        row = self.connection.execute("SELECT * FROM reusable_skills WHERE skill_id=?", (skill_id,)).fetchone()
        if row is None:
            raise KeyError(skill_id)
        result = dict(row)
        for field in ("steps_json","tags_json","source_urls_json"):
            result[field.removesuffix("_json")] = json.loads(result.pop(field))
        return result

    def list_skills(self, *, tag: str | None = None, include_stale: bool = False) -> list[dict[str, Any]]:
        self._refresh_staleness()
        query = "SELECT * FROM reusable_skills"
        query += " WHERE status!='REVOKED'" if include_stale else " WHERE status='ACTIVE'"
        query += " ORDER BY name,version"
        rows = self.connection.execute(query).fetchall()
        if tag is not None:
            tag = _clean_text(tag,"tag",80).lower()
            rows = [row for row in rows if tag in json.loads(row["tags_json"])]
        output=[]
        for row in rows:
            item=dict(row)
            for field in ("steps_json","tags_json","source_urls_json"):
                item[field.removesuffix("_json")]=json.loads(item.pop(field))
            output.append(item)
        return output

    def record_outcome(self, *, skill_id: str, task_id: str, result: str,
                       note: str = "", observed_at: datetime | None = None) -> dict[str, Any]:
        if result not in {"SUCCESS","FAILURE","PARTIAL"}:
            raise ValueError("skill_outcome_invalid")
        self.get_skill(skill_id)
        note = _clean_text(note, "outcome_note", 1000) if note else ""
        stamp = _stamp(observed_at)
        outcome_id = "out-" + hashlib.sha256(f"{skill_id}\\n{task_id}\\n{result}\\n{stamp}".encode()).hexdigest()[:24]
        self.connection.execute("""INSERT OR IGNORE INTO skill_outcomes
            (outcome_id,skill_id,task_id,result,note,observed_at) VALUES(?,?,?,?,?,?)""",
            (outcome_id,skill_id,task_id,result,note,stamp))
        self.connection.commit()
        row=self.connection.execute("SELECT * FROM skill_outcomes WHERE outcome_id=?",(outcome_id,)).fetchone()
        return dict(row)

    def summarize_outcomes(self, skill_id: str) -> dict[str, Any]:
        self.get_skill(skill_id)
        rows=self.connection.execute("SELECT result,COUNT(*) AS n FROM skill_outcomes WHERE skill_id=? GROUP BY result",(skill_id,)).fetchall()
        counts={row["result"]:row["n"] for row in rows}
        total=sum(counts.values())
        return {"skill_id":skill_id,"total":total,"success":counts.get("SUCCESS",0),
                "failure":counts.get("FAILURE",0),"partial":counts.get("PARTIAL",0),
                "success_rate":counts.get("SUCCESS",0)/total if total else None}
