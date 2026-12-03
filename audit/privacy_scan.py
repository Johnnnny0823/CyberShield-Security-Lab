"""Pre-publication privacy scan (read-only).

1. Every blob ever committed on any branch of this repo (full history, not only HEAD).
2. The untracked LLM cache files in results/llm_cache/.
3. The dashboard branch commits that are not on its main (passed as --dash <repo> <range>).
Reports pattern hits by file/blob; prints matched text truncated and masked. Writes audit/privacy_scan.json.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
PATTERNS = {
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "aws_key": r"AKIA[0-9A-Z]{16}",
    "github_token": r"gh[pousr]_[A-Za-z0-9]{30,}",
    "openai_like_key": r"sk-[A-Za-z0-9_-]{20,}",
    "anthropic_key": r"sk-ant-[A-Za-z0-9_-]{20,}",
    "jwt": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "slack_token": r"xox[abpr]-[A-Za-z0-9-]{10,}",
    "bearer": r"[Bb]earer\s+[A-Za-z0-9._-]{20,}",
    "env_assignment": r"(?m)^(POSTGRES_PASSWORD|SECRET_KEY|JWT_SECRET|OPENAI_API_KEY|ANTHROPIC_API_KEY|DATABASE_URL)\s*=",
    "codex_auth": r"\"(access_token|refresh_token|id_token)\"\s*:",
    "windows_user_path": r"[Cc]:[\\/]+Users[\\/]+[A-Za-z0-9_.-]+",
    "onedrive_path": r"OneDrive",
    "email": r"[A-Za-z0-9._%+-]+@(?!example\.)[A-Za-z0-9.-]+\.(com|net|org|io|tw|edu)",
    "ipv4_private_lan": r"\b(?:10|192\.168)\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b",
}
RX = {k: re.compile(v) for k, v in PATTERNS.items()}


def git(repo, *args):
    return subprocess.run(["git", "-c", f"safe.directory={Path(repo).as_posix()}", "-C", str(repo), *args],
                          capture_output=True, check=True).stdout


def mask(s):
    s = s.strip()
    return s if len(s) <= 12 else s[:6] + "…" + s[-3:]


def scan_text(text):
    out = {}
    for k, rx in RX.items():
        hits = sorted({mask(m.group(0)) for m in rx.finditer(text)})
        if hits:
            out[k] = hits[:5]
    return out


def history_blobs(repo, rev_range="--all"):
    """(path, blob) for every blob reachable in the range."""
    seen, res = set(), []
    revs = git(repo, "rev-list", *rev_range.split()).decode().split()
    for c in revs:
        for line in git(repo, "ls-tree", "-r", c).decode("utf-8", "replace").splitlines():
            meta, path = line.split("\t", 1)
            _, typ, sha = meta.split()
            if typ == "blob" and sha not in seen:
                seen.add(sha)
                res.append((path, sha))
    return revs, res


def scan_repo(repo, rev_range="--all"):
    revs, blobs = history_blobs(repo, rev_range)
    findings = {}
    for path, sha in blobs:
        data = git(repo, "cat-file", "-p", sha)
        if b"\x00" in data[:4096]:
            continue
        hits = scan_text(data.decode("utf-8", "replace"))
        if hits:
            findings.setdefault(path, []).append({"blob": sha[:10], "hits": hits})
    authors = sorted(set(git(repo, "log", "--format=%an <%ae>|%cn <%ce>", *rev_range.split()).decode().split("\n")) - {""})
    return {"commits": len(revs), "unique_blobs": len(blobs), "files_with_hits": findings, "author_committer": authors}


def main():
    report = {"lab_history": scan_repo(LAB)}
    tracked = set(git(LAB, "ls-files", "results/llm_cache").decode().split())
    cache = {"untracked": 0, "files_with_hits": {}, "fields": set(), "models": set(), "prompt_versions": set()}
    for f in sorted((LAB / "results" / "llm_cache").glob("*.json")):
        rel = f.relative_to(LAB).as_posix()
        if rel in tracked:
            continue
        cache["untracked"] += 1
        text = f.read_text(encoding="utf-8", errors="replace")
        hits = scan_text(text)
        if hits:
            cache["files_with_hits"][f.name] = hits
        try:
            d = json.loads(text)
            cache["fields"] |= set(d) if isinstance(d, dict) else set()
            for k in ("model",):
                if isinstance(d, dict) and k in d:
                    cache["models"].add(str(d[k]))
        except json.JSONDecodeError:
            cache["fields"].add("<not json>")
    cache = {k: sorted(v) if isinstance(v, set) else v for k, v in cache.items()}
    report["llm_cache_untracked"] = cache
    if "--dash" in sys.argv:
        i = sys.argv.index("--dash")
        report["dashboard_branch"] = scan_repo(Path(sys.argv[i + 1]), sys.argv[i + 2])
    (LAB / "audit" / "privacy_scan.json").write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
    for k, v in report.items():
        print("==", k, {x: y for x, y in v.items() if x != "files_with_hits"})
        for path, h in v["files_with_hits"].items():
            print("   ", path, h if isinstance(h, dict) else [x["hits"] for x in h][:2])


if __name__ == "__main__":
    main()
