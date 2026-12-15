"""Shared helpers for reading a pull request against the code graph.

The graph (codegraph.db) is built nightly from main, so a PR is located by
its base-side ("old") line numbers: a changed hunk seeds the innermost graph
symbols whose line spans overlap it. Used by codegraph-pr-risk.py (blast
radius) and codegraph-cartographer.py --pr-candidates (Detector seeding).

Stdlib only and Python 3.9-compatible: the callers run under the system
python3 as well as the venv.
"""
import re

CODE_EXT = ('.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx', '.mm')
_HUNK = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@ ?(.*)$')
# The enclosing definition git prints after a hunk header, e.g.
# "void MainWindow::wireMeters()" or "class RadioModel : public QObject".
_QUALIFIED = re.compile(r'((?:[A-Za-z_]\w*::)+~?[A-Za-z_]\w*)\s*\(')
_TYPE = re.compile(r'^(?:class|struct)\s+(?:\w+\s+)?([A-Za-z_]\w*)\b')


def in_graph_scope(path):
    """The graph covers C/C++ sources under src/."""
    return bool(path) and path.startswith('src/') and path.endswith(CODE_EXT)


def _collapse(lines):
    spans, start, prev = [], None, None
    for n in sorted(set(lines)):
        if start is None:
            start = prev = n
        elif n == prev + 1:
            prev = n
        else:
            spans.append((start, prev))
            start = prev = n
    if start is not None:
        spans.append((start, prev))
    return spans


def _hunk_context(text):
    """Qualified method name (Class::method) or type name from the text git
    prints after a hunk header; '' when it names neither."""
    m = _QUALIFIED.search(text)
    if m:
        return m.group(1)
    m = _TYPE.match(text.strip())
    return m.group(1) if m else ''


def parse_ranges(diff_text):
    """Changed base-side line ranges per in-scope file.

    Returns {'ranges': {old_path: [(start, end), ...]},
             'contexts': {old_path: [enclosing definition names]},
             'new_files': [...]}.
    Context lines are skipped, so -U0 and default diffs give the same spans;
    an insertion marks the base line it follows. Files absent from the base
    (/dev/null) are listed in new_files.
    """
    marked, contexts, new_files = {}, {}, []
    old_path = new_path = None
    cur, old_line = None, 0
    for line in diff_text.splitlines():
        if line.startswith('diff --git '):
            cur = old_path = new_path = None
            continue
        if line.startswith('--- '):
            p = line[4:].strip()
            old_path = None if p == '/dev/null' else (p[2:] if p.startswith('a/') else p)
            continue
        if line.startswith('+++ '):
            p = line[4:].strip()
            new_path = None if p == '/dev/null' else (p[2:] if p.startswith('b/') else p)
            cur = None
            if old_path is None and new_path and in_graph_scope(new_path):
                new_files.append(new_path)
            elif old_path and in_graph_scope(old_path):
                cur = old_path
                marked.setdefault(cur, [])
            continue
        if cur is None:
            continue
        m = _HUNK.match(line)
        if m:
            start, count = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
            # "-a,0" inserts after base line a; otherwise the hunk starts at a.
            old_line = start + 1 if count == 0 else start
            ctx = _hunk_context(m.group(3) or '')
            if ctx:
                contexts.setdefault(cur, [])
                if ctx not in contexts[cur]:
                    contexts[cur].append(ctx)
            continue
        if line.startswith('-'):
            marked[cur].append(old_line)
            old_line += 1
        elif line.startswith('+'):
            marked[cur].append(max(old_line - 1, 1))
        elif line.startswith(' '):
            old_line += 1
    return {'ranges': {p: _collapse(ls) for p, ls in marked.items() if ls},
            'contexts': {p: c for p, c in contexts.items() if marked.get(p)},
            'new_files': sorted(set(new_files))}


def _named(conn, names):
    """Graph symbols for hunk-context names: Class::method matches a
    qualified name ending in it; a bare type name matches a class/struct."""
    ids = set()
    for n in names:
        last = n.rsplit('::', 1)[-1]
        if '::' in n:
            rows = conn.execute(
                "SELECT id FROM symbols WHERE name = ? AND (qualified_name = ? OR qualified_name LIKE ?)",
                (last, n, '%::' + n)).fetchall()
        else:
            rows = conn.execute(
                "SELECT id FROM symbols WHERE name = ? AND kind IN ('class', 'struct')", (last,)).fetchall()
        ids.update(r[0] for r in rows)
    return ids


def changed_paths(diff_text):
    """Every path the diff leaves in the head (new side), in order, deduped."""
    out = []
    for line in diff_text.splitlines():
        if line.startswith('+++ '):
            p = line[4:].strip()
            if p != '/dev/null':
                p = p[2:] if p.startswith('b/') else p
                if p not in out:
                    out.append(p)
    return out


def _minimal(overlapping):
    """Drop any span that contains another overlapping span (a class around
    the method that actually changed)."""
    keep = []
    for s in overlapping:
        if not any(o['id'] != s['id'] and s['lo'] <= o['lo'] and o['hi'] <= s['hi']
                   and (o['lo'], o['hi']) != (s['lo'], s['hi']) for o in overlapping):
            keep.append(s)
    return keep


def _stem_siblings(conn, path):
    """Symbols of Foo.h/Foo.cpp next to a file the graph has no symbols for."""
    base = path.rsplit('.', 1)[0]
    rows = conn.execute(
        "SELECT id, file_path FROM symbols WHERE kind != 'concept' AND file_path LIKE ? ",
        (base + '.%',)).fetchall()
    return [r[0] for r in rows if r[1] != path and r[1].rsplit('.', 1)[0] == base]


def seed_symbols(conn, parsed):
    """Graph symbol ids a PR's changes seed, and how each file was seeded.

    The graph records a method at its declaration in the header, so a hunk in
    a .cpp method body overlaps no symbol span there; the method comes from
    the enclosing definition git names in the hunk header instead.

    Per file: 'symbols' (the hunks' enclosing definitions and the innermost
    symbols whose spans overlap them), 'outside' (neither found: include
    lines, declarations of members the graph does not have yet; these seed
    nothing, as the call graph cannot place them), 'sibling' (the file has
    no symbols of its own: the same-stem header/source), or 'unmapped'.
    """
    seeds, modes = set(), {}
    contexts = parsed.get('contexts', {})
    for path, spans in parsed['ranges'].items():
        rows = conn.execute(
            "SELECT id, line_number, end_line FROM symbols "
            "WHERE file_path = ? AND kind != 'concept' AND line_number IS NOT NULL",
            (path,)).fetchall()
        syms = [{'id': r[0], 'lo': r[1], 'hi': r[2] if r[2] is not None else r[1]} for r in rows]
        hit = _named(conn, contexts.get(path, []))
        for a, b in spans:
            overlapping = [s for s in syms if s['lo'] <= b and s['hi'] >= a]
            hit.update(s['id'] for s in _minimal(overlapping))
        if not hit and not syms:
            sib = _stem_siblings(conn, path)
            seeds.update(sib)
            modes[path] = 'sibling' if sib else 'unmapped'
            continue
        if hit:
            seeds.update(hit)
            modes[path] = 'symbols'
        else:
            modes[path] = 'outside'
    for path in parsed['new_files']:
        sib = _stem_siblings(conn, path)
        seeds.update(sib)
        modes[path] = 'sibling' if sib else 'unmapped'
    return seeds, modes


def neighbours(conn, seeds, hops, direction, kinds=('calls',), cap=2000):
    """{symbol_id: distance} reached from seeds within `hops` edges.

    direction 'callers' walks edges into the frontier, 'callees' out of it.
    Seeds themselves are excluded. `cap` bounds the result for hub symbols.
    """
    src, dst = ('src_id', 'dst_id') if direction == 'callers' else ('dst_id', 'src_id')
    kph = ','.join('?' * len(kinds))
    seen = {s: 0 for s in seeds}
    frontier = list(seeds)
    for d in range(1, hops + 1):
        if not frontier or len(seen) >= cap:
            break
        nxt = []
        for i in range(0, len(frontier), 500):
            chunk = frontier[i:i + 500]
            ph = ','.join('?' * len(chunk))
            for (sid,) in conn.execute(
                    f'SELECT DISTINCT {src} FROM edges WHERE {dst} IN ({ph}) AND kind IN ({kph})',
                    list(chunk) + list(kinds)):
                if sid not in seen:
                    seen[sid] = d
                    nxt.append(sid)
        frontier = nxt
    for s in seeds:
        seen.pop(s, None)
    return seen
