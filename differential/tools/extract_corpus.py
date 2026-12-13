#!/usr/bin/env python3
"""Snapshots every contract source the repository ships or tests into fixtures/corpus."""
import hashlib
import pathlib
import re
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "differential" / "fixtures" / "corpus"
TESTS = ROOT / "silverscript-lang" / "tests"

RAW = re.compile(r'r(#*)"(.*?)"\1', re.S)
PLAIN = re.compile(r'(?<![r#\w])"((?:[^"\\]|\\.)*)"', re.S)
PLACEHOLDER = re.compile(r"(?<!\{)\{[A-Za-z_0-9:.?]*\}(?!\})")
CONTRACT = re.compile(r"(^|\n)\s*contract\s+[A-Za-z_]\w*\s*\(", re.S)


def unescape_plain(text):
    return bytes(text, "utf-8").decode("unicode_escape")


def literals(code):
    spans = []
    for m in RAW.finditer(code):
        spans.append((m.start(), m.group(2), True))
    taken = [(s, s + len(t)) for s, t, _ in spans]
    for m in PLAIN.finditer(code):
        if any(a <= m.start() < b + 4 for a, b in taken):
            continue
        spans.append((m.start(), m.group(1), False))
    return sorted(spans)


def normalise(code, start, text, raw):
    if not raw:
        text = unescape_plain(text)
    window = code[max(0, start - 200):start]
    in_format = re.search(r"format!\(\s*$", window) is not None or "{{" in text
    if in_format:
        if PLACEHOLDER.search(text):
            return None
        text = text.replace("{{", "{").replace("}}", "}")
    return text


def tutorial_sources(markdown):
    blocks, cur, lang, inside = [], [], None, False
    for line in markdown.splitlines():
        if line.startswith("```"):
            if not inside:
                inside, lang, cur = True, line[3:].strip(), []
            else:
                if lang == "javascript":
                    blocks.append("\n".join(cur).rstrip())
                inside = False
            continue
        if inside:
            cur.append(line)
    return [b.strip() for b in blocks if CONTRACT.search(b.strip())]


def main():
    # `harness/` holds contracts written for this crate and is kept.
    if OUT.exists():
        for group in OUT.iterdir():
            if group.is_dir() and group.name != "harness":
                shutil.rmtree(group)
    seen = set()
    for path in sorted((OUT / "harness").glob("*.sil")) if (OUT / "harness").exists() else []:
        seen.add(hashlib.sha256(re.sub(r"\s+", " ", path.read_text().strip("\n") + "\n").strip().encode()).hexdigest())
    count = 0

    def emit(group, name, text):
        nonlocal count
        text = text.strip("\n") + "\n"
        digest = hashlib.sha256(re.sub(r"\s+", " ", text).strip().encode()).hexdigest()
        if digest in seen:
            return
        seen.add(digest)
        path = OUT / group / f"{name}.sil"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        count += 1

    for path in sorted((TESTS / "examples").glob("*.sil")):
        emit("examples", path.stem, path.read_text())
    for path in sorted((TESTS / "apps" / "chess").glob("*.sil")):
        emit("chess", path.stem, path.read_text())
    for path in sorted((TESTS / "silverc-test-files").glob("*.sil")):
        emit("silverc", path.stem, path.read_text())
    for path in sorted((TESTS / "covenant_declaration_ast_fixtures").glob("*.sil")):
        source, _, lowered = path.read_text().partition("// --- lowered ---")
        emit("covenant_declaration_ast", path.stem, source)
        if lowered.strip():
            emit("covenant_declaration_ast", path.stem + "_lowered", lowered)
    for i, block in enumerate(tutorial_sources((ROOT / "docs" / "TUTORIAL.md").read_text())):
        emit("tutorial", f"block_{i:03}", block)

    for path in sorted(TESTS.glob("*.rs")):
        code = path.read_text()
        for start, text, raw in literals(code):
            if not CONTRACT.search(text):
                continue
            text = normalise(code, start, text, raw)
            if text is None:
                continue
            line = code.count("\n", 0, start) + 1
            emit(path.stem.removesuffix("_tests"), f"l{line:05}", text)

    for extra in sys.argv[1:]:
        for path in sorted(pathlib.Path(extra).rglob("*.sil")):
            rel = path.relative_to(extra).with_suffix("")
            emit("dotk", "_".join(rel.parts), path.read_text())
    print(f"{count} sources")


if __name__ == "__main__":
    main()
