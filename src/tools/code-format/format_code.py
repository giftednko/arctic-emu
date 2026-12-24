"""Formats the code of the repository, so that a person can read it.

C and C++: clang-format breaks the lines and spacing.py separates the paragraphs. The other languages have formatters of
their own, and spacing_by_indentation.py separates their paragraphs.

    python src/tools/code-format/format_code.py                   every file git knows
    python src/tools/code-format/format_code.py <path>...         these files or directories
    python src/tools/code-format/format_code.py --check [path]    changes nothing, and fails if a file is not formatted

clang-format 22 is taken from the variable CLANG_FORMAT, from the path or from Visual Studio.

Before a C or C++ file is written its tokens are compared with those it had: only white space may differ, and where a
long string literal or a comment is broken, and the comma behind the last member of a braced list.
"""

import argparse
import ast
import glob
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from fnmatch import fnmatch
from pathlib import Path

import spacing
import spacing_by_indentation

ROOT = Path(__file__).resolve().parents[3]
SOURCES = re.compile(r"\.(c|cc|cpp|h|hpp)$")
OTHER_SOURCES = re.compile(r"\.(py|dart|kts?|tsx?|js|rs)$")
WHERE = ["src", "examples", "app", "page"]
ROUNDS = 4
LINE = 120

# How many numbers a row of a table has: as many of these as fit.
ROWS = (16, 8, 4, 2, 1)

# Behind these a brace opens the body of a function and not a list of values.
BEFORE_A_BODY = {")", "const", "noexcept", "override", "final", "mutable", "try", "else", "do"}

# A string literal that was broken because its line was full is joined, and broken again where the line is full now.
FULL_LINE = LINE - 2


def find_clang_format():
    named = os.environ.get("CLANG_FORMAT") or shutil.which("clang-format")

    if named:
        return named

    pattern = r"C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\Llvm\x64\bin\clang-format.exe"
    found = sorted(glob.glob(pattern))

    if not found:
        raise SystemExit("clang-format was not found: set CLANG_FORMAT")

    return found[-1]


def files_to_format(paths):
    listed = subprocess.run(
        ["git", "ls-files", "--", *(paths or WHERE)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )

    left_out = (ROOT / ".clang-format-ignore").read_text(encoding="utf-8").split()
    names = [name for name in listed.stdout.splitlines() if SOURCES.search(name) or OTHER_SOURCES.search(name)]

    return [name for name in names if not any(fnmatch(name, pattern) for pattern in left_out)]


def clang_format(program, name, text):
    done = subprocess.run(
        [program, "--style=file", f"--assume-filename={ROOT / name}"],
        input=text.encode("utf-8"),
        cwd=ROOT,
        capture_output=True,
        check=False,
    )

    if done.returncode:
        raise RuntimeError(done.stderr.decode("utf-8", "replace"))

    return done.stdout.decode("utf-8")


def prefix_of_string(token):
    """What stands before the quote of an ordinary string literal, or None for anything else."""
    found = re.match(r'(u8|u|U|L)?"', token.text) if token.kind == "string" else None

    return found.group()[:-1] if found else None


def join_broken_strings(text):
    tokens = spacing.tokenize(text)
    starts = starts_of_lines(text)
    removed = []

    for left, right in zip(tokens, tokens[1:]):
        prefix = prefix_of_string(left)

        if prefix is None or prefix != prefix_of_string(right) or right.line != left.last_line + 1:
            continue

        first_word = re.match(r'\w*"\s*[^\s"]*', right.text).group()
        was_full = left.column + len(left.text) + len(first_word) > FULL_LINE
        ends_on_purpose = re.search(r'(\\n|\\r|\\x[0-9a-fA-F]+|\\[0-7]+)"$', left.text)

        if was_full and not ends_on_purpose:
            end_of_left = starts[left.line - 1] + left.column + len(left.text) - 1
            begin_of_right = starts[right.line - 1] + right.column + len(prefix) + 1
            removed.append((end_of_left, begin_of_right))

    for begin, end in reversed(removed):
        text = text[:begin] + text[end:]

    return text


def is_table_of_numbers(members):
    return all(token.kind == "number" or token.text in (",", "-") for token in members)


def one_member_per_line(text):
    """A comma behind the last member makes clang-format give each member of a braced list a line of its own.

    Only a list that does not fit into one line gets it, and not a table of numbers."""
    tokens, lists = spacing.braced_lists(text)
    starts = starts_of_lines(text)
    places = []

    for opened, closed in lists:
        if tokens[opened].line == tokens[closed].line or tokens[opened - 1].text in BEFORE_A_BODY:
            continue

        members = [token for token in tokens[opened + 1 : closed] if token.kind != "comment"]

        if not members or is_table_of_numbers(members):
            continue

        last = members[-1]

        if last.kind != "directive" and last.text not in (",", ";"):
            places.append(starts[last.last_line - 1] + end_column(last))

    for place in sorted(places, reverse=True):
        text = text[:place] + "," + text[place:]

    return text


def numbers_in_rows(text):
    """clang-format gives each number of a short table a line of its own. They are put side by side here."""
    tokens, lists = spacing.braced_lists(text)
    lines = text.split("\n")

    for opened, closed in sorted(lists, reverse=True):
        members = tokens[opened + 1 : closed]
        first, last = tokens[opened].line, tokens[closed].line
        numbers = "".join(token.text for token in members).strip(",").split(",")
        one_per_line = last - first - 1 == len(numbers) and len(numbers) > 1

        if not one_per_line or not is_table_of_numbers(members):
            continue

        indentation = re.match(r" *", lines[first]).group()
        length = next(count for count in ROWS if fits_into_rows(numbers, count, len(indentation)))
        rows = [numbers[begin : begin + length] for begin in range(0, len(numbers), length)]
        lines[first : last - 1] = [indentation + ", ".join(row) + "," for row in rows]

    return "\n".join(lines)


def fits_into_rows(numbers, length, indentation):
    rows = [", ".join(numbers[begin : begin + length]) for begin in range(0, len(numbers), length)]
    return all(indentation + len(row) + 1 <= LINE for row in rows)


def starts_of_lines(text):
    starts = [0]

    for line in text.split("\n"):
        starts.append(starts[-1] + len(line) + 1)

    return starts


def end_column(token):
    if "\n" in token.text:
        return len(token.text) - token.text.rindex("\n") - 1

    return token.column + len(token.text)


def meaning(text):
    """The program without its layout."""
    result = []

    for token in spacing.tokenize(text):
        if token.kind == "comment":
            result.append(("comment", re.sub(r"[\s/*]+", "", token.text)))
        elif token.kind == "directive":
            result.append(("directive", re.sub(r"[\s\\]+", "", token.text)))
        elif prefix_of_string(token) is not None:
            prefix = prefix_of_string(token)
            content = token.text[len(prefix) + 1 : -1]

            if result and result[-1][0] == "string" + prefix:
                result[-1] = (result[-1][0], result[-1][1] + content)
            else:
                result.append(("string" + prefix, content))
        else:
            if token.text == "}" and result and result[-1] == ("mark", ","):
                result.pop()

            result.append((token.kind, token.text))

    code = [part for part in result if part[0] != "comment"]
    comments = "".join(content for kind, content in result if kind == "comment")

    return code, comments


def format_text(program, name, text):
    before = text

    for _ in range(ROUNDS):
        was = text
        text = join_broken_strings(text)
        text = clang_format(program, name, text)
        text = one_member_per_line(text)
        text = clang_format(program, name, text)
        text = spacing.add_blank_lines(text)
        text = numbers_in_rows(text)

        if text == was:
            break
    else:
        raise RuntimeError("the format does not settle")

    if meaning(before) != meaning(text):
        raise RuntimeError("the program would change")

    return text


def space_other_language(name, text):
    language = OTHER_SOURCES.search(name).group(1).replace("kts", "kt")
    result = spacing_by_indentation.add_blank_lines(text, language)

    if language == "py" and ast.dump(ast.parse(text)) != ast.dump(ast.parse(result)):
        raise RuntimeError("the program would change")

    return result


def format_file(job):
    program, name, only_check = job
    path = ROOT / name
    original = path.read_bytes()

    try:
        text = original.decode("utf-8").removeprefix("\ufeff").replace("\r\n", "\n")
        is_c = SOURCES.search(name)
        result = (format_text(program, name, text) if is_c else space_other_language(name, text)).encode("utf-8")
    except (RuntimeError, UnicodeDecodeError, spacing.CannotRead) as problem:
        return name, "failed", str(problem)

    if result == original:
        return name, "same", ""

    if not only_check:
        path.write_bytes(result)

    return name, "changed", ""


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("paths", nargs="*")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--jobs", type=int, default=os.cpu_count())
    arguments = parser.parse_args()

    program = find_clang_format()
    jobs = [(program, name, arguments.check) for name in files_to_format(arguments.paths)]

    with ProcessPoolExecutor(arguments.jobs) as pool:
        results = list(pool.map(format_file, jobs, chunksize=4))

    failed = [(name, problem) for name, state, problem in results if state == "failed"]
    changed = [name for name, state, _ in results if state == "changed"]

    for name, problem in failed:
        print(f"{name}: {problem}")

    if arguments.check:
        for name in changed:
            print(f"{name}: not formatted")

    outcome = "not formatted" if arguments.check else "changed"
    print(f"{len(results)} files, {len(changed)} {outcome}, {len(failed)} failed")

    return 1 if failed or (arguments.check and changed) else 0


if __name__ == "__main__":
    sys.exit(main())
