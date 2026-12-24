"""Puts blank lines between the statements of Python, Dart, Kotlin, TypeScript, JavaScript and Rust code.

The formatters of these languages indent every block, so the paragraphs of a function are read from the indentation.
The rules are those of spacing.py: a control statement, a statement of several lines and what leaves a block stand on
their own, and a comment begins a paragraph. Only blank lines are added, and none within a string or between the members
of a list, of a call or of an object.
"""

import re

OPENING = {"(": ")", "[": "]", "{": "}"}
COMMENTS = {"py": ("#", None), "other": ("//", ("/*", "*/"))}

LONG_STRINGS = {
    "py": ('"""', "'''"),
    "dart": ('"""', "'''"),
    "kt": ('"""',),
    "ts": ("`",),
    "tsx": ("`",),
    "js": ("`",),
    "rs": (),
}

CONTROL = {
    "py": r"(async\s+)?(if|for|while|with|try|match)\b",
    "dart": r"(await\s+)?(if|for|while|do|switch|try)\b",
    "kt": r"(if|for|while|do|when|try)\b",
    "ts": r"(if|for|while|do|switch|try)\b",
    "rs": r"(if|for|while|loop|match|unsafe)\b(?!.*;$)",
}

GOES_ON = {
    "py": r"(elif|else|except|finally)\b|[)\]}]",
    "other": r"(else|catch|finally|while|on|where)\b|[)\]}.?:&|+,;=<>*/-]",
}
LEAVES = r"(return|throw|raise|break|continue|rethrow)\b"
LABEL = r"(case\b.*|default\s*):\s*\{?$|.*->\s*\{?$|.*=>\s*\{?$"
BEHIND_NOTHING = r"@\w|#\[|//|#|/\*|\*"
IMPORT = r"(import|export|from|use|part)\b|\}\s*from\b"


class Line:
    def __init__(self, text, inside, bracket):
        self.text = text.strip()
        self.indentation = len(text) - len(text.lstrip())
        self.inside = inside
        self.bracket = bracket


def read_lines(text, language):
    """What each line begins in: a string or comment that goes on, and the innermost open bracket."""
    line_comment, block_comment = COMMENTS["py" if language == "py" else "other"]
    long_strings = LONG_STRINGS[language]
    result = []
    brackets = []
    closing = None

    for text_of_line in text.split("\n"):
        result.append(Line(text_of_line, closing is not None, brackets[-1] if brackets else ""))
        place = 0

        while place < len(text_of_line):
            if closing is not None:
                end = text_of_line.find(closing, place)

                while end > 0 and closing == "`" and text_of_line[end - 1] == "\\":
                    end = text_of_line.find(closing, end + 1)

                if end < 0:
                    break

                place = end + len(closing)
                closing = None

                continue

            if text_of_line.startswith(line_comment, place):
                break

            if block_comment and text_of_line.startswith(block_comment[0], place):
                closing = block_comment[1]
                place += 2

                continue

            opened = next((mark for mark in long_strings if text_of_line.startswith(mark, place)), None)

            if opened:
                closing = opened
                place += len(opened)

                continue

            character = text_of_line[place]

            if character in "\"'":
                place = behind_string(text_of_line, place, language)
                continue

            if character in OPENING:
                brackets.append(character)
            elif character in OPENING.values() and brackets:
                brackets.pop()

            place += 1

    return result


def behind_string(line, place, language):
    quote = line[place]

    if quote == "'" and language == "rs":
        found = re.match(r"'(\\.[^']*|[^\\'])'", line[place:])
        return place + (found.end() if found else 1)

    end = place + 1

    while end < len(line) and line[end] != quote:
        end += 2 if line[end] == "\\" else 1

    return end + 1


def add_blank_lines(text, language):
    family = "ts" if language in ("ts", "tsx", "js") else language
    lines = read_lines(text, language)
    wanted = set()
    begins = {}

    for number in range(1, len(lines)):
        above, line = lines[number - 1], lines[number]

        if not above.text:
            begins[line.indentation] = begins.get(line.indentation, 0) + 1
            continue

        if line.indentation > above.indentation:
            begins[line.indentation] = 0

        if is_statement(line) and wants_blank_above(lines, number, begins, family):
            wanted.add(number)

        if line.text and not line.inside:
            begins[line.indentation] = begins.get(line.indentation, 0) + 1

    result = []

    for number, content in enumerate(text.split("\n")):
        if number in wanted:
            result.append("")

        result.append(content)

    return "\n".join(result)


def is_statement(line):
    return bool(line.text) and not line.inside and line.bracket in ("", "{")


def wants_blank_above(lines, number, begins, language):
    above, line = lines[number - 1], lines[number]
    goes_on = GOES_ON["py" if language == "py" else "other"]
    comment = r"#" if language == "py" else r"//|/\*"

    if above.indentation < line.indentation or re.match(goes_on, line.text) and not re.match(comment, line.text):
        return False

    if above.text.endswith((",", "(", "[", "{")) or above.inside and not above.text.endswith('"""'):
        return False

    ends_block = above.indentation > line.indentation if language == "py" else re.match(r"[)\]}]", above.text)

    if re.match(IMPORT, line.text) and above.text.endswith((";", ")")):
        return False

    if re.match(BEHIND_NOTHING, above.text) or re.match(LABEL, above.text) and not ends_block:
        return False

    if language == "py" and above.indentation > line.indentation:
        return True

    if re.match(LABEL, line.text):
        is_case = line.text.startswith(("case", "default"))
        is_long_case = number > 1 and not re.match(LABEL, lines[number - 2].text)

        return is_case and (bool(ends_block) or above.indentation > line.indentation and is_long_case)

    if above.indentation != line.indentation:
        return False

    if ends_block or re.match(comment, line.text) or re.match(CONTROL[language], line.text):
        return True

    goes_deeper = number + 1 < len(lines) and lines[number + 1].indentation > line.indentation
    is_long = goes_deeper and bool(lines[number + 1].text)

    if re.match(LEAVES, line.text):
        return is_long or begins.get(line.indentation, 0) >= 2 and not line.text.startswith("break")

    return is_long
