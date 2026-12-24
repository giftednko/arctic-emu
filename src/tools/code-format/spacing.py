"""Puts blank lines between the statements of C and C++ code: every step of a function is a paragraph of its own.

clang-format decides how a statement is broken into lines, but not which statements belong together. This module reads
the structure of a file that clang-format has already been over and adds the blank lines it leaves out. It only ever
adds blank lines: the tokens of the program stay as they are.

The paragraphs of a function:
  - A control statement (if, for, while, do, switch, try) stands on its own.
  - A statement of several lines stands on its own.
  - Declarations, calls and assignments, and checks of a test are groups of their own. Only a single declaration stays
    together with the line that uses it.
  - What leaves a block of more than two statements (return, continue, throw) stands on its own. A break stays with the
    single lines of its case.
  - A comment begins a new paragraph.

The cases of a switch are apart from each other unless each of them turns one value into one line. The members of a
class and the declarations of a namespace are grouped by what they are, and long lists of them also by how their names
begin.
"""

import re
from dataclasses import dataclass, field
from itertools import groupby

TOKEN = re.compile(
    r"""
      (?P<space>[ \t\r\f\v]+|\\\n)
    | (?P<newline>\n)
    | (?P<comment>//(?:[^\n\\]|\\[\s\S])*|/\*[\s\S]*?\*/)
    | (?P<string>(?:u8|[uUL])?R"(?P<fence>[^()\\\s]{0,16})\([\s\S]*?\)(?P=fence)"
               |(?:u8|[uUL])?"(?:[^"\\\n]|\\[\s\S])*"
               |(?:u8|[uUL])?'(?:[^'\\\n]|\\[\s\S])+')
    | (?P<number>\.?[0-9](?:[eEpP][+-]|'[0-9a-zA-Z]|[0-9a-zA-Z_.])*)
    | (?P<word>[A-Za-z_$][A-Za-z0-9_$]*)
    | (?P<mark>\#\#|<=>|<<=|>>=|\.\.\.|->\*|::|->|\+\+|--|<<|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|[^\sA-Za-z0-9_])
    """,
    re.VERBOSE,
)
DIRECTIVE = re.compile(r"\#(?:/\*[\s\S]*?\*/|//[^\n]*|\\\r?\n|[^\n])*")

CONTROL = {"if", "for", "while", "do", "switch", "try", "__try"}
LEAVES = {"return", "break", "continue", "goto", "throw", "co_return"}
RECORDS = {"struct", "class", "union"}

QUALIFIERS = {
    "const", "constexpr", "consteval", "constinit", "static", "extern", "inline", "thread_local", "volatile", "mutable",
    "register", "explicit", "virtual", "friend", "typedef", "typename", "__declspec", "alignas", "__forceinline",
}  # fmt: skip

BUILT_IN = {
    "auto", "void", "bool", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "wchar_t",
    "char8_t", "char16_t", "char32_t", "decltype", "struct", "class", "union", "enum",
}  # fmt: skip
ASSIGNMENTS = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>="}
BEFORE_A_SUBJECT = {"*", "++", "--", "(", "void", ")", "this", "->", "&", "::", "std"}
GOES_ON = {";", ",", ")", ".", "->", "(", "{", "=", "?", ":", "&&", "||", "==", "!="}
CHECK = re.compile(r"(EXPECT|ASSERT|CHECK|REQUIRE)_\w+$")
LONG_RUN = 3
LONG_LIST = 8
LISTED = {"variable", "constant", "declaration", "forward", "using"}


@dataclass
class Token:
    kind: str
    text: str
    line: int
    column: int
    last_line: int
    first_on_line: bool


@dataclass
class Item:
    kind: str
    first_line: int = 0
    last_line: int = 0
    lines: int = 1
    commented: bool = False
    starts_line: bool = True
    sets: set = field(default_factory=set)
    uses: set = field(default_factory=set)
    subject: str = ""
    family: str = ""
    ends_case: bool = False


class CannotRead(Exception):
    pass


def tokenize(text):
    tokens = []
    position, line, line_start = 0, 1, 0
    fresh = True

    while position < len(text):
        if fresh and text[position] == "#":
            found = DIRECTIVE.match(text, position)
            kind = "directive"
        else:
            found = TOKEN.match(text, position)
            kind = found.lastgroup if found else None
            kind = "string" if kind == "fence" else kind

        if not found:
            raise CannotRead(f"line {line}: {text[position:position + 20]!r}")

        content = found.group()
        breaks = content.count("\n")

        if kind == "newline":
            fresh = True
        elif kind != "space":
            tokens.append(Token(kind, content, line, position - line_start, line + breaks, fresh))
            fresh = False

        if breaks:
            line += breaks
            line_start = found.start() + content.rindex("\n") + 1

        position = found.end()

    return tokens


def match_brackets(tokens):
    """Pairs the brackets. The branches of a conditional directive each begin with what was open at its #if."""
    pairs = {}
    stack = []
    branches = []
    closes = {"}": "{", ")": "(", "]": "["}

    for index, token in enumerate(tokens):
        if token.kind == "directive":
            word = re.match(r"\#\s*(\w*)", token.text).group(1)

            if word in ("if", "ifdef", "ifndef"):
                branches.append((list(stack), None))
            elif word in ("else", "elif", "elifdef", "elifndef") and branches:
                before, _ = branches[-1]
                branches[-1] = (before, stack)
                stack = list(before)
            elif word == "endif" and branches:
                _, other = branches.pop()

                if other is not None and len(other) == len(stack):
                    stack = [mine if mine == theirs else mine + theirs for mine, theirs in zip(stack, other)]
        elif token.kind == "mark":
            if token.text in closes.values():
                stack.append((index,))
            elif token.text in closes:
                if not stack or tokens[stack[-1][0]].text != closes[token.text]:
                    raise CannotRead(f"line {token.line}: nothing opens this {token.text}")

                for opened in stack.pop():
                    pairs[opened] = index

    if stack:
        raise CannotRead(f"line {tokens[stack[-1][0]].line}: nothing closes this {tokens[stack[-1][0]].text}")

    return pairs


class Reader:
    def __init__(self, text):
        self.tokens = tokenize(text)
        self.pairs = match_brackets(self.tokens)
        self.wanted = set()
        self.lists = []
        lines = text.split("\n")
        self.blank = {number for number, line in enumerate(lines, 1) if not line.strip()}

    def lines_wanting_a_blank_above(self):
        self.read_scope(0, len(self.tokens), "namespace")
        return self.wanted

    def text(self, index, end):
        return self.tokens[index].text if index < end else ""

    def skip_comments(self, index, end):
        while index < end and self.tokens[index].kind == "comment":
            index += 1

        return index

    # A scope: the statements between two braces.

    def read_scope(self, index, end, mode):
        items = []

        while index < end:
            index, item = self.read_item(index, end, mode, items)

            if item is not None:
                items.append(item)

        if mode == "block":
            self.space_block(items)
        else:
            self.space_declarations(items)

    def read_item(self, index, end, mode, items):
        tokens = self.tokens
        first = index
        own_comments = []

        while index < end and tokens[index].kind == "comment":
            comment = tokens[index]

            if comment.first_on_line and not self.continues_trailing_comment(index):
                own_comments.append(comment)
            elif items and not own_comments:
                items[-1].last_line = max(items[-1].last_line, comment.last_line)

            index += 1

        lead = own_comments[0] if own_comments else None

        if index >= end:
            if lead is None:
                return index, None

            return index, Item("comment", lead.line, tokens[end - 1].last_line, commented=True)

        start = index
        item = Item("other")

        if tokens[index].kind == "directive":
            item.kind = self.kind_of_directive(tokens[index].text)
            index += 1
        elif mode == "block":
            index = self.read_statement(index, end, item)
        else:
            index = self.read_declaration(index, end, item, mode)

        if index <= first:
            raise CannotRead(f"line {tokens[first].line}: no way past {tokens[first].text!r}")

        begin, last = tokens[start], tokens[index - 1]
        item.first_line = lead.line if lead else begin.line
        item.starts_line = lead is not None or begin.first_on_line
        item.commented = lead is not None
        item.last_line = last.last_line
        item.lines = last.last_line - begin.line + 1

        return index, item

    def continues_trailing_comment(self, index):
        """A comment behind a statement may go on in the lines below, in the same column."""

        if index == 0:
            return False

        before, comment = self.tokens[index - 1], self.tokens[index]

        return (
            before.kind == "comment"
            and before.last_line == comment.line - 1
            and before.column == comment.column
            and (not before.first_on_line or self.continues_trailing_comment(index - 1))
        )

    @staticmethod
    def kind_of_directive(text):
        word = re.match(r"\#\s*(\w*)", text).group(1)

        if word in ("if", "ifdef", "ifndef"):
            return "directive-if"

        if word in ("else", "elif", "elifdef", "elifndef"):
            return "directive-else"

        return "directive-endif" if word == "endif" else "directive-" + word

    # The statements of a function.

    def read_statement(self, index, end, item):
        tokens = self.tokens
        token = tokens[index]

        if token.text == "{":
            item.kind = "control"
            self.read_scope(index + 1, self.pairs[index], "block")

            return self.pairs[index] + 1

        if token.kind == "word":
            if token.text in CONTROL:
                item.kind = "control"
                return self.read_control(index, end, item)

            if token.text in ("case", "default") and self.text(index + 1, end) != "=":
                item.kind = "label"
                return self.read_label(index, end)

            if self.text(index + 1, end) == ":" and token.text not in ("public", "private", "protected"):
                item.kind = "label"
                return index + 2

        stop = self.read_simple(index, end, item)
        self.classify_statement(index, stop, item)

        return stop

    def read_label(self, index, end):
        questions = 0

        while index < end:
            text = self.tokens[index].text

            if text in "([{" and index in self.pairs:
                index = self.pairs[index]
            elif text == "?":
                questions += 1
            elif text == ":":
                if questions == 0:
                    return index + 1

                questions -= 1

            index += 1

        return end

    def read_control(self, index, end, item):
        word = self.tokens[index].text
        index += 1

        if word in ("if", "for", "while", "switch"):
            while index < end and self.tokens[index].text != "(":
                if self.tokens[index].text == "{":
                    break

                index += 1

            if self.text(index, end) == "(":
                close = self.pairs[index]
                self.note_words(index, close, item.uses)
                self.read_nested(index + 1, close)
                index = close + 1

        index = self.read_body(index, end)

        while True:
            following = self.skip_comments(index, end)
            text = self.text(following, end)

            if word == "do" and text == "while":
                return self.read_simple(following, end, Item("other"))

            if word == "if" and text == "else":
                index = following + 1

                if self.text(index, end) == "if":
                    return self.read_control(index, end, Item("control"))

                return self.read_body(index, end)

            if word in ("try", "__try") and text in ("catch", "__except", "__finally"):
                index = following + 1

                if self.text(index, end) == "(":
                    index = self.pairs[index] + 1

                index = self.read_body(index, end)

                continue

            return index

    def read_body(self, index, end):
        index = self.skip_comments(index, end)

        while index < end and self.text(index, end) == "[" and self.text(index + 1, end) == "[":
            index = self.skip_comments(self.pairs[index] + 1, end)

        if self.text(index, end) == "{":
            self.read_scope(index + 1, min(self.pairs[index], end), "block")
            return min(self.pairs[index] + 1, end)

        if index >= end:
            return end

        return self.read_statement(index, end, Item("other"))

    def read_simple(self, index, end, item):
        """Up to the semicolon, and into every body on the way."""
        record = False

        while index < end:
            token = self.tokens[index]

            if token.kind == "word":
                item.uses.add(token.text)
                record = record or token.text in RECORDS
            elif token.kind == "mark":
                if token.text == ";":
                    return index + 1

                if token.text in ("=", "("):
                    record = False

                if token.text in "([{" and index in self.pairs:
                    close = min(self.pairs[index], end)
                    self.note_words(index, close, item.uses)

                    if token.text == "{" and record:
                        self.read_scope(index + 1, close, "class")
                    elif token.text == "{":
                        self.read_braces(index, close)
                    else:
                        self.read_nested(index + 1, close)

                    index = close

            index += 1

        return end

    def read_nested(self, index, end):
        while index < end:
            if self.tokens[index].text == "{" and self.tokens[index].kind == "mark":
                close = min(self.pairs[index], end)
                self.read_braces(index, close)
                index = close

            index += 1

    def read_braces(self, index, close):
        """The braces are the body of a lambda if there are statements in them, and a list of values if not."""

        if self.holds_statements(index + 1, close):
            self.read_scope(index + 1, close, "block")
        else:
            self.lists.append((index, close))
            self.read_nested(index + 1, close)

    def holds_statements(self, index, end):
        index = self.skip_comments(index, end)

        if self.text(index, end) in CONTROL:
            return True

        while index < end:
            token = self.tokens[index]

            if token.kind == "mark":
                if token.text == ";":
                    return True

                if token.text in "([{" and index in self.pairs:
                    index = self.pairs[index]

            index += 1

        return False

    def note_words(self, index, end, words):
        words.update(token.text for token in self.tokens[index:end] if token.kind == "word")

    def classify_statement(self, index, stop, item):
        tokens = [token for token in self.tokens[index:stop] if token.kind != "comment"]
        words = [token.text for token in tokens]
        first = words[0]

        if first in LEAVES:
            item.kind = "leave"
            item.ends_case = first == "break"
        elif first == "[" and len(words) > 2 and words[2] == "fallthrough":
            item.kind = "leave"
            item.ends_case = True
        elif first == "using" or first == "namespace" or first == "typedef":
            item.kind = "using"
        elif first == "static_assert":
            item.kind = "static-assert"
        elif CHECK.match(first):
            item.kind = "check"
        elif first in RECORDS and "{" in words:
            item.kind = "record"
        else:
            name = self.declared_names(tokens)

            if name:
                constant = "constexpr" in words[:4] and "{" not in words[: words.index("constexpr")]
                item.kind = "constant" if constant else "declaration"
                item.sets = name
                item.family = family_of(min(name))
            else:
                item.kind = "expression"
                item.subject, item.sets = self.subject_of(tokens)

    @staticmethod
    def declared_names(tokens):
        """The names a statement declares, or nothing if it is an expression."""
        index = 0
        typed = False

        while index < len(tokens) and tokens[index].text in QUALIFIERS:
            typed = True

            if index + 1 < len(tokens) and tokens[index + 1].text == "(":
                depth = 0

                while index < len(tokens):
                    depth += (tokens[index].text == "(") - (tokens[index].text == ")")
                    index += 1

                    if depth == 0 and tokens[index - 1].text == ")":
                        break
            else:
                index += 1

        if index < len(tokens) and tokens[index].text == "::":
            index += 1

        if index >= len(tokens) or tokens[index].kind != "word":
            return set()

        typed = typed or tokens[index].text in BUILT_IN
        index += 1

        while index < len(tokens):
            text = tokens[index].text

            if text == "::":
                index += 2
            elif text == "<":
                depth = 0

                while index < len(tokens):
                    text = tokens[index].text
                    depth += {"<": 1, ">": -1, ">>": -2}.get(text, 0)

                    if text in (";", "&&", "||", "{"):
                        return set()

                    index += 1

                    if depth <= 0:
                        break
            elif text in ("*", "&", "&&") or text in QUALIFIERS or text in BUILT_IN:
                index += 1
            else:
                break

        if index >= len(tokens):
            return set()

        token = tokens[index]

        if token.text == "[" and typed:
            names = set()

            for inner in tokens[index + 1 :]:
                if inner.text == "]":
                    return names

                if inner.kind == "word":
                    names.add(inner.text)

        if token.kind != "word" or index + 1 >= len(tokens):
            return set()

        return {token.text} if tokens[index + 1].text in ("=", ";", "{", "(", "[", ",", ":") else set()

    @staticmethod
    def subject_of(tokens):
        """What an expression is about: the object it starts with, and what it assigns to."""
        texts = [token.text for token in tokens]
        skipped = 0

        while skipped < len(texts) and texts[skipped] in BEFORE_A_SUBJECT:
            skipped += 1

        subject = texts[skipped] if skipped < len(texts) else ""
        depth = 0

        for place, text in enumerate(texts):
            if text in "([{":
                depth += 1
            elif text in ")]}":
                depth -= 1
            elif depth == 0 and text in ASSIGNMENTS:
                return subject, {token.text for token in tokens[:place] if token.kind == "word"} - {"this", "std"}

        if texts[:1] in (["++"], ["--"]) or texts[-2:-1] in (["++"], ["--"]):
            return subject, {subject}

        return subject, set()

    # The declarations of a namespace or of a class.

    def read_declaration(self, index, end, item, mode):
        tokens = self.tokens
        token = tokens[index]

        if token.text in ("public", "private", "protected", "signals") and self.text(index + 1, end) == ":":
            item.kind = "access"
            return index + 2

        start = index

        if token.text == ";":
            item.kind = "using"
            return index + 1

        if token.text == "template" and self.text(index + 1, end) == "<":
            index = self.behind_template(index + 1, end)

        head = index
        record = None
        brackets = False
        enumeration = False
        nested_namespace = False
        assigned = False

        while index < end:
            token = tokens[index]
            text = token.text

            if token.kind == "directive":
                index += 1
                continue

            if token.kind == "word":
                if text in RECORDS and not brackets and not assigned:
                    record = text
                elif text == "enum":
                    enumeration = True
                elif text == "namespace" and index in (head, head + 1):
                    nested_namespace = True
            elif token.kind == "mark":
                if text == ";":
                    item.kind = self.kind_of_declaration(head, index, record, brackets, enumeration, assigned)
                    item.family = family_of(self.name_of_declaration(head, index))

                    return index + 1

                if text == "=":
                    assigned = True

                if text in ("(", "["):
                    close = min(self.pairs[index], end)
                    attribute = text == "[" and self.text(index + 1, end) == "["

                    if text == "(" and tokens[index - 1].text not in ("__declspec", "alignas", "noexcept", "decltype"):
                        brackets = True

                    if not attribute:
                        self.read_nested(index + 1, close)

                    index = close
                elif text == "{":
                    close = min(self.pairs[index], end)
                    linkage = tokens[index - 1].kind == "string"

                    if nested_namespace or linkage:
                        self.read_scope(index + 1, close, "namespace")
                        item.kind = "definition"

                        return close + 1

                    if record and not brackets and not assigned:
                        self.read_scope(index + 1, close, "class")
                    elif enumeration and not brackets and not assigned:
                        self.read_nested(index + 1, close)
                    else:
                        self.read_braces(index, close)

                        if self.ends_behind_body(close, end, assigned):
                            item.kind = "definition"
                            return close + 1

                    index = close

            index += 1

        item.kind = self.kind_of_declaration(start, end, record, brackets, enumeration, assigned)

        return end

    def ends_behind_body(self, close, end, assigned):
        if assigned:
            return False

        following = self.skip_comments(close + 1, end)

        if following >= end:
            return True

        token = self.tokens[following]

        return token.kind == "directive" or token.text not in GOES_ON

    def behind_template(self, index, end):
        depth = 0

        while index < end:
            text = self.tokens[index].text

            if text in "([{" and index in self.pairs:
                index = self.pairs[index]
            else:
                depth += {"<": 1, ">": -1, ">>": -2}.get(text, 0)

            index += 1

            if depth <= 0:
                break

        return index

    def name_of_declaration(self, start, stop):
        name = ""

        for token in self.tokens[start:stop]:
            if token.text in ("=", "{", "[", "(", ":") and name:
                break

            if token.kind == "word":
                name = token.text

        return name

    def kind_of_declaration(self, start, stop, record, brackets, enumeration, assigned):
        words = [token.text for token in self.tokens[start:stop] if token.kind != "comment"]
        first = words[0] if words else ""

        if first in ("using", "typedef", "friend", "namespace"):
            return "friend" if first == "friend" else "using"

        if first == "static_assert":
            return "static-assert"

        if "{" in words and (record or enumeration) and not brackets:
            return "record"

        if (record or enumeration) and len(words) <= 5 and not brackets and not assigned:
            return "forward"

        if "constexpr" in words[:4] or (words[:2] == ["static", "const"]):
            return "constant"

        if brackets and not (assigned and words[-1] not in ("default", "delete", "0")):
            return "function"

        return "variable"

    # Where the blank lines go.

    def want(self, item):
        if item.starts_line and item.first_line - 1 not in self.blank:
            self.wanted.add(item.first_line)

    def is_apart(self, item):
        return item.first_line - 1 in self.blank or item.first_line in self.wanted

    def space_long_lists(self, items):
        """Three or more names in a row that begin alike are a group of their own in a long list."""
        begin = 0

        for place in range(1, len(items) + 1):
            goes_on = (
                place < len(items)
                and items[place].kind == items[begin].kind
                and items[place].kind in LISTED
                and not self.is_apart(items[place])
            )

            if goes_on:
                continue

            if place - begin >= LONG_LIST:
                self.space_families(items[begin:place])

            begin = place

    def space_families(self, items):
        lengths = runs_of_equals([item.family for item in items])

        for place in range(1, len(items)):
            changes = items[place].family != items[place - 1].family

            if changes and max(lengths[place - 1 : place + 1]) >= LONG_RUN:
                self.want(items[place])

    def space_block(self, items):
        groups = [[]]

        for item in items:
            if item.kind == "label" and groups[-1] and groups[-1][-1].kind != "label":
                groups.append([])

            groups[-1].append(item)

        self.space_cases(groups)

        for group in groups:
            self.space_statements([item for item in group if item.kind != "label"])

    def space_cases(self, groups):
        def is_short(group):
            statements = [item for item in group if item.kind != "label"]
            labels = len(group) - len(statements)

            return labels <= 1 and len(statements) <= 1 and not any(item.commented or item.lines > 1 for item in group)

        if all(is_short(group) for group in groups if group):
            return

        for group in groups[1:]:
            self.want(group[0])

    def space_statements(self, items):
        statements = [item for item in items if not item.kind.startswith("directive")]
        paragraph = 1
        subjects = [item.subject if item.kind == "expression" else place for place, item in enumerate(items)]
        runs = runs_of_equals(subjects)

        for place in range(1, len(items)):
            above, item = items[place - 1], items[place]

            following = items[place + 1].kind if place + 1 < len(items) else ""

            if self.belongs_apart(above, item, paragraph, len(statements), following, runs[place - 1 : place + 1]):
                self.want(item)

            paragraph = 1 if self.is_apart(item) else paragraph + 1

        self.space_long_lists(items)

    def belongs_apart(self, above, item, paragraph, statements, following, runs):
        if item.kind.startswith("directive") or above.kind.startswith("directive"):
            return self.directives_apart(above, item)

        if item.commented or above.kind == "control" or above.kind == "comment":
            return True

        if above.lines > 1:
            return True

        alone = paragraph == 1

        if item.kind == "control":
            return True

        if item.kind == "leave":
            return item.lines > 1 or (statements > 2 and not item.ends_case)

        if item.lines > 1:
            return True

        if above.kind == item.kind:
            changes = item.kind == "expression" and item.subject != above.subject
            return changes and max(runs) >= LONG_RUN

        if above.kind in ("declaration", "expression") and item.kind in ("expression", "check"):
            return not (alone and (above.sets & item.uses or above.kind == "expression"))

        if {above.kind, item.kind} == {"declaration", "constant"}:
            return not alone or following == item.kind

        return True

    @staticmethod
    def directives_apart(above, item):
        if item.kind == "directive-if":
            return above.kind not in ("directive-if", "directive-else")

        if above.kind == "directive-endif":
            return item.kind not in ("directive-endif", "directive-else")

        if item.kind.startswith("directive") and above.kind.startswith("directive"):
            ordinary = not {above.kind, item.kind} & {"directive-if", "directive-else", "directive-endif"}
            return ordinary and (above.kind != item.kind or item.commented)

        if above.kind in ("directive-if", "directive-else") or item.kind in ("directive-else", "directive-endif"):
            return False

        return True

    def space_declarations(self, items):
        for above, item in zip(items, items[1:]):
            if above.kind == "access":
                continue

            if item.kind.startswith("directive") or above.kind.startswith("directive"):
                apart = self.directives_apart(above, item)
            else:
                apart = (
                    item.commented
                    or item.kind == "access"
                    or above.lines > 1
                    or item.lines > 1
                    or above.kind != item.kind
                    or above.kind == "comment"
                )

            if apart:
                self.want(item)

        self.space_long_lists(items)


def family_of(name):
    """How a name begins: "event" of event_timer_base and of eventTimerBase, and what follows a prefix of one letter."""
    parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z0-9]+", name)

    return "".join(parts[:2]).lower() if parts and len(parts[0]) == 1 else "".join(parts[:1]).lower()


def runs_of_equals(values):
    """For each value, how many of its neighbours in a row are equal to it, with itself."""
    lengths = []

    for _, run in groupby(values):
        length = len(list(run))
        lengths.extend([length] * length)

    return lengths


def braced_lists(text):
    """The tokens of a file, and the places of the braces around lists of values."""
    reader = Reader(text)
    reader.lines_wanting_a_blank_above()

    return reader.tokens, reader.lists


def add_blank_lines(text):
    wanted = Reader(text).lines_wanting_a_blank_above()

    if not wanted:
        return text

    lines = text.split("\n")
    result = []

    for number, line in enumerate(lines, 1):
        if number in wanted and result and result[-1].strip():
            result.append("")

        result.append(line)

    return "\n".join(result)
