"""How Windows values split: a command line into its program and arguments,
and an account into its domain and name. One rule each, for every caller."""

from __future__ import annotations


def _program(command: str) -> tuple[str, int]:
    """The program a command line starts, and where the rest of the line
    begins: to its closing quote, or to the first space or tab, with no
    escapes. A line that starts with a space has an empty program."""
    if command[:1] == '"':
        end = command.find('"', 1)
        end = len(command) if end < 0 else end
        return command[1:end], end + 1
    end = 0
    while end < len(command) and command[end] not in " \t":
        end += 1
    return command[:end], end


def _argv(command: str) -> list[str]:
    """A command line's arguments as Windows splits them (CommandLineToArgvW,
    as measured on Windows 11): the program (`_program`), then each argument
    to a space or tab outside quotes. 2n backslashes before a quote are n,
    and the quote opens or closes a quoted part; 2n+1 are n and a literal
    quote; other backslashes are literal; and "" inside a quoted part is one
    quote that ends the part."""
    if not command:
        return []
    program, i = _program(command)
    s, n, out = command, len(command), [program]
    while True:
        while i < n and s[i] in " \t":
            i += 1
        if i >= n:
            return out
        arg, quoted = [], False
        while i < n and (quoted or s[i] not in " \t"):
            if s[i] == "\\":
                k = i
                while k < n and s[k] == "\\":
                    k += 1
                if k < n and s[k] == '"':  # backslashes before a quote: halved
                    arg.append("\\" * ((k - i) // 2))
                    if (k - i) % 2:
                        arg.append('"')
                        k += 1
                else:
                    arg.append("\\" * (k - i))
                i = k
            elif s[i] == '"':
                if quoted and s[i + 1 : i + 2] == '"':  # one quote, and the part ends
                    arg.append('"')
                    quoted, i = False, i + 2
                else:
                    quoted, i = not quoted, i + 1
            else:
                arg.append(s[i])
                i += 1
        out.append("".join(arg))


def _split(value) -> tuple[str, str]:
    """DOMAIN\\name as (domain, name); a value without a backslash is a name."""
    domain, sep, name = str(value).partition("\\")
    return (domain, name) if sep else ("", domain)


def _realm(value) -> tuple[str, str]:
    """A Kerberos name@REALM as (name, realm); a value without @ is a name."""
    name, sep, realm = str(value).rpartition("@")
    return (name, realm) if sep else (realm, "")
