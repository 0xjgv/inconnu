from inconnu import redact

DIGEST = "hJvUO/CofF1iHt4/LpRAs9ZM/G/C4bgta1Hmxr3txPY="


def test_go_sum_requires_module_version_and_checksum():
    line = f"example.org/x/v2 v2.4.0/go.mod h1:{DIGEST}"
    assert redact(f"deps\n{line}\r\n{line}") == (f"deps\n{line}\r\n{line}", [])
    assert redact(f"h1:{DIGEST}")[0] == "h1:[SECRET:entropy]"
    assert DIGEST not in redact(line, key="password")[0]
