from inconnu import redact

DIGEST = "hJvUO/CofF1iHt4/LpRAs9ZM/G/C4bgta1Hmxr3txPY="


def test_go_sum_requires_module_version_and_checksum():
    line = f"example.org/x/v2 v2.4.0/go.mod h1:{DIGEST}"
    assert redact(f"deps\n{line}\r\n{line}") == (f"deps\n{line}\r\n{line}", [])
    assert redact(f"h1:{DIGEST}")[0] == "h1:[SECRET:entropy]"
    assert DIGEST not in redact(line, key="password")[0]


def test_only_complete_public_pem_bodies_are_exempt():
    for label in ("CERTIFICATE", "PUBLIC KEY"):
        begin = f"-----BEGIN {label}-----"
        end = f"-----END {label}-----"
        public = f"{begin}\r\n{DIGEST}\r\n{end}"
        assert redact(public) == (public, [])
        assert DIGEST not in redact(f"{begin}\n{DIGEST}")[0]
        assert DIGEST not in redact(f"{begin}\n{DIGEST}\n-----END OTHER-----")[0]
        assert DIGEST not in redact(f"{begin}\npassword={DIGEST}\n{end}")[0]
        assert redact(f"{public}\n{DIGEST}")[0] == f"{public}\n[SECRET:entropy]"


def test_private_pem_next_to_public_pem_is_fully_redacted():
    public = f"-----BEGIN PUBLIC KEY-----\n{DIGEST}\n-----END PUBLIC KEY-----"
    private = "-----BEGIN RSA " + f"PRIVATE KEY-----\n{DIGEST}\n"
    for end in ("-----END RSA PRIVATE KEY-----", "-----END PUBLIC KEY-----", ""):
        for separator in ("", "\n"):
            text = public + separator + private + end
            assert redact(text)[0] == public + separator + "[SECRET:private-key]"


def test_databricks_and_supabase_tokens_in_prose():
    for token, kind in [
        ("dapi" + "a1b2c3d4" * 4, "databricks-token"),
        ("sbp_" + "01234567" * 5, "supabase-token"),
    ]:
        text = f"copy '{token}' to staging"
        assert redact(text)[0] == f"copy '[SECRET:{kind}]' to staging"
        for near_miss in (token[:-1], token + "a", "pre" + token):
            assert redact(near_miss) == (near_miss, [])
