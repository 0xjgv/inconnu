import json
import time

import pytest

from inconnu import redact
from inconnu._keys import classify_key
from inconnu.credentials import secret_key


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "postgres://admin:1234/secret@db.internal:5432/prod",
            "postgres://admin:[SECRET:url-password]@db.internal:5432/prod",
        ),
        (
            "postgres://admin:2024?pass@db.internal:5432/prod",
            "postgres://admin:[SECRET:url-password]@db.internal:5432/prod",
        ),
        (
            "postgres://admin:99#pw@db.internal:5432/prod",
            "postgres://admin:[SECRET:url-password]@db.internal:5432/prod",
        ),
        (
            "https://admin:1234/secret@db.internal:5432/prod",
            "https://admin:[SECRET:url-password]@db.internal:5432/prod",
        ),
        (
            "https://example.com:123456/secret@db.internal:5432/prod",
            "https://example.com:[SECRET:url-password]@db.internal:5432/prod",
        ),
        (
            "redis://:1234/secret@cache.internal:6379/0",
            "redis://:[SECRET:url-password]@cache.internal:6379/0",
        ),
        (
            "https://user.name:1234/secret@db.internal/path?email=alice@example.org",
            "https://user.name:[SECRET:url-password]@db.internal/path?email=[EMAIL]",
        ),
    ],
)
def test_url_passwords_starting_with_digits_and_delimiters_are_redacted(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '{"a":"postgres://u:secret123@db.internal/app","b":"postgres://u2:secret456@db2.internal/app"}',
            '{"a":"postgres://u:[SECRET:url-password]@db.internal/app","b":"postgres://u2:[SECRET:url-password]@db2.internal/app"}',
        ),
        (
            '{"url":"https://u:s3cretPw@db.internal/app","email":"alice@example.org"}',
            '{"url":"https://u:[SECRET:url-password]@db.internal/app","email":"[EMAIL]"}',
        ),
        (
            "{'a':'postgres://u:secret123@db.internal/app','b':'postgres://u2:secret456@db2.internal/app'}",
            "{'a':'postgres://u:[SECRET:url-password]@db.internal/app','b':'postgres://u2:[SECRET:url-password]@db2.internal/app'}",
        ),
        (
            "<postgres://u:secret123@db.internal/app><postgres://u2:secret456@db2.internal/app>",
            "<postgres://u:[SECRET:url-password]@db.internal/app><postgres://u2:[SECRET:url-password]@db2.internal/app>",
        ),
        (
            "see (postgres://u:secret123@db.internal), next",
            "see (postgres://u:[SECRET:url-password]@db.internal), next",
        ),
        (
            "postgres://u:secret123@db.internal,postgres://u2:secret456@db2.internal",
            "postgres://u:[SECRET:url-password]@db.internal,postgres://u2:[SECRET:url-password]@db2.internal",
        ),
        (
            "https://user:pw1@proxy.internal/fetch?to=postgres://app:pw2@db.internal/prod",
            "https://user:[SECRET:url-password]@proxy.internal/fetch?to=postgres://app:[SECRET:url-password]@db.internal/prod",
        ),
    ],
)
def test_adjacent_and_delimited_urls_do_not_swallow_boundaries(text, expected):
    out, _ = redact(text)
    assert out == expected
    if text.startswith('{"'):
        assert json.loads(out) == json.loads(expected)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "https://user:s3cretPw@db.internal/path?email=alice@example.org",
            "https://user:[SECRET:url-password]@db.internal/path?email=[EMAIL]",
        ),
        (
            "https://u:secret123@db.internal/path/@user",
            "https://u:[SECRET:url-password]@db.internal/path/@user",
        ),
        (
            "https://user:s3cretPw@localhost:8443/path?email=alice@example.org",
            "https://user:[SECRET:url-password]@localhost:8443/path?email=[EMAIL]",
        ),
        (
            "https://user:s3cretPw@[2001:db8::1]/path?email=alice@example.org",
            "https://user:[SECRET:url-password]@[[IP]]/path?email=[EMAIL]",
        ),
        (
            "postgres://user:@db.internal/path?email=alice@example.org",
            "postgres://user:@db.internal/path?email=[EMAIL]",
        ),
        (
            "postgres://user:@secret@db.internal:5432/prod",
            "postgres://user:[SECRET:url-password]@db.internal:5432/prod",
        ),
        (
            "postgres://app:p@ss#w?rd@db.internal:5432/prod",
            "postgres://app:[SECRET:url-password]@db.internal:5432/prod",
        ),
        (
            "postgres://app:p@./x@db.internal:5432/prod",
            "postgres://app:[SECRET:url-password]@db.internal:5432/prod",
        ),
        (
            "https://example.com:8080/users/joe@example.org",
            "https://example.com:8080/users/joe@example.org",
        ),
        (
            "https://example.com:8080/users?q=joe@example.org",
            "https://example.com:8080/users?q=[EMAIL]",
        ),
        (
            "https://example.com:8080/users/@alice",
            "https://example.com:8080/users/@alice",
        ),
        (
            "HTTPS://example.com:8080/users/@alice",
            "HTTPS://example.com:8080/users/@alice",
        ),
        (
            "https://example.com:8080/users/@alice?ref=bob@example.org",
            "https://example.com:8080/users/@alice?ref=[EMAIL]",
        ),
    ],
)
def test_url_multiple_at_signs_and_http_ports_resolve_exact_boundaries(text, expected):
    assert redact(text)[0] == expected


def test_repeated_url_at_signs_scale_linearly():
    payload = "https://u:" + "@a.b," * 12_000 + "@db.internal"
    started = time.process_time()
    out, _ = redact(payload)
    assert time.process_time() - started < 1.0
    assert out == "https://u:[SECRET:url-password]@db.internal"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("password=a1b2(c3d4!", "password=[SECRET:generic]"),
        ("password=Pass(9x#kQ", "password=[SECRET:generic]"),
        ("password=Secret[9x!kQ", "password=[SECRET:generic]"),
        ("password=hunter(2!x", "password=[SECRET:generic]"),
        ("password=nQ_85(JjVZp1Cg)qAiB", "password=[SECRET:generic]"),
        ("password=nq_85(JjVZp1Cg)qAiB", "password=[SECRET:generic]"),
        ("password=a1b2(c3d4!)", "password=[SECRET:generic])"),
        ("password=Pass(9x#kQ)", "password=[SECRET:generic])"),
        ("password=Secret[9x!kQ]", "password=[SECRET:generic]]"),
        ("password=hunter(2!x)", "password=[SECRET:generic])"),
        ("password=Pass(word123", "password=[SECRET:generic]"),
        ("password=Secret[word123", "password=[SECRET:generic]"),
        ("password=hunter(2).x9!k", "password=[SECRET:generic]"),
        ("Passphrase: Pass(9x#kQ", "Passphrase: [SECRET:generic]"),
        ("Passphrase: Secret[9x!kQ", "Passphrase: [SECRET:generic]"),
    ],
)
def test_passwords_with_parens_or_brackets_are_redacted(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    "text",
    [
        "password = get_secret()",
        "password=get_secret()",
        "password = foo(bar/baz)",
        'password = os.environ["DB_PASSWORD"]',
        "password = os.environ['DB_PASSWORD']",
        'api_key = getenv("PW", "default")',
        'token = vault.getSecret("prod/db")',
        "export GITHUB_TOKEN=$(gh auth token)",
        "Passphrase: get_secret()",
        "Passphrase: foo(bar/baz)",
        'Passphrase: os.environ["DB_PASSWORD"]',
        'Passphrase: getenv("PW", "default")',
        'Passphrase: vault.getSecret("prod/db")',
        "Passphrase: $(gh auth token)",
        'password = os.environ["DB_PASSWORD"].strip()',
    ],
)
def test_code_expressions_stay_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    "key",
    [
        None,
        "",
        "password",
        "id",
        "clientSecret",
        "users.clientSecret",
        "users.password",
        "users.password.",
        "connect.sid",
        "app.jsessionid",
        "X-Amz-Signature",
        "API_KEY",
        "custom_token",
        "password_count",
        "session_count",
        "x" * 65,
        "prefix." + "x" * 60 + "token",
        "prefix." + "x" * 59 + "token",
        "12345",
        "metadata.authorization",
    ],
)
def test_secret_key_matches_classify_key(key):
    assert secret_key(key) is classify_key(key).is_secret


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "https://api.example/v1?clientSecret=violet47&page=2",
            "https://api.example/v1?clientSecret=[SECRET:url-query]&page=2",
        ),
        (
            "https://api.example/v1?connect.sid=violet47&page=2",
            "https://api.example/v1?connect.sid=[SECRET:url-query]&page=2",
        ),
        (
            "https://api.example/v1?password_count=123456&page=2",
            "https://api.example/v1?password_count=123456&page=2",
        ),
    ],
)
def test_query_secrets_use_secret_key_classification(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "https://u:mySecret123@db.café.local/path",
            "https://u:[SECRET:url-password]@db.café.local/path",
        ),
        (
            json.dumps(
                {"message": json.dumps({"dsn": "postgres://u:mySecret123@db.internal"})}
            ),
            json.dumps(
                {
                    "message": json.dumps(
                        {"dsn": "postgres://u:[SECRET:url-password]@db.internal"}
                    )
                }
            ),
        ),
        (
            json.dumps({"log": "postgres://u:my!Secret@db.internal\nnext"}),
            json.dumps({"log": "postgres://u:[SECRET:url-password]@db.internal\nnext"}),
        ),
        (
            "https://u:pw1@db1.internal|https://u:pw2@db2.internal",
            "https://u:[SECRET:url-password]@db1.internal|https://u:[SECRET:url-password]@db2.internal",
        ),
        (
            "curl https://u:pw1@db1.internal|cat",
            "curl https://u:[SECRET:url-password]@db1.internal|cat",
        ),
        (
            "postgres://u:pass@foo.com/bar@db.internal:5432/prod",
            "postgres://u:[SECRET:url-password]@db.internal:5432/prod",
        ),
        (
            "https://user:token123@api.example.com/users/alice@corp.com/profile",
            "https://user:[SECRET:url-password]@api.example.com/users/alice@corp.com/profile",
        ),
        (
            "https://localhost:8080/path@evil.com",
            "https://localhost:8080/path@evil.com",
        ),
    ],
)
def test_url_host_idn_escapes_pipes_ports_and_localhost(text, expected):
    assert redact(text)[0] == expected


def test_many_at_signs_in_single_url_slice_stays_linear():
    payload = "https://u:" + "@a.b/" * 10_000
    t0 = time.perf_counter()
    redact(payload)
    assert time.perf_counter() - t0 < 1.0


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "AWS_ACCESS_KEY_ID=partially-masked-1234",
            "AWS_ACCESS_KEY_ID=[SECRET:generic]",
        ),
        (
            'aws_access_key_id: "rotated-key-1234"',
            'aws_access_key_id: "[SECRET:generic]"',
        ),
        (
            'AWS_ACCESS_KEY_ID=os.getenv("AWS_ACCESS_KEY_ID")',
            'AWS_ACCESS_KEY_ID=os.getenv("AWS_ACCESS_KEY_ID")',
        ),
        (
            "AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID}",
            "AWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID}",
        ),
        ("AWS_ACCESS_KEY_ID=example", "AWS_ACCESS_KEY_ID=example"),
        ("access_key_id=public-record-1234", "access_key_id=public-record-1234"),
        (
            "AWS_ACCESS_KEY_ID_FILE=/etc/credentials",
            "AWS_ACCESS_KEY_ID_FILE=/etc/credentials",
        ),
    ],
)
def test_explicit_aws_access_key_id_assignment(text, expected):
    assert redact(text)[0] == expected


def test_explicit_aws_access_key_id_in_nested_json():
    from inconnu import redact_json

    value = {
        "credentials": {"awsAccessKeyId": "partially-masked-1234"},
        "access_key_id": "public-record-1234",
    }
    assert redact_json(value) == {
        "credentials": {"awsAccessKeyId": "[SECRET:generic]"},
        "access_key_id": "public-record-1234",
    }


@pytest.mark.parametrize(
    "text",
    [
        "password = var.db_password",
        "password   = local.db_password",
        "password = module.db[0].password",
        "password = module.db[each.key].password",
        "password = var.db[count.index].password",
        "secret_key = data.vault_secret.app.value",
        "secret = aws_secretsmanager_secret_version.prod_db.secret_string",
        "password = random_password.db[0].result",
    ],
)
def test_terraform_references_stay_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    "text",
    [
        "password: {{ .Values.database.password }}",
        "password: {{- .Values.database.password }}",
        "password: {{.Values.database.password | quote }}",
        "password: {{-.Values.database.password | quote }}",
        "password: {{$db.password | quote }}",
        "password: {{.Values.database.password | quote}}",
        'password: {{include "app.password" .}}',
    ],
)
def test_helm_template_with_spaces_stays_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("password = var.x9!Kq2", "password = [SECRET:generic]"),
        ("password = data.SecretPass99", "password = [SECRET:generic]"),
        ("password = module.SecretPass99", "password = [SECRET:generic]"),
        ("password = var.a[s3cr3t!@#].b", "password = [SECRET:generic]"),
        ("password = data.9f3kQ", "password = [SECRET:generic]"),
        ("password = random_password.db", "password = [SECRET:generic]"),
        ("password = correct_horse.battery.staple", "password = [SECRET:generic]"),
        ("password=var.db_password", "password=[SECRET:generic]"),
        ('password = "var.db_password"', 'password = "[SECRET:generic]"'),
        ("password: {{hunter2!", "password: [SECRET:generic]"),
        ("password: {{.Winter2026", "password: [SECRET:generic]"),
        ('password = "{{$Thorn92"', 'password = "[SECRET:generic]"'),
        ("Cookie: session={{.RedFox82", "Cookie: session=[SECRET:cookie]"),
    ],
)
def test_values_that_only_resemble_references_are_redacted(text, expected):
    assert redact(text)[0] == expected
