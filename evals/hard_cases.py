"""Hard real-world stress eval suite for inconnu.

Synthesizes deterministic cases from a fixed seed covering production secrets, PII,
and adversarial negatives absent from evals/generate.py. No real credentials or
customer data are stored or generated.

Usage: uv run --group eval python -m evals.hard_cases [--seed 1] [--json OUT]
"""

from __future__ import annotations

import argparse
import base64
import json
import random
import string
from collections import defaultdict
from pathlib import Path

from faker import Faker

from evals import run as eval_run
from evals.scoreboard import (
    FALSE_REDACTION_WEIGHT,
    PII_WEIGHTS,
    SECRET_WEIGHT,
)

B62 = string.ascii_letters + string.digits
B64 = B62 + "+/"
B64URL = B62 + "-_"
HEXD = "0123456789abcdef"


def _luhn_complete(prefix: str, total_len: int, rng: random.Random) -> str:
    body = prefix + "".join(
        rng.choice(string.digits) for _ in range(total_len - len(prefix) - 1)
    )
    total = 0
    double = True
    for ch in reversed(body):
        d = int(ch)
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return body + str((10 - total % 10) % 10)


class HardGen:
    def __init__(self, seed: int = 1):
        self.r = random.Random(seed)
        self.en = Faker("en_US")
        self.en.seed_instance(seed * 100 + 1)
        self.records: list[dict] = []

    def s(self, alphabet: str, n: int) -> str:
        return "".join(self.r.choice(alphabet) for _ in range(n))

    def b64_bytes(self, n_bytes: int, *, urlsafe: bool = False) -> str:
        raw = bytes(self.r.getrandbits(8) for _ in range(n_bytes))
        enc = base64.urlsafe_b64encode(raw) if urlsafe else base64.b64encode(raw)
        return enc.decode("ascii")

    def add(
        self,
        category: str,
        text: str,
        spans: list[tuple[int, int, str, str]] | None = None,
        *,
        key: str | None = None,
    ) -> None:
        formatted = [
            {"type": typ, "kind": kind, "start": start, "end": end}
            for start, end, typ, kind in (spans or ())
        ]
        self.records.append(
            {"category": category, "text": text, "key": key, "spans": formatted}
        )

    def add_sub(
        self,
        category: str,
        template: str,
        value: str,
        typ: str,
        kind: str | None = None,
        *,
        key: str | None = None,
    ) -> None:
        start = template.index("{v}")
        text = template.replace("{v}", value, 1)
        self.add(
            category, text, [(start, start + len(value), typ, kind or typ)], key=key
        )

    # ---------- Positive stress categories ----------

    def cloud_saas_keys(self, n: int) -> None:
        cat = "pos:hard:cloud-saas-keys"
        raw_kinds = {
            "huggingface-token",
            "linear-key",
            "databricks-token",
            "supabase-token",
            "vault-token",
            "grafana-sa-token",
            "digitalocean-token",
            "telegram-bot-token",
        }
        for _ in range(n):
            generators = [
                ("huggingface-token", "hf_" + self.s(B62, 34), "HF_TOKEN={v}"),
                ("linear-key", "lin_api_" + self.s(B62, 40), "Authorization: {v}"),
                ("databricks-token", "dapi" + self.s(HEXD, 32), "DATABRICKS_TOKEN={v}"),
                (
                    "supabase-token",
                    "sbp_" + self.s(HEXD, 40),
                    "SUPABASE_ACCESS_TOKEN={v}",
                ),
                ("vault-token", "hvs." + self.s(B62, 24), "X-Vault-Token: {v}"),
                (
                    "grafana-sa-token",
                    "glsa_" + self.s(B62, 32) + "_" + self.s(HEXD, 8),
                    "Bearer {v}",
                ),
                (
                    "digitalocean-token",
                    "dop_v1_" + self.s(HEXD, 64),
                    "DIGITALOCEAN_TOKEN={v}",
                ),
                ("twilio-api-key", "SK" + self.s(HEXD, 32), "twilio_api_key={v}"),
                (
                    "telegram-bot-token",
                    f"{self.r.randint(100000000, 999999999)}:AA{self.s(B64URL, 33)}",
                    "bot_token: {v}",
                ),
                (
                    "aws-secret-key",
                    self.b64_bytes(30),
                    "[default]\naws_secret_access_key = {v}",
                ),
            ]
            kind, tok, tmpl = self.r.choice(generators)
            if kind in raw_kinds and self.r.random() < 0.5:
                tmpl = "config loaded: {v} (prod)"
            self.add_sub(cat, tmpl, tok, "SECRET", kind)

    def connection_strings(self, n: int) -> None:
        cat = "pos:hard:connection-strings"
        for _ in range(n):
            pw = self.s(B62, 16)
            case = self.r.randrange(6)
            if case == 0:
                self.add_sub(
                    cat,
                    "redis://:{v}@cache-prod.internal:6379/0",
                    pw,
                    "SECRET",
                    "url-password",
                )
            elif case == 1:
                self.add_sub(
                    cat,
                    "Server=db.internal,1433;Database=billing;User Id=sa;Password={v};Encrypt=True;",
                    pw,
                    "SECRET",
                    "generic",
                )
            elif case == 2:
                acct_key = self.b64_bytes(64)
                self.add_sub(
                    cat,
                    "DefaultEndpointsProtocol=https;AccountName=prodlogs;AccountKey={v};EndpointSuffix=core.windows.net",
                    acct_key,
                    "SECRET",
                    "generic",
                )
            elif case == 3:
                self.add_sub(
                    cat,
                    "jdbc:postgresql://db.internal:5432/app?user=svc&password={v}&sslmode=require",
                    pw,
                    "SECRET",
                    "url-query",
                )
            elif case == 4:
                raw_pw = f"{self.s(B62, 6)}@{self.s(B62, 6)}/{self.s(B62, 4)}"
                self.add_sub(
                    cat,
                    "postgresql://app:{v}@db.internal:5432/app",
                    raw_pw,
                    "SECRET",
                    "url-password",
                )
            else:
                encoded_pw = f"{self.s(B62, 6)}%40{self.s(B62, 6)}%2F{self.s(B62, 4)}"
                self.add_sub(
                    cat,
                    "postgresql://app:{v}@db.internal:5432/app",
                    encoded_pw,
                    "SECRET",
                    "url-password",
                )

    def http_and_cli(self, n: int) -> None:
        cat = "pos:hard:http-and-cli"
        for _ in range(n):
            case = self.r.randrange(5)
            if case == 0:
                tok = self.s(B62, 32)
                tmpl = "GET /v1/events HTTP/1.1\r\nHost: api.example.com\r\nX-Api-Key: {v}\r\nAccept: application/json"
                self.add_sub(cat, tmpl, tok, "SECRET", "generic")
            elif case == 1:
                b64 = base64.b64encode(f"svc:{self.s(B62, 16)}".encode()).decode()
                tmpl = "CONNECT corp.internal:443 HTTP/1.1\r\nProxy-Authorization: Basic {v}"
                self.add_sub(cat, tmpl, b64, "SECRET", "basic-auth")
            elif case == 2:
                pw = self.s(B62, 14)
                self.add_sub(
                    cat,
                    "curl -s -u admin:{v} https://api.internal.example/v1/jobs",
                    pw,
                    "SECRET",
                    "generic",
                )
            elif case == 3:
                tok = self.s(B62, 36)
                self.add_sub(
                    cat,
                    'curl -H "Authorization: Token {v}" https://api.example.com/v2/runs',
                    tok,
                    "SECRET",
                    "generic",
                )
            else:
                tok = self.b64_bytes(30)
                self.add_sub(
                    cat,
                    'export AWS_SECRET_ACCESS_KEY="{v}"',
                    tok,
                    "SECRET",
                    "generic",
                )

    def json_escaped_pem(self, n: int) -> None:
        cat = "pos:hard:json-escaped-pem"
        for _ in range(n):
            body1 = self.b64_bytes(48)
            body2 = self.b64_bytes(48)
            if self.r.random() < 0.6:
                pem = f"-----BEGIN PRIVATE KEY-----\\n{body1}\\n{body2}\\n-----END PRIVATE KEY-----\\n"
                tmpl = '{"type": "service_account", "project_id": "prod-1", "private_key": "{v}", "client_email": "svc@prod-1.iam.gserviceaccount.com"}'
                start = tmpl.index("{v}")
                text = tmpl.replace("{v}", pem, 1)
                email = "svc@prod-1.iam.gserviceaccount.com"
                e_start = text.index(email)
                self.add(
                    cat,
                    text,
                    [
                        (start, start + len(pem), "SECRET", "private-key"),
                        (e_start, e_start + len(email), "EMAIL", "EMAIL"),
                    ],
                )
            else:
                pem = f"-----BEGIN RSA PRIVATE KEY-----\n{body1}\n{body2}\n-----END RSA PRIVATE KEY-----"
                tmpl = "tls:\n  key: |\n    {v}\n  enabled: true"
                self.add_sub(cat, tmpl, pem, "SECRET", "private-key")

    def azure_and_signed_urls(self, n: int) -> None:
        cat = "pos:hard:azure-and-signed-urls"
        for _ in range(n):
            case = self.r.randrange(3)
            if case == 0:
                sig = self.b64_bytes(32, urlsafe=True)
                tmpl = "https://acct.blob.core.windows.net/logs/app.gz?sv=2022-11-02&ss=b&srt=o&sp=r&se=2026-12-31T00:00:00Z&sig={v}"
                self.add_sub(cat, tmpl, sig, "SECRET", "url-query")
            elif case == 1:
                sig = self.s(HEXD, 64)
                tmpl = "https://bucket.s3.amazonaws.com/export.csv?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20261223T120000Z&X-Amz-Expires=300&X-Amz-Signature={v}"
                self.add_sub(cat, tmpl, sig, "SECRET", "url-query")
            else:
                tok = self.s(B62, 28)
                tmpl = "https://hooks.example.com/ingest?env=prod&client_secret={v}&retry=1"
                self.add_sub(cat, tmpl, tok, "SECRET", "url-query")

    def multiline_mixed_pii(self, n: int) -> None:
        cat = "pos:hard:multiline-mixed-pii"
        for _ in range(n):
            name = f"{self.en.first_name()} {self.en.last_name()}"
            email = self.en.email()
            phone = f"+1-415-555-{self.r.randint(1000, 9999)}"
            ip = f"10.{self.r.randint(1, 250)}.{self.r.randint(1, 250)}.{self.r.randint(1, 250)}"
            text = (
                f"Ticket #4921\n"
                f"Reporter: {name}\n"
                f"Email: {email}\n"
                f"Phone: {phone}\n"
                f"Source IP: {ip}:5432\n"
                f"Status: investigating"
            )
            spans = []
            for val, typ in (
                (name, "PERSON"),
                (email, "EMAIL"),
                (phone, "PHONE"),
                (ip, "IP"),
            ):
                s = text.index(val)
                spans.append((s, s + len(val), typ, typ))
            self.add(cat, text, spans)

    def tricky_phones(self, n: int) -> None:
        cat = "pos:hard:tricky-phones"
        for _ in range(n):
            case = self.r.randrange(4)
            if case == 0:
                num = f"+44 (0) 20 7946 {self.r.randint(1000, 9999)}"
                self.add_sub(cat, "UK office: {v} (24/7)", num, "PHONE")
            elif case == 1:
                num = f"+1-415-555-{self.r.randint(1000, 9999)}"
                self.add_sub(cat, "Click tel:{v} to call support.", num, "PHONE")
            elif case == 2:
                num = f"+49 151 {self.r.randint(10000000, 99999999)}"
                self.add_sub(cat, "WhatsApp: {v}", num, "PHONE")
            else:
                num = f"00 33 1 42 68 {self.r.randint(10, 99)} {self.r.randint(10, 99)}"
                self.add_sub(cat, "Paris desk {v}.", num, "PHONE")

    def tricky_cards(self, n: int) -> None:
        cat = "pos:hard:tricky-cards"
        for _ in range(n):
            case = self.r.randrange(4)
            if case == 0:
                pan = _luhn_complete("4", 16, self.r)
                dotted = f"{pan[:4]}.{pan[4:8]}.{pan[8:12]}.{pan[12:]}"
                self.add_sub(cat, "Card: {v} exp 08/29", dotted, "CARD")
            elif case == 1:
                pan = _luhn_complete("622126", 19, self.r)
                self.add_sub(cat, "Billed to {v}.", pan, "CARD")
            elif case == 2:
                pan = _luhn_complete("3782", 15, self.r)
                amex = f"{pan[:4]} {pan[4:10]} {pan[10:]}"
                self.add_sub(cat, "Corporate Amex {v} (CVV 4821)", amex, "CARD")
            else:
                pan = _luhn_complete("5018", 12, self.r)
                self.add_sub(cat, "{v}", pan, "CARD", key="pan_number")

    def tricky_emails_and_ips(self, n: int) -> None:
        cat = "pos:hard:tricky-emails-and-ips"
        for _ in range(n):
            case = self.r.randrange(4)
            if case == 0:
                email = f"{self.en.first_name().lower()}+billing@eu.corp-example.co.uk"
                self.add_sub(cat, "Reply-To: <{v}>", email, "EMAIL")
            elif case == 1:
                email = f"{self.en.first_name().lower()}.{self.en.last_name().lower()}@corp.io"
                self.add_sub(cat, "mailto:{v}?subject=invoice", email, "EMAIL")
            elif case == 2:
                ip = f"192.168.{self.r.randint(1, 250)}.{self.r.randint(1, 250)}"
                self.add_sub(cat, "upstream {v}:8080 timed out", ip, "IP")
            else:
                ip = f"2001:db8:85a3::{self.s(HEXD, 4)}:{self.s(HEXD, 4)}"
                self.add_sub(cat, "connected to [{v}]:443", ip, "IP")

    def non_english_names(self, n: int) -> None:
        cat = "pos:hard:non-english-names"
        pool = [
            (
                "Reviewed by Dr. Zuzanna Niewiadomska Ph.D. yesterday.",
                "Dr. Zuzanna Niewiadomska Ph.D.",
                None,
            ),
            ("Thanks Bilal van 't Riet for the fix.", "Bilal van 't Riet", None),
            ("Assigned to Pieter DeVries on Friday.", "Pieter DeVries", None),
            (
                "Reviewed by Luiz Otávio Werl-Arnsberg, van today.",
                "Luiz Otávio Werl-Arnsberg, van",
                None,
            ),
            ("佐藤健太さんがデプロイを承認しました。", "佐藤健太", None),
            ("张伟提交了修复补丁。", "张伟", None),
            ("김민수가 이슈를 해결했습니다.", "김민수", None),
            ("Иван Петров проверил изменения.", "Иван Петров", None),
            ("أحمد المنصور راجع الطلب.", "أحمد المنصور", None),
            ("Γιώργος Παπαδόπουλος", "Γιώργος Παπαδόπουλος", "full_name"),
        ]
        for i in range(n):
            text, name, key = pool[i % len(pool)]
            start = text.index(name)
            self.add(
                cat, text, [(start, start + len(name), "PERSON", "PERSON")], key=key
            )

    # ---------- Adversarial negative stress categories ----------

    def cloud_infra_yaml(self, n: int) -> None:
        cat = "neg:hard:cloud-infra-yaml"
        for _ in range(n):
            acct = _luhn_complete("4", 12, self.r)  # Luhn-valid 12-digit AWS account ID
            uid = f"{self.s(HEXD, 8)}-{self.s(HEXD, 4)}-4{self.s(HEXD, 3)}-a{self.s(HEXD, 3)}-{self.s(HEXD, 12)}"
            cases = [
                f"roleArn: arn:aws:iam::{acct}:role/prod-readonly",
                "password: {{ .Values.database.password }}",
                "API_KEY: ${{ secrets.DEPLOY_API_KEY }}",
                "secret_id = aws_secretsmanager_secret_version.prod_db.secret_string",
                f"metadata:\n  uid: {uid}\n  namespace: kube-system",
                f"image: ghcr.io/acme/api@sha256:{self.s(HEXD, 64)}",
            ]
            self.add(cat, self.r.choice(cases))

    def public_certs_and_keys(self, n: int) -> None:
        cat = "neg:hard:public-certs-and-keys"
        for _ in range(n):
            b1, b2 = self.b64_bytes(48), self.b64_bytes(48)
            cases = [
                f"-----BEGIN CERTIFICATE-----\n{b1}\n{b2}\n-----END CERTIFICATE-----",
                f"-----BEGIN PUBLIC KEY-----\n{b1}\n{b2}\n-----END PUBLIC KEY-----",
                f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{self.s(B64, 34)} deploy-bot",
                f'integrity="sha384-{self.b64_bytes(48)}"',
                f"data:image/png;base64,{self.b64_bytes(48)}",
            ]
            self.add(cat, self.r.choice(cases))

    def observability_traces(self, n: int) -> None:
        cat = "neg:hard:observability-traces"
        for _ in range(n):
            cases = [
                f"traceparent: 00-{self.s(HEXD, 32)}-{self.s(HEXD, 16)}-01",
                f"x-amzn-trace-id: Root=1-{self.s(HEXD, 8)}-{self.s(HEXD, 24)}",
                f'{{"trace_id": "{self.s(HEXD, 32)}", "span_id": "{self.s(HEXD, 16)}", "status": "OK"}}',
                'http_requests_total{method="GET",code="200",service="billing"} 149281',
                "Index Scan using idx_orders_created_at on orders (cost=0.43..12.85 rows=4 width=128)",
            ]
            self.add(cat, self.r.choice(cases))

    def numeric_lookalikes(self, n: int) -> None:
        cat = "neg:hard:numeric-lookalikes"
        for _ in range(n):
            snowflake = str(self.r.randint(10**18, 2 * 10**18 - 1))
            epoch_ms = str(self.r.randint(1700000000000, 1799999999999))
            isbn = f"978-0-13-{self.r.randint(100000, 999999)}-{self.r.randint(0, 9)}"
            cases = [
                (f"ISBN {isbn}", None),
                (epoch_ms, "timestamp_ms"),
                (snowflake, "message_id"),
                (
                    f"v2.{self.r.randint(1, 30)}.{self.r.randint(0, 20)}-rc.1+build.{self.r.randint(100, 999)}",
                    None,
                ),
                (
                    f"status=200 latency_ms={self.r.randint(10, 900)} bytes={self.r.randint(10000, 9999999)}",
                    None,
                ),
            ]
            text, key = self.r.choice(cases)
            self.add(cat, text, key=key)

    def product_and_tech_names(self, n: int) -> None:
        cat = "neg:hard:product-and-tech-names"
        labels = [
            "Visual Studio",
            "Apache Kafka",
            "Spring Boot",
            "Google Cloud",
            "React Native",
            "Elastic Search",
            "Ruby Rails",
            "Postgres Primary",
            "Redis Cache",
            "Stripe Checkout",
            "GitHub Actions",
            "Docker Compose",
            "Cross-Site Scripting",
            "Billing Dashboard",
            "Payment Service",
        ]
        for i in range(n):
            lbl = labels[i % len(labels)]
            if i % 2 == 0:
                self.add(cat, lbl, key="name")
            else:
                self.add(cat, f"Deploy {lbl} to production cluster.")

    def company_legal_names(self, n: int) -> None:
        cat = "neg:hard:company-legal-names"
        cases = [
            ("Maria Gonzalez, Inc.", None),
            ("Contact Maria Gonzalez, Inc.", None),
            ("Assigned to Maria Gonzalez Ltd.", None),
            ("Hans Mueller GmbH", "name"),
            ("Hans Mueller GmbH", None),
            ("Alejandro Flor Arias S.A.", None),
            ("Jan Kowalski Sp. z o.o.", None),
            ("Rohan Sharma Pvt. Ltd.", None),
        ]
        for i in range(n):
            text, key = cases[i % len(cases)]
            self.add(cat, text, key=key)

    def code_expressions(self, n: int) -> None:
        cat = "neg:hard:code-expressions"
        snippets = [
            "password = foo(bar/baz)",
            'api_key = getenv("API_KEY", "dev")',
            'token = vault.getSecret("prod/db")',
            'secret = os.environ["APP_SECRET"]',
            "export GITHUB_TOKEN=$(gh auth token)",
            "const token = process.env.AUTH_TOKEN",
            "password = settings.DB_PASSWORD",
            "password=$DB_PASSWORD",
        ]
        for i in range(n):
            self.add(cat, snippets[i % len(snippets)])

    def git_and_lockfiles(self, n: int) -> None:
        cat = "neg:hard:git-and-lockfiles"
        for _ in range(n):
            cases = [
                f"github.com/stretchr/testify v1.9.0 h1:{self.b64_bytes(32)}",
                f'"integrity": "sha512-{self.b64_bytes(64)}"',
                f"index {self.s(HEXD, 9)}..{self.s(HEXD, 9)} 100644",
                f'checksum = "{self.s(HEXD, 64)}"',
                f"commit {self.s(HEXD, 40)}",
            ]
            self.add(cat, self.r.choice(cases))

    def unicode_emails(self, n: int) -> None:
        cat = "pos:hard:unicode-emails"
        domains = [
            "bücher.de",
            "bu\u0308cher.de",
            "пример.рф",
            "उदाहरण.भारत",
            "ตัวอย่าง.ไทย",
            "xn--e1afmkfd.xn--p1ai",
        ]
        for i in range(n):
            email = f"{self.en.first_name().lower()}@{domains[i % len(domains)]}"
            tmpl = self.r.choice(["Reply to {v} today", "联系：{v}。", "<{v}>"])
            self.add_sub(cat, tmpl, email, "EMAIL")

    def unicode_spaced_cards(self, n: int) -> None:
        cat = "pos:hard:unicode-spaced-cards"
        for _ in range(n):
            pan = _luhn_complete("4", 16, self.r)
            sep = self.r.choice("\u00a0\u2009\u202f\u2003")
            card = sep.join(pan[i : i + 4] for i in range(0, 16, 4))
            self.add_sub(cat, "charge: {v} today", card, "CARD")

    def labeled_values(self, n: int) -> None:
        cat = "pos:hard:labeled-values"
        for i in range(n):
            if i % 2:
                ip = ".".join(str(self.r.randint(1, 126)) for _ in range(4))
                self.add_sub(cat, "Client version: {v} connected", ip, "IP")
            else:
                tok = self.s(B62, 16)
                self.add_sub(cat, "AWS_ACCESS_KEY_ID={v}", tok, "SECRET", "generic")

    def dotted_phones(self, n: int) -> None:
        cat = "pos:hard:dotted-phones"
        us_areas = ("206", "212", "305", "312", "404", "415", "512", "617", "650")
        for _ in range(n):
            case = self.r.randrange(8)
            if case == 0:
                ac = self.r.choice(us_areas)
                exch = (
                    f"{self.r.randint(2, 9)}{self.r.choice('023456789')}"
                    f"{self.r.randint(2, 9)}"
                )
                num = f"{ac}.{exch}.{self.r.randint(1000, 9999)}"
                self.add_sub(cat, "Support desk {v} (US).", num, "PHONE")
            elif case == 1:
                p1 = self.r.choice((1, 2, 3, 4, 6, 7))
                num = (
                    f"0{p1}.{self.r.randint(10, 99)}.{self.r.randint(10, 99)}"
                    f".{self.r.randint(10, 99)}.{self.r.randint(10, 99)}"
                )
                self.add_sub(cat, "Standard FR {v}.", num, "PHONE")
            elif case == 2:
                num = f"030.{self.r.randint(2000, 8999)}.{self.r.randint(1000, 9999)}"
                self.add_sub(cat, "Berlin line {v}.", num, "PHONE")
            elif case == 3:
                num = f"030.{self.r.randint(20000000, 89999999)}"
                self.add_sub(cat, "Berlin direct {v}.", num, "PHONE")
            elif case == 4:
                num = f"020.7946.{self.r.randint(1000, 9999)}"
                self.add_sub(cat, "London line {v}.", num, "PHONE")
            elif case == 5:
                num = (
                    f"044.{self.r.randint(200, 899)}.{self.r.randint(10, 99)}"
                    f".{self.r.randint(10, 99)}"
                )
                self.add_sub(cat, "Zurich line {v}.", num, "PHONE")
            elif case == 6:
                num = self.r.choice(
                    [
                        f"030.{self.r.randint(20000000, 89999999)}",
                        f"{self.r.randint(200, 899)}.{self.r.randint(1000, 9999)}",
                        f"98201.{self.r.randint(10000, 99999)}",
                    ]
                )
                label = self.r.choice(["phone: ", "tel:"])
                self.add_sub(cat, f"Reach {label}{{v}} today.", num, "PHONE")
            else:
                num = self.r.choice(
                    [
                        f"347.{self.r.randint(100, 999)}.{self.r.randint(1000, 9999)}",
                        f"612.{self.r.randint(100, 999)}.{self.r.randint(100, 999)}",
                        f"11.9{self.r.randint(1000, 9999)}.{self.r.randint(1000, 9999)}",
                    ]
                )
                self.add_sub(cat, "Regional mobile {v}.", num, "PHONE")

    def decimals_and_calver(self, n: int) -> None:
        cat = "neg:hard:decimals-and-calver"
        for _ in range(n):
            case = self.r.randrange(6)
            if case == 0:
                lat = f"{self.r.uniform(25.0, 59.9):.6f}"
                self.add(cat, f"lat={lat}")
            elif case == 1:
                amt = f"{self.r.randint(10000, 99999)}.{self.r.randint(0, 99):02d}"
                self.add(cat, amt, key="amount")
            elif case == 2:
                ms = f"{self.r.uniform(10.0, 999.9):.6f}"
                self.add(cat, f"avg_latency_ms={ms}")
            elif case == 3:
                calver = (
                    f"{self.r.randint(2020, 2027)}.{self.r.randint(1, 12):02d}"
                    f".{self.r.randint(1, 28):02d}.{self.r.randint(100, 9999)}"
                )
                self.add(cat, f"release {calver}")
            elif case == 4:
                bld = (
                    f"{self.r.randint(10, 99)}.{self.r.randint(1, 20)}"
                    f".{self.r.randint(10, 99)}.{self.r.randint(1000, 9999)}"
                )
                self.add(cat, f"build {bld}")
            else:
                dotted_id = (
                    f"{self.r.randint(300, 899)}.{self.r.randint(100, 999)}"
                    f".{self.r.randint(100, 999)}.{self.r.randint(100, 999)}"
                )
                self.add(cat, f"partition {dotted_id}")

    def people_with_tech_names(self, n: int) -> None:
        cat = "pos:hard:people-with-tech-names"
        pool = [
            ("Spring Chen", "Assigned to {v} yesterday.", None),
            ("Spring Alvarez", "{v}", "name"),
            ("Spring Kowalski", "Reviewed by {v} on Monday.", None),
            ("Spring Nakamura", "{v} approved the request.", None),
            ("Ruby Vargas", "Assigned to {v} yesterday.", None),
            ("Ruby Lindqvist", "{v}", "name"),
            ("Ruby Okafor", "Assigned to {v} yesterday.", None),
            ("Ruby Moretti", "Contact {v} for details.", None),
            ("Amber Sato", "Reviewed by {v} today.", None),
            ("Amber Dubois", "{v}", "name"),
            ("Crystal Murphy", "Assigned to {v} today.", None),
            ("Crystal Jensen", "{v}", "name"),
            ("Grace Silva", "Contact {v} for access.", None),
            ("Grace Becker", "{v}", "name"),
            ("Jade Hoffmann", "Reviewed by {v} today.", None),
            ("Jade Wagner", "{v}", "name"),
            ("Iris Fischer", "{v} submitted the report.", None),
            ("Pearl Meyer", "{v}", "name"),
            ("Rose Klein", "Assigned to {v} on Tuesday.", None),
            ("Ivy Bauer", "{v}", "name"),
            ("Travis Novak", "Reviewed by {v} today.", None),
            ("Travis Kowalski", "{v}", "name"),
            ("Maria Lindqvist", "Contact {v} for review.", None),
            ("Maria Okafor", "{v}", "name"),
            ("Alice Cloud", "Assigned to {v} yesterday.", None),
            ("Michael Cloud", "{v}", "name"),
            ("David Spring", "Reviewed by {v} today.", None),
            ("Hannah Spring", "{v}", "name"),
            ("Thomas Ruby", "Contact {v} for help.", None),
            ("Claire Ruby", "{v}", "name"),
            ("Hannah Swift", "{v} fixed the outage.", None),
            ("Daniel Swift", "{v}", "name"),
            ("Peter Rust", "Assigned to {v} today.", None),
            ("Laura Rust", "{v}", "name"),
            ("Sarah Branch", "Reviewed by {v} today.", None),
            ("Kevin Branch", "{v}", "name"),
            ("David Edge", "{v} merged the PR.", None),
            ("Emily Edge", "{v}", "name"),
            ("Claire Beam", "Contact {v} today.", None),
            ("Samuel Beam", "{v}", "name"),
            ("Sarah Boot", "{v} reported the bug.", None),
            ("Nadia Boot", "{v}", "name"),
            ("Martin Kafka", "Reviewed by {v} today.", None),
            ("Omar Kafka", "{v}", "name"),
            ("John Docker", "Assigned to {v} today.", None),
            ("Priya Docker", "{v}", "name"),
            ("Elena Spark", "{v} confirmed the fix.", None),
            ("Lucas Spark", "{v}", "name"),
            ("Rachel Link", "Contact {v} for access.", None),
            ("Robert Jenkins", "{v}", "name"),
            ("JoAnn Smith", "{v}", "name"),
            ("MaryAnn Jones", "{v}", "name"),
            ("Robert VanDyke", "{v}", "name"),
            ("Ella FitzGerald", "{v}", "name"),
            ("Pierre DuBois", "{v}", "name"),
            ("RuthAnn Miller", "{v}", "name"),
            ("Anna VonTrapp", "{v}", "name"),
            ("Will Branch", "{v}", "name"),
            ("Mark Cloud", "{v}", None),
            ("Page Branch", "{v}", None),
        ]
        for i in range(n):
            name, tmpl, key = pool[i % len(pool)]
            self.add_sub(cat, tmpl, name, "PERSON", key=key)

    def unseen_tech_products(self, n: int) -> None:
        cat = "neg:hard:unseen-tech-products"
        # Shares no string with existing evals/ or with any wordlist added in person.py.
        pool = [
            ("JetBrains PyCharm", "name"),
            ("WebStorm PhpStorm", "name"),
            ("TeamCity YouTrack", "name"),
            ("OpenShift Kubelet", "name"),
            ("TailScale Headscale", "name"),
            ("RedPanda Debezium", "name"),
            ("FluentBit Cribl", "name"),
            ("CertManager Velero", "name"),
            ("AlertManager Thanos", "name"),
            ("PineCone Qdrant", "name"),
            ("MeiliSearch TypeSense", "name"),
            ("TimescaleDB Hypertable", "name"),
            ("CockroachDB Raft", "name"),
            ("YugabyteDB Spanner", "name"),
            ("SurrealDB SurrealQL", "name"),
            ("InfluxDB Telegraf", "name"),
            ("PocketBase AppWrite", "name"),
            ("LaunchDarkly Statsig", "name"),
            ("PagerDuty OpsGenie", "name"),
            ("NewRelic DynaTrace", "name"),
            ("AppDynamics Honeycomb", "name"),
            ("ChronoSphere VictoriaMetrics", "name"),
            ("CodeBuild CodeDeploy", "name"),
            ("StepFunctions EventBridge", "name"),
            ("SageMaker QuickSight", "name"),
            ("CloudFront CloudTrail", "name"),
            ("ElastiCache AppRunner", "name"),
            ("LightSail Route53", "name"),
            ("PostHog RudderStack", "name"),
            ("AirByte FiveTran", "name"),
            ("LangGraph LlamaIndex", "name"),
            ("ChromaDB Weaviate", "name"),
            ("BentoML RayServe", "name"),
            ("ClearML Kubeflow", "name"),
            ("BullMQ Taskiq", "name"),
            ("ZeroMQ ActiveMQ", "name"),
            ("SeaweedFS JuiceFS", "name"),
            ("GlusterFS CephFS", "name"),
            ("DuckDB LibSQL", "name"),
            ("TypeORM MikroORM", "name"),
            ("SqlAlchemy SqlModel", "name"),
            ("SolidStart LiveView", "name"),
            ("KeyCloak WorkOS", "name"),
            ("WireGuard ZeroTier", "name"),
            ("Kestrel Aggregator", "name"),
            ("Zephyr Serializer", "name"),
            ("Boreal Telemetry", "name"),
            ("Vortex Allocator", "name"),
            ("Cobalt Emulator", "name"),
            ("Osprey Simulator", "name"),
            ("Tundra Tokenizer", "name"),
            ("Mirage Classifier", "name"),
            ("Cinder Coordinator", "name"),
            ("Raptor Replicator", "name"),
            ("Using Victor Engines in prod.", None),
            ("Using Arthur Pipelines today.", None),
            ("Using Felix Gateways here.", None),
            ("Using Oscar Clusters daily.", None),
            ("Using Oliver Reports weekly.", None),
            ("Using Elena Templates here.", None),
        ]
        for i in range(n):
            text, key = pool[i % len(pool)]
            self.add(cat, text, key=key)

    def unseen_non_english_names(self, n: int) -> None:
        cat = "pos:hard:unseen-non-english-names"
        # 10 synthetic positives per script (Chinese, Japanese, Korean, Cyrillic, Arabic, Greek);
        # shares no string with existing evals/ or with added surname/given-name lists in person.py.
        pool = [
            # Chinese (surnames 裴 晏 倪 岑 祁 缪 鲍 靳 闵 狄 — none in _ZH_SURNAMES)
            ("裴志恒", "姓名：{v}", None),
            ("晏书瑶", "联系人：{v}，请回复。", None),
            ("倪景行", "负责人：{v}", None),
            ("岑明远", "请通知{v}先生。", None),
            ("祁婉清", "联系{v}女士确认。", None),
            ("缪俊杰", "{v}先生已审阅变更。", None),
            ("鲍思远", "{v}", "full_name"),
            ("靳文博", "{v}", "assignee"),
            ("闵建华", "{v}提交了方案。", None),
            ("狄晓峰", "{v}确认了排期。", None),
            # Japanese (surnames 黒田 白石 吉川 杉本 平野 大野 横山 松井 野口 菊池 — none in _JA_SURNAMES)
            ("黒田美咲", "会議で{v}様に確認しました。", None),
            ("柴田誠", "担当者：{v}が確認しました。", None),
            ("吉川健太", "{v}さんがレビューを完了しました。", None),
            ("杉本由美", "氏名：{v}", None),
            ("平野翔太", "申請者：{v}", None),
            ("大野陽子", "{v}氏に資料を送付しました。", None),
            ("横山太郎", "{v}先生に相談しました。", None),
            ("松井直樹", "{v}", "full_name"),
            ("野口彩花", "{v}", "assignee"),
            ("菊池健一", "{v}が障害を修正しました。", None),
            # Korean (surnames 변 엄 도 공 석 표 진 채 원 방 — none in _KO_SURNAMES)
            ("변현우", "{v}님이 코드를 확인했습니다.", None),
            ("엄지혜", "이름: {v}", None),
            ("도준서", "{v} 씨가 배포를 승인했습니다.", None),
            ("공도윤", "담당자: {v}", None),
            ("석서연", "작성자: {v}", None),
            ("표지민", "{v}선생님께 전달했습니다.", None),
            ("진태양", "{v}박사님이 문서를 검토했습니다.", None),
            ("채유진", "{v}", "full_name"),
            ("원하늘", "{v}", "assignee"),
            ("방민재", "{v}가 패치를 승인했습니다.", None),
            # Cyrillic (no surname list added)
            ("Александр Сергеевич Волков", "{v} согласовал релиз.", None),
            ("Ольга Дмитриевна Кузнецова", "Отчёт подготовила {v}.", None),
            ("Волков Сергей Николаевич", "{v} утвердил план.", None),
            ("Максим Соколов", "г-н {v} прислал ответ.", None),
            ("Татьяна Орлова", "д-р {v} провела проверку.", None),
            ("Сергей Морозов", "Имя: {v}", None),
            ("Наталья Лебедева", "Автор: {v}", None),
            ("Дмитрий Новиков", "{v} одобрил запрос.", None),
            ("Екатерина Фёдорова", "{v} закрыла задачу.", None),
            ("Артём Зайцев", "{v} отправил отчёт.", None),
            # Arabic (given names بلال أنس معاذ صهيب مروان جواد روان لينا دانة تسنيم — none in _AR_GIVEN_NAMES)
            ("بلال الدوسري", "السيد {v} راجع الطلب.", None),
            ("أنس العتيبي", "الدكتور {v} في الاجتماع.", None),
            ("معاذ القحطاني", "المهندس {v} أرسل التقرير.", None),
            ("لينا الحسن", "السيدة {v} وافقت على الخطة.", None),
            ("مروان الشمري", "الاسم: {v}", None),
            ("روان عبد الرحمن", "المسؤول: {v}", None),
            ("صهيب الغامدي", "المراجع: {v}", None),
            ("جواد المطيري", "{v}", "full_name"),
            ("دانة الزهراني", "{v}", "assignee"),
            ("تسنيم الحربي", "{v} اعتمدت التحديث.", None),
            # Greek (no surname list added)
            ("Νίκος Κωνσταντίνου", "κ. {v} έστειλε την απάντηση.", None),
            ("Ελένη Γεωργίου", "Δρ. {v} επιβεβαίωσε το αίτημα.", None),
            ("Μαρία Αλεξίου", "κα. {v} υπέγραψε το έγγραφο.", None),
            ("Κώστας Δημητρίου", "Όνομα: {v}", None),
            ("Σοφία Αντωνίου", "Υπεύθυνος: {v}", None),
            ("Δημήτρης Βασιλείου", "{v}", "name"),
            ("Γιάννης Παυλίδης", "{v}", "full_name"),
            ("Ανδρέας Νικολάου", "{v} ενέκρινε την αλλαγή.", None),
            ("Κατερίνα Ιωάννου", "{v} έλεγξε τον κώδικα.", None),
            ("Πέτρος Χριστοδούλου", "{v} διόρθωσε το σφάλμα.", None),
        ]
        for i in range(n):
            name, tmpl, key = pool[i % len(pool)]
            self.add_sub(cat, tmpl, name, "PERSON", key=key)

    def non_english_near_misses(self, n: int) -> None:
        cat = "neg:hard:non-english-near-misses"
        # 10 ordinary sentences per script (Chinese, Japanese, Korean, Cyrillic, Arabic, Greek):
        # surname chars in common words, place names, products, headlines, institutional prose.
        pool = [
            # Chinese (10)
            "我很高兴收到今天的更新通知。",
            "这个方法解决了高并发延迟问题。",
            "白色的外墙在阳光下很醒目。",
            "古代王国关闭了北部贸易通道。",
            "白名单更新了访问控制规则。",
            "方案提交了最终评审版本。",
            "程序修复了内存泄漏隐患。",
            "北京市朝阳区今天天气晴朗。",
            "阿里云服务发布了新版文档。",
            "这位先生是我们长期合作方。",
            # Japanese (10)
            "高速道路が本日午前に開通しました。",
            "担当者様へのご案内をお送りします。",
            "お客様各位、定期メンテナンスのお知らせ。",
            "東京都渋谷区の新しい拠点へ移転しました。",
            "楽天クラウドの新機能が公開されました。",
            "お疲れ様でした、また明日お願いします。",
            "営業部長様への報告はすでに完了しました。",
            "日本の四半期成長率が発表されました。",
            "大阪府大阪市で技術会議が開催されます。",
            "関係各位様へ会議資料を共有しました。",
            # Korean (10)
            "김치가 아주 맛있게 익었습니다.",
            "이것은 내부 시스템 점검 메시지입니다.",
            "정보가 자동으로 최신 상태로 업데이트되었습니다.",
            "정부가 신규 데이터 보호 정책을 발표했습니다.",
            "이메일이 정상적으로 발송되었습니다.",
            "박물관에서 특별 기획 전시가 열립니다.",
            "서울특별시 강남구 날씨가 맑습니다.",
            "고객님, 문의해 주셔서 감사합니다.",
            "담당자님 확인 부탁드립니다.",
            "네이버 클라우드가 신규 리전을 열었습니다.",
            # Cyrillic (10)
            "Санкт-Петербург и Казань связаны прямым рейсом.",
            "Правительство одобрило новый закон о связи.",
            "Центральный Банк обновил ключевую ставку.",
            "Яндекс Облако представило новый сервис хранения.",
            "Российская Федерация утвердила план развития.",
            "Министерство Финансов опубликовало квартальный отчёт.",
            "Государственный Совет утвердил новый бюджет.",
            "Новости технологий вышли сегодня утром.",
            "Новосибирск принял ежегодный форум разработчиков.",
            "Газета опубликовала обзор облачных технологий.",
            # Arabic (10)
            "المملكة العربية السعودية أعلنت الخطة السنوية.",
            "شركة التقنية الحديثة أطلقت الإصدار الجديد.",
            "وزارة المالية أعلنت الميزانية العامة للدولة.",
            "الرياض مدينة كبيرة ومتطورة في المنطقة.",
            "تقرير الأداء الشهري جاهز للمراجعة الفنية.",
            "الحوسبة السحابية توفر مرونة عالية للأنظمة.",
            "البنك المركزي حدث أسعار الفائدة اليوم.",
            "مدينة دبي تستضيف مؤتمر أمن المعلومات.",
            "مجلس الإدارة ناقش التوسع في الأسواق الجديدة.",
            "نظام المراقبة سجل ارتفاعا في حركة البيانات.",
            # Greek (10)
            "Η Ελληνική Δημοκρατία ενέκρινε το νέο σχέδιο.",
            "Η Τράπεζα Ελλάδος δημοσίευσε την ετήσια έκθεση.",
            "Η Αθήνα και η Θεσσαλονίκη έχουν σήμερα ηλιοφάνεια.",
            "Το Υπουργείο Οικονομικών ανακοίνωσε τα νέα μέτρα.",
            "Η Ευρωπαϊκή Ένωση ενημέρωσε τον κανονισμό.",
            "Ο Δήμος Αθηναίων ολοκλήρωσε τα έργα υποδομής.",
            "Το Εθνικό Πανεπιστήμιο δημοσίευσε τη μελέτη.",
            "Η εταιρεία λογισμικού κυκλοφόρησε νέα έκδοση.",
            "Το σύστημα παρακολούθησης λειτουργεί κανονικά.",
            "Οι ειδήσεις της ημέρας μεταδόθηκαν ζωντανά.",
        ]
        for i in range(n):
            self.add(cat, pool[i % len(pool)])


def build(seed: int = 1, per_category: int = 60) -> list[dict]:
    g = HardGen(seed)
    g.cloud_saas_keys(per_category)
    g.connection_strings(per_category)
    g.http_and_cli(per_category)
    g.json_escaped_pem(per_category)
    g.azure_and_signed_urls(per_category)
    g.multiline_mixed_pii(per_category)
    g.tricky_phones(per_category)
    g.tricky_cards(per_category)
    g.tricky_emails_and_ips(per_category)
    g.non_english_names(per_category)
    g.cloud_infra_yaml(per_category)
    g.public_certs_and_keys(per_category)
    g.observability_traces(per_category)
    g.numeric_lookalikes(per_category)
    g.product_and_tech_names(per_category)
    g.company_legal_names(per_category)
    g.code_expressions(per_category)
    g.git_and_lockfiles(per_category)
    g.unicode_emails(per_category)
    g.unicode_spaced_cards(per_category)
    g.labeled_values(per_category)
    g.dotted_phones(per_category)
    g.decimals_and_calver(per_category)
    g.people_with_tech_names(per_category)
    g.unseen_tech_products(per_category)
    g.unseen_non_english_names(per_category)
    g.non_english_near_misses(per_category)
    return g.records


def evaluate(records: list[dict]) -> dict:
    preds = eval_run.predict_inconnu(records)
    by_cat: dict[str, dict] = defaultdict(
        lambda: {"rows": 0, "gold": 0, "full": 0, "leaks": 0, "fp": 0, "examples": []}
    )
    total_cost = 0
    nothing_cost = 0
    secret_leaks = 0
    pii_leaks = 0
    total_fp = 0
    total_neg = 0

    for row, spans in zip(records, preds, strict=True):
        cat = row["category"]
        st = by_cat[cat]
        st["rows"] += 1
        covered = set()
        for s, e, *_ in spans:
            covered.update(range(s, e))
        if cat.startswith("neg:"):
            total_neg += 1
            if spans:
                st["fp"] += 1
                total_fp += 1
                total_cost += FALSE_REDACTION_WEIGHT
                if len(st["examples"]) < 3:
                    st["examples"].append(
                        {
                            "key": row["key"],
                            "text": row["text"][:100],
                            "preds": spans[:3],
                        }
                    )
        for g in row["spans"]:
            kind = g["kind"] if g["type"] == "SECRET" else g["type"]
            w = PII_WEIGHTS.get(kind, SECRET_WEIGHT)
            nothing_cost += w
            st["gold"] += 1
            if covered.issuperset(range(g["start"], g["end"])):
                st["full"] += 1
            else:
                st["leaks"] += 1
                total_cost += w
                if kind in PII_WEIGHTS:
                    pii_leaks += 1
                else:
                    secret_leaks += 1
                if len(st["examples"]) < 3:
                    st["examples"].append(
                        {
                            "key": row["key"],
                            "kind": kind,
                            "gold": row["text"][g["start"] : g["end"]][:60],
                            "text": row["text"][:100],
                            "preds": spans[:3],
                        }
                    )

    score = 100.0 * (1.0 - total_cost / nothing_cost) if nothing_cost else 100.0
    return {
        "rows": len(records),
        "cost": total_cost,
        "nothing_cost": nothing_cost,
        "score": round(score, 3),
        "secret_leaks": secret_leaks,
        "pii_leaks": pii_leaks,
        "false_redactions": total_fp,
        "negatives": total_neg,
        "frr": round(total_fp / total_neg, 4) if total_neg else 0.0,
        "categories": dict(by_cat),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--per-category", type=int, default=60)
    parser.add_argument("--json", type=Path, help="Write detailed JSON report to path")
    args = parser.parse_args()

    records = build(seed=args.seed, per_category=args.per_category)
    report = evaluate(records)
    print(
        f"hard_cases (seed={args.seed}, rows={report['rows']}): "
        f"score={report['score']:.3f}, cost={report['cost']} / {report['nothing_cost']}, "
        f"leaks S/P={report['secret_leaks']}/{report['pii_leaks']}, "
        f"FRR={report['false_redactions']}/{report['negatives']} ({report['frr']:.4f})"
    )
    print("\nPositives (full-span coverage):")
    for cat, st in sorted(report["categories"].items()):
        if cat.startswith("pos:"):
            pct = 100.0 * st["full"] / st["gold"] if st["gold"] else 100.0
            print(
                f"  {cat:<32} {st['full']:3d}/{st['gold']:3d} ({pct:5.1f}%)  leaks={st['leaks']}"
            )
    print("\nNegatives (false-redaction rate):")
    for cat, st in sorted(report["categories"].items()):
        if cat.startswith("neg:"):
            pct = 100.0 * st["fp"] / st["rows"] if st["rows"] else 0.0
            print(f"  {cat:<32} {st['fp']:3d}/{st['rows']:3d} ({pct:5.1f}%)")
    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
