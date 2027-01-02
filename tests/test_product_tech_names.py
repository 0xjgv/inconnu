"""Tests for keeping product and tech names visible while catching people with tech-word names."""

import time

import pytest

from inconnu import redact


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("Spring Boot", None),
        ("Spring Boot", "name"),
        ("Deploy Spring Boot to production cluster.", None),
        ("Google Cloud", None),
        ("Google Cloud", "name"),
        ("Deploy Google Cloud to production cluster.", None),
        ("Visual Studio", "name"),
        ("Apache Kafka", "name"),
        ("Ruby Rails", "name"),
        ("Postgres Primary", "name"),
        ("Stripe Checkout", "name"),
        ("Docker Compose", "name"),
        ("Jasper Reports", None),
        ("Jasper Reports", "name"),
        ("Logan Server", None),
        ("Logan Server", "name"),
        ("Jade Templates", None),
        ("Jade Templates", "name"),
        ("Oracle Cloud", None),
        ("Terraform Cloud", None),
        ("Vercel Edge", None),
        ("Neon Branch", None),
        ("Maria Primary", None),
        ("Travis Build", None),
        ("Spring Batch", None),
        ("Spring Data", None),
        ("JetBrains PyCharm", "name"),
        ("TimescaleDB Hypertable", "name"),
        ("Using Victor Engines in prod.", None),
        ("Using Elena Templates here.", None),
        ("Rachel Service", None),
        ("Rachel Service", "name"),
    ],
)
def test_product_and_tech_names_stay_visible(text, key):
    assert redact(text, key=key) == (text, [])


@pytest.mark.parametrize(
    "name",
    [
        "April Spring",
        "Grant Cloud",
        "Spring Johnson",
        "Mary Boot",
        "Tom Cloud",
        "Ruby Jenkins",
        "Grace Cloud",
        "Jade Thirlwall",
        "Jordan Peele",
        "Cassandra Clare",
    ],
)
@pytest.mark.parametrize(
    ("template", "key"),
    [
        ("{}", None),
        ("Ask {} about it.", None),
        ("Deploy {} to production.", None),
        ("{}", "name"),
    ],
)
def test_real_people_stay_redacted_across_contexts(name, template, key):
    text = template.format(name)
    out, findings = redact(text, key=key)
    if template.startswith("Deploy "):
        # Three capitalized words read as one name, so the verb can go with it.
        assert out in ("Deploy [PERSON] to production.", "[PERSON] to production.")
    else:
        assert out == template.format("[PERSON]")
    assert [f["type"] for f in findings] == ["PERSON"]


@pytest.mark.parametrize(
    ("text", "key", "expected"),
    [
        ("Spring Chen", None, "[PERSON]"),
        ("Spring Chen", "name", "[PERSON]"),
        ("David Spring", None, "[PERSON]"),
        ("Alice Cloud", None, "[PERSON]"),
        ("Ruby Martinez", None, "[PERSON]"),
        ("Ruby Lindqvist", "name", "[PERSON]"),
        ("Thomas Ruby", None, "[PERSON]"),
        ("Hannah Swift", None, "[PERSON]"),
        ("Peter Rust", None, "[PERSON]"),
        ("Sarah Branch", None, "[PERSON]"),
        ("David Edge", None, "[PERSON]"),
        ("Claire Beam", None, "[PERSON]"),
        ("Sarah Boot", None, "[PERSON]"),
        ("Martin Kafka", None, "[PERSON]"),
        ("John Docker", None, "[PERSON]"),
        ("Priya Docker", "name", "[PERSON]"),
        ("Elena Spark", None, "[PERSON]"),
        ("Assigned to Spring Nkrumah.", None, "Assigned to [PERSON]."),
        ("Aayush Choudhary", "name", "[PERSON]"),
        ("Jay Koning", "name", "[PERSON]"),
        ("Mark van Ghoerle", "name", "[PERSON]"),
        ("Elif van Noordeloos", "name", "[PERSON]"),
        ("JoAnn Smith", "name", "[PERSON]"),
        ("MaryAnn Jones", "name", "[PERSON]"),
        ("Robert VanDyke", "name", "[PERSON]"),
        ("Ella FitzGerald", "name", "[PERSON]"),
        ("Pierre DuBois", "name", "[PERSON]"),
        ("RuthAnn Miller", "name", "[PERSON]"),
        ("Anna VonTrapp", "name", "[PERSON]"),
        ("Will Branch", "name", "[PERSON]"),
        ("Will Branch", None, "[PERSON]"),
        ("Mark Cloud", "name", "[PERSON]"),
        ("Mark Cloud", None, "[PERSON]"),
        ("Page Branch", "name", "[PERSON]"),
        ("Page Branch", None, "[PERSON]"),
        ("John Smith2", "name", "[PERSON]"),
        ("JoAnn Okafor", "name", "[PERSON]"),
        ("JoAnn", "name", "[PERSON]"),
        ("Saoirse VanHouten", "name", "[PERSON]"),
        ("JeanPaul Okafor", "name", "[PERSON]"),
        ("JoAnn, Okafor", "name", "[PERSON]"),
        ("Marie StClair", "name", "[PERSON]"),
        ("Sean OConnor", "name", "[PERSON]"),
        ("Spring", "name", "[PERSON]"),
        ("Jordan Crew confirmed the booking.", None, "[PERSON] confirmed the booking."),
        ("Jordan Crew", None, "[PERSON]"),
        ("Jordan Crew", "name", "[PERSON]"),
        ("John Smith Settings", "name", "[PERSON] Settings"),
        ("Rachel Service reviewed the code.", None, "[PERSON] reviewed the code."),
        ("Saoirse Cloud approved the release.", None, "[PERSON] approved the release."),
        ("Spring Fields signed the request.", None, "[PERSON] signed the request."),
        ("Spring Fields", None, "[PERSON]"),
        ("Spring Fields", "name", "[PERSON]"),
        ("Assigned to Rachel Service.", None, "Assigned to [PERSON]."),
    ],
)
def test_people_with_product_or_tech_words_are_still_redacted(text, key, expected):
    out, findings = redact(text, key=key)
    assert out == expected
    assert [f["type"] for f in findings] == ["PERSON"]


def test_long_digit_name_column_stays_linear():
    cell = "1 " * 8000 + "John"  # 16 KB
    started = time.perf_counter()
    out, findings = redact(cell, key="name")
    elapsed = time.perf_counter() - started
    assert out == cell
    assert findings == []
    assert elapsed < 0.5, f"{elapsed:.3f}s"


@pytest.mark.parametrize("key", [None, "name"])
@pytest.mark.parametrize(
    "text",
    [
        "John Smith Server",
        "Jordan Scott Pipeline",
        "David Okafor Server",
        "Mary O'Connor Reports",
        "Spring Chen Server",
    ],
)
def test_full_name_before_a_computing_noun_is_redacted(text, key):
    assert redact(text, key=key)[0] == "[PERSON]"


@pytest.mark.parametrize("key", [None, "name"])
@pytest.mark.parametrize("text", ["Spring Cloud Gateway", "Travis Build Server"])
def test_product_before_a_computing_noun_stays_visible(text, key):
    assert redact(text, key=key) == (text, [])


@pytest.mark.parametrize(
    "name",
    [
        "Smith,John",
        "John.Smith",
        "SMITH,John",
        "Nwosu,Chinedu Obinna",
        "Kwame K.Mensah",
        "NWOSU,Chinedu Obinna",
        "Kwame Mensah, PhD",
        "Chinedu Okafor MSc",
        "Kwame Mensah MEd",
        "K.Mensah MEd",
        "AbdulRehman Qureshi",
        "Fatou NDiaye",
        "Kwame DSouza",
        "Saoirse McLOUGHLIN",
        "Lars VanDENBERG",
        "Khalid AlMANSOORI",
        "Kwame Mensah-BOATENG",
        "Dr. JiHoon Yeo",
        "AbdulRehman Qureshi PhD",
        "Kwame Mensah BSc(Hons)",
        "Иванов,Иван Иванович",
        "John.SMITH",
        "Lee,JoAnn",
        "Lee,David Server",
        "LEE,David Server",
    ],
)
def test_unspaced_names_are_redacted_in_a_name_column(name):
    assert redact(name, key="name")[0] == "[PERSON]"
