"""Tests for non-Latin person names (Chinese, Japanese, Korean, Cyrillic, Arabic, Greek)."""

import gzip
import json
from collections import Counter, defaultdict
from pathlib import Path

import pytest

from inconnu import person, redact


@pytest.mark.parametrize(
    ("text", "key", "name"),
    [
        # Chinese: label, honorific, known-surname verb, bare name column
        ("姓名：裴志恒", None, "裴志恒"),
        ("联系人：晏书瑶，请回复。", None, "晏书瑶"),
        ("请通知岑明远先生。", None, "岑明远"),
        ("联系祁婉清女士确认。", None, "祁婉清"),
        ("张伟提交了修复补丁。", None, "张伟"),
        ("张伟已提交了修复补丁。", None, "张伟"),
        ("李刚提交了申请。", None, "李刚"),
        ("王明审核了今天的变更。", None, "王明"),
        ("张伟", "name", "张伟"),
        # Japanese: honorifics, 3-char surnames & 々, labels, known-surname verb, bare name column
        ("佐藤健太さんがデプロイを承認しました。", None, "佐藤健太"),
        ("佐々木健太さんに連絡してください。", None, "佐々木健太"),
        ("佐々木健太先生に連絡してください。", None, "佐々木健太"),
        ("長谷川健太さんに確認しました。", None, "長谷川健太"),
        ("西園寺健太さんに確認しました。", None, "西園寺健太"),
        ("西園寺健太先生に確認しました。", None, "西園寺健太"),
        ("小笠原健太さんに確認しました。", None, "小笠原健太"),
        ("東海林翔太殿宛てに郵送しました。", None, "東海林翔太"),
        ("野々村健太さんに確認しました。", None, "野々村健太"),
        ("会議で黒田美咲様に確認しました。", None, "黒田美咲"),
        ("黒田健一様に確認しました。", None, "黒田健一"),
        ("担当者：柴田誠が確認しました。", None, "柴田誠"),
        ("担当者：佐々木健太", None, "佐々木健太"),
        ("担当者：長谷川健太が確認しました。", None, "長谷川健太"),
        ("担当者：佐藤太郎先生に連絡してください。", None, "佐藤太郎"),
        ("横山太郎先生に相談しました。", None, "横山太郎"),
        ("高橋美咲がプルリクエストを承認しました。", None, "高橋美咲"),
        ("佐藤健太", "name", "佐藤健太"),
        # Korean: honorifics, labels (with/without space), known-surname verb, bare name column
        ("김민수가 이슈를 해결했습니다.", None, "김민수"),
        ("박서연이 변경사항을 검토했습니다.", None, "박서연"),
        ("변현우님이 코드를 확인했습니다.", None, "변현우"),
        ("도준서 씨가 배포를 승인했습니다.", None, "도준서"),
        ("이름: 엄지혜", None, "엄지혜"),
        ("이름:김민수", None, "김민수"),
        ("담당자: 공도윤", None, "공도윤"),
        ("김민수", "name", "김민수"),
        # Cyrillic: patronymics, titles, labels, TitleCase + verb, bare name column
        ("Иван Петров проверил изменения.", None, "Иван Петров"),
        ("Екатерина Фёдорова закрыла задачу.", None, "Екатерина Фёдорова"),
        (
            "Вчера Иван Сергеевич Петров проверил изменения.",
            None,
            "Иван Сергеевич Петров",
        ),
        ("Волков Сергей Николаевич утвердил план.", None, "Волков Сергей Николаевич"),
        ("г-н Максим Соколов прислал ответ.", None, "Максим Соколов"),
        ("д-р Татьяна Орлова провела проверку.", None, "Татьяна Орлова"),
        ("Имя: Сергей Морозов", None, "Сергей Морозов"),
        ("Иван Петров", "name", "Иван Петров"),
        # Arabic: titles, labels, known-given verb, bare name column
        ("أحمد المنصور راجع الطلب.", None, "أحمد المنصور"),
        ("في الاجتماع أحمد المنصور راجع الطلب.", None, "أحمد المنصور"),
        ("فاطمة عبد الله الحربي أرسلت التقرير.", None, "فاطمة عبد الله الحربي"),
        ("السيد بلال الدوسري راجع الطلب.", None, "بلال الدوسري"),
        ("الدكتور أنس العتيبي في الاجتماع.", None, "أنس العتيبي"),
        ("الاسم: مروان الشمري", None, "مروان الشمري"),
        ("المسؤول: روان عبد الرحمن", None, "روان عبد الرحمن"),
        ("أحمد المنصور", "name", "أحمد المنصور"),
        # Greek: titles, labels, TitleCase + verb, name columns
        ("κ. Νίκος Κωνσταντίνου έστειλε την απάντηση.", None, "Νίκος Κωνσταντίνου"),
        ("Δρ. Ελένη Γεωργίου επιβεβαίωσε το αίτημα.", None, "Ελένη Γεωργίου"),
        ("Όνομα: Κώστας Δημητρίου", None, "Κώστας Δημητρίου"),
        ("Ανδρέας Νικολάου ενέκρινε την αλλαγή.", None, "Ανδρέας Νικολάου"),
        ("Γιώργος Παπαδόπουλος", "name", "Γιώργος Παπαδόπουλος"),
        ("Γιώργος Παπαδόπουλος", "full_name", "Γιώργος Παπαδόπουλος"),
    ],
)
def test_non_english_names_are_redacted(text, key, name):
    out, findings = redact(text, key=key)
    assert out == text.replace(name, "[PERSON]", 1)
    assert [f["type"] for f in findings] == ["PERSON"]


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("我很高兴收到今天的更新通知。", None),
        ("这个方法解决了高并发延迟问题。", None),
        ("白色的外墙在阳光下很醒目。", None),
        ("古代王国关闭了北部贸易通道。", None),
        ("白名单更新了访问控制规则。", None),
        ("白皮书发布了最新报告。", None),
        ("任务已完成。", None),
        ("高速道路が本日午前に開通しました。", None),
        ("製品仕様を確認してください。", None),
        ("非常に長い未知六文字名さんに確認しました。", None),
        ("担当者：山田株式会社", None),
        ("担当者：運用チーム", None),
        ("担当者：未定", None),
        ("担当者：不明", None),
        ("山口県が予算案を承認しました。", None),
        ("福岡市が申請を確認しました。", None),
        ("서울시가 계획을 승인했습니다.", None),
        ("担当者様へのご案内をお送りします。", None),
        ("お客様各位、定期メンテナンスのお知らせ。", None),
        ("김치가 아주 맛있게 익었습니다.", None),
        ("이것은 내부 시스템 점검 메시지입니다.", None),
        ("정보가 자동으로 최신 상태로 업데이트되었습니다.", None),
        ("이용자가 비밀번호를 수정했습니다.", None),
        ("신청인이 서류를 제출했습니다.", None),
        ("담당자:없음", None),
        ("고객님, 문의해 주셔서 감사합니다.", None),
        ("Имя: файл не найден.", None),
        ("Правительство одобрило новый закон о связи.", None),
        ("Яндекс Облако представило новый сервис хранения.", None),
        ("Центральный Банк обновил ключевую ставку.", None),
        ("الاسم: غير متوفر", None),
        ("الاسم: لم يتم تحديده", None),
        ("المملكة العربية السعودية أعلنت الخطة السنوية.", None),
        ("شركة التقنية الحديثة أطلقت الإصدار الجديد.", None),
        ("Όνομα: μη διαθέσιμο", None),
        ("Η Ελληνική Δημοκρατία ενέκρινε το νέο σχέδιο.", None),
        ("Ο Δήμος Αθηναίων ολοκλήρωσε τα έργα υποδομής.", None),
        # Non-person values under generic "name" column stay visible
        ("株式会社", "name"),
        ("高速道路", "name"),
        ("山口市役所", "name"),
        ("大久保駅", "name"),
        ("山田株", "name"),
        ("山田商店", "name"),
        ("青山高校", "name"),
        ("上野公園", "name"),
        ("安全团队", "name"),
        ("方法", "name"),
        ("武汉", "name"),
        ("김치", "name"),
        ("정보", "name"),
        ("서울", "name"),
        ("مرحبا بالعالم", "name"),
    ],
)
def test_non_english_near_misses_stay_visible(text, key):
    assert redact(text, key=key) == (text, [])


def test_non_english_names_hard_cases_seeds_1_to_10():
    pytest.importorskip("faker")
    from evals import hard_cases

    base_leaks = {
        "pos:hard:azure-and-signed-urls": 0,
        "pos:hard:cloud-saas-keys": 71,
        "pos:hard:connection-strings": 0,
        "pos:hard:dotted-phones": 0,
        "pos:hard:http-and-cli": 0,
        "pos:hard:json-escaped-pem": 0,
        "pos:hard:labeled-values": 0,
        "pos:hard:multiline-mixed-pii": 0,
        "pos:hard:people-with-tech-names": 0,
        "pos:hard:tricky-cards": 0,
        "pos:hard:tricky-emails-and-ips": 0,
        "pos:hard:tricky-phones": 0,
        "pos:hard:unicode-emails": 0,
        "pos:hard:unicode-spaced-cards": 0,
    }
    base_fp = {
        "neg:hard:cloud-infra-yaml": 0,
        "neg:hard:code-expressions": 0,
        "neg:hard:company-legal-names": 0,
        "neg:hard:decimals-and-calver": 0,
        "neg:hard:git-and-lockfiles": 110,
        "neg:hard:numeric-lookalikes": 0,
        "neg:hard:observability-traces": 0,
        "neg:hard:product-and-tech-names": 0,
        "neg:hard:public-certs-and-keys": 260,
        "neg:hard:unseen-tech-products": 90,
    }

    frozen_texts: set[str] = set()
    with gzip.open(Path("evals/frozen/v1.jsonl.gz"), "rt") as f:
        for line in f:
            if line.strip():
                frozen_texts.add(json.loads(line)["text"])

    agg: dict[str, Counter[str]] = defaultdict(Counter)
    unseen_pos: set[tuple[str, str]] = set()
    unseen_neg: set[str] = set()
    other_texts: set[str] = set()
    for seed in range(1, 11):
        records = hard_cases.build(seed=seed, per_category=60)
        for row in records:
            cat = row["category"]
            if cat == "pos:hard:unseen-non-english-names":
                sp = row["spans"][0]
                unseen_pos.add((row["text"], row["text"][sp["start"] : sp["end"]]))
            elif cat == "neg:hard:non-english-near-misses":
                unseen_neg.add(row["text"])
            else:
                other_texts.add(row["text"])
        report = hard_cases.evaluate(records)
        for cat, st in report["categories"].items():
            agg[cat]["leaks"] += st["leaks"]
            agg[cat]["fp"] += st["fp"]
            agg[cat]["gold"] += st["gold"]
            agg[cat]["rows"] += st["rows"]

    assert len(unseen_pos) >= 50
    assert len(unseen_neg) >= 50
    for txt, gold in unseen_pos:
        assert txt not in other_texts and txt not in frozen_texts
        assert gold not in other_texts and gold not in frozen_texts
        # No surname or Arabic given-name token in unseen positives comes from added name lists.
        assert gold[0] not in person._ZH_SURNAMES
        assert gold[:2] not in person._ZH_COMPOUND_SURNAMES
        assert gold[:2] not in person._JA_SURNAMES
        assert gold[:3] not in person._JA_SURNAMES
        assert gold[0] not in person._KO_SURNAMES
        assert gold[:2] not in person._KO_COMPOUND_SURNAMES
        assert gold.split()[0] not in person._AR_GIVEN_NAMES
    for txt in unseen_neg:
        assert txt not in other_texts and txt not in frozen_texts

    # Improvement 4 cuts pos:hard:non-english-names by >= 60% from 300 leaks (<= 120).
    assert agg["pos:hard:non-english-names"]["leaks"] <= 120
    assert agg["pos:hard:unseen-non-english-names"]["gold"] == 600
    assert agg["pos:hard:unseen-non-english-names"]["leaks"] <= 100
    assert agg["neg:hard:non-english-near-misses"]["rows"] == 600
    assert agg["neg:hard:non-english-near-misses"]["fp"] == 0
    for cat, limit in base_leaks.items():
        assert agg[cat]["leaks"] <= limit, cat
    for cat, limit in base_fp.items():
        assert agg[cat]["fp"] <= limit, cat


@pytest.mark.parametrize(
    "text",
    [
        "尊敬的女士们、先生们：",
        "周五发布更新。",
        "周五会发布更新。",
        "周三晚部署完成。",
        "周日已更新。",
        "任务刚提交，请稍候。",
        "連絡先：東京営業所",
        "担当者：営業第一課",
        "ご本人様宛にお送りします。",
        "담당자:해당 없음",
    ],
)
def test_greetings_offices_and_roles_stay_visible(text):
    assert redact(text) == (text, [])


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("尊敬的王丽女士：", "尊敬的[PERSON]女士："),
        ("李刚提交了申请。", "[PERSON]提交了申请。"),
        ("周一鸣提交了代码。", "[PERSON]提交了代码。"),
        ("阿部様へのご案内。", "[PERSON]様へのご案内。"),
        (
            "担当者：田中 太郎先生に確認しました。",
            "担当者：[PERSON]先生に確認しました。",
        ),
        ("担当者：田中 さくら", "担当者：[PERSON]"),
    ],
)
def test_names_beside_honorifics_are_exact(text, expected):
    assert redact(text)[0] == expected


@pytest.mark.parametrize(
    "name", ["Khalid AlMansoori", "Eilidh MacLeòid", "Noura ElSayed"]
)
def test_mixed_case_surnames_are_redacted_in_a_name_column(name):
    assert redact(name, key="name")[0] == "[PERSON]"
