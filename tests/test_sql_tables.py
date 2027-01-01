from inconnu import redact


def test_psql_empty_first_column_keeps_later_values_aligned():
    header = (
        " id | password | phone      | ssn\n----+----------+------------+-----------\n"
    )
    text = (
        header
        + "  1 | hunter2  | 4155552671 | 536221234\n"
        + "    | violet   | 4155552671 | 536221234\n"
        + "(2 rows)\n"
    )
    output, findings = redact(text)
    assert output == (
        header
        + "  1 | [SECRET:generic]  | [PHONE] | [SSN]\n"
        + "    | [SECRET:generic]   | [PHONE] | [SSN]\n"
        + "(2 rows)\n"
    )
    assert [text[f["start"] : f["end"]] for f in findings] == [
        "hunter2",
        "4155552671",
        "536221234",
        "violet",
        "4155552671",
        "536221234",
    ]
    assert redact(output) == (output, [])


def test_mysql_bottom_border_ends_column_context():
    border = "+----------+----------+\n"
    header = border + "| password | label    |\n" + border
    after = border + "| ordinary | prose    |\n"
    text = header + "| hunter2  | hunter2  |\n" + after
    assert redact(text)[0] == header + "| [SECRET:generic]  | hunter2  |\n" + after


def test_mismatched_sql_divider_does_not_activate_column_context():
    text = "id | password\n---+---+---\n 1 | hunter2\n"
    assert redact(text) == (text, [])


def test_aligned_sql_cells_can_contain_literal_pipes():
    psql = " note | password\n------+-----------\n a|b  | hun|ter2x\n"
    mysql = "| note | password  |\n+------+-----------+\n| a|b  | hun|ter2x |\n"
    for text in (psql, mysql):
        assert redact(text)[0] == text.replace("hun|ter2x", "[SECRET:generic]")


def test_unaligned_sql_rows_still_use_pipe_separators():
    text = " note | password\n------+----------\n 猫   | hunter2\n"
    assert redact(text)[0] == text.replace("hunter2", "[SECRET:generic]")
