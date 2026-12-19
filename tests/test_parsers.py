"""Tests for output parsers."""

import json

import pytest

from wintools_mcp.parsers.csv_parser import parse_csv, parse_csv_file
from wintools_mcp.parsers.json_parser import parse_json, parse_jsonl
from wintools_mcp.parsers.text_parser import parse_text


class TestCsvParser:
    def test_parse_csv(self):
        text = "name,value\nfoo,1\nbar,2\n"
        result = parse_csv(text)
        assert result["total_rows"] == 2
        assert result["columns"] == ["name", "value"]
        assert result["rows"][0]["name"] == "foo"
        assert result["truncated"] is False

    def test_parse_csv_empty(self):
        result = parse_csv("")
        assert result["rows"] == []
        assert result["total_rows"] == 0

    def test_parse_csv_truncation(self):
        rows = "name,value\n" + "\n".join(f"row{i},{i}" for i in range(2000))
        result = parse_csv(rows, max_rows=100)
        assert len(result["rows"]) == 100
        assert result["truncated"] is True

    def test_parse_csv_file(self, tmp_path):
        csv_file = tmp_path / "test.csv"
        csv_file.write_text("col1,col2\na,1\nb,2\n", encoding="utf-8")
        result = parse_csv_file(str(csv_file))
        assert result["total_rows"] == 2


class TestJsonParser:
    def test_parse_json_object(self):
        result = parse_json('{"key": "value"}')
        assert result["data"] == {"key": "value"}
        assert result["total_entries"] == 1

    def test_parse_json_array(self):
        result = parse_json('[{"a": 1}, {"a": 2}]')
        assert result["total_entries"] == 2
        assert len(result["data"]) == 2

    def test_parse_json_empty(self):
        result = parse_json("")
        assert result["data"] is None

    def test_parse_jsonl(self):
        text = '{"a": 1}\n{"a": 2}\n{"a": 3}\n'
        result = parse_jsonl(text)
        assert result["total_entries"] == 3
        assert len(result["data"]) == 3

    def test_parse_jsonl_truncation(self):
        lines = "\n".join(json.dumps({"i": i}) for i in range(2000))
        result = parse_jsonl(lines, max_entries=100)
        assert len(result["data"]) == 100
        assert result["truncated"] is True


class TestTextParser:
    def test_parse_text(self):
        result = parse_text("line1\nline2\nline3\n")
        assert result["total_lines"] == 4  # includes trailing empty
        assert len(result["lines"]) == 4
        assert result["truncated"] is False

    def test_parse_text_truncation(self):
        text = "\n".join(f"line{i}" for i in range(1000))
        result = parse_text(text, max_lines=50)
        assert len(result["lines"]) == 50
        assert result["truncated"] is True

    def test_parse_text_total_lines_count(self):
        text = "\n".join(f"line{i}" for i in range(100))
        result = parse_text(text, max_lines=5)
        assert result["preview_lines"] == 5
        assert result["total_lines"] == 100


# ---------------------------------------------------------------------------
# A first record over the byte budget on its own
# ---------------------------------------------------------------------------


class TestFirstRecordOverBudget:
    """It is cut to the budget, and the result says so; with no budget, or one
    it fits, it is given whole."""

    _LONG = "x" * 1_000_000

    @pytest.mark.parametrize(
        "parse, text, key, total",
        [
            (parse_text, _LONG + "\nb\nc", "lines", "total_lines"),
            (parse_text, _LONG, "lines", "total_lines"),
            (parse_text, "\x00" * 1_000_000 + "\nb", "lines", "total_lines"),
            (
                parse_jsonl,
                json.dumps({"a": _LONG}) + '\n{"a": 1}',
                "data",
                "total_entries",
            ),
            (parse_jsonl, _LONG + "\nb", "data", "total_entries"),
            (parse_json, json.dumps([{"a": _LONG}, 1]), "data", "total_entries"),
            (parse_json, json.dumps([_LONG]), "data", "total_entries"),
            (parse_csv, f"a,b\n1,{_LONG[:100_000]}\n2,3\n", "rows", "total_rows"),
            (parse_csv, ",".join(["col"] * 50_000) + "\n1,2\n", "rows", "total_rows"),
        ],
    )
    def test_cut_to_the_budget_and_said(self, parse, text, key, total):
        result = parse(text, byte_budget=1000)
        (record,) = result[key]
        given = record if isinstance(record, str) else record["_raw"]
        assert given and len(given.encode()) == result["preview_bytes"] == 1000
        assert result["truncated"] is True
        assert "first 1000 bytes" in result["cut_note"]
        assert result[total] >= 1
        # nothing else in the result carries the rest
        assert len(json.dumps(result)) < 7000  # a NUL is six characters in JSON

    def test_json_object_cut_to_the_budget_and_said(self):
        """One object has no second entry to stop at."""
        result = parse_json(json.dumps({"a": self._LONG}), byte_budget=1000)
        assert result["data"]["_raw"].startswith('{"a": "xxx')
        assert len(result["data"]["_raw"]) == result["preview_bytes"] == 1000
        assert result["truncated"] is True
        assert "the JSON value" in result["cut_note"]

    def test_csv_row_keeps_the_column_names(self):
        result = parse_csv("a,b\n\n1," + "x" * 5000 + "\n", byte_budget=1000)
        assert result["columns"] == ["a", "b"]
        assert result["rows"][0]["_raw"].startswith("1,xxx")

    def test_csv_quoted_row_over_several_lines(self):
        """The row's text runs to its own end, not to its first line's."""
        text = 'a,b\n1,"' + "x\n" * 2000 + '"\n2,3\n'
        result = parse_csv(text, byte_budget=1000)
        assert result["rows"] == [{"_raw": text[4:1004]}]

    def test_never_cut_inside_a_character(self):
        result = parse_text("a" + "é" * 1000, byte_budget=100)
        assert result["lines"] == ["a" + "é" * 49]
        assert result["preview_bytes"] == 99

    @pytest.mark.parametrize("budget", [0, 100])
    def test_a_first_record_that_fits_is_whole(self, budget):
        """At the budget's size exactly, or with no budget."""
        line = "x" * 100
        result = parse_text(line + "\nb", byte_budget=budget)
        assert result["lines"][0] == line
        assert "cut_note" not in result
        obj = {"a": "x" * 91}  # 100 bytes as JSON
        for text, parse in (
            (json.dumps(obj), parse_json),
            (json.dumps(obj), parse_jsonl),
        ):
            result = parse(text, byte_budget=budget)
            assert result["data"] in (obj, [obj])
            assert result["truncated"] is False
            assert "cut_note" not in result
        result = parse_csv("a,b\n1," + "x" * 90 + "\n", byte_budget=budget)
        assert result["rows"] == [{"a": "1", "b": "x" * 90}]
        assert "cut_note" not in result

    def test_a_later_long_line_is_left_out_not_cut(self):
        result = parse_text("a\n" + self._LONG, byte_budget=1000)
        assert result["lines"] == ["a"]
        assert "cut_note" not in result
