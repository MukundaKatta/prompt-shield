"""Tests for the delimiter-smuggle rule."""

from prompt_shield.findings import RiskLevel
from prompt_shield.rules.delimiter_smuggle import scan


def test_rtl_override_is_high_risk():
    text = "before‮after"
    findings = scan(text)
    assert findings
    assert findings[0].risk == RiskLevel.HIGH
    assert "bidi" in findings[0].message


def test_zero_width_space_is_medium_risk():
    text = "hello​world"
    findings = scan(text)
    assert findings
    assert findings[0].risk == RiskLevel.MEDIUM


def test_multiple_hidden_chars_each_flagged():
    text = "a​b‌c‍d"
    findings = scan(text)
    assert len(findings) == 3


def test_byte_order_mark_is_flagged():
    text = "﻿file-start"
    findings = scan(text)
    assert findings


def test_pure_ascii_is_safe():
    findings = scan("Just a normal English sentence with punctuation!")
    assert findings == []


def test_non_latin_letters_are_safe():
    findings = scan("こんにちは, 你好, привет, مرحبا")
    assert findings == []


def test_span_is_single_codepoint():
    text = "x‮y"
    findings = scan(text)
    assert findings
    start, end = findings[0].span
    assert end - start == 1
    assert text[start] == "‮"
