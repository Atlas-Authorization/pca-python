"""A JS legacy octal escape is the leading 0 plus at most two more octal digits (ECMAScript Annex B); any further digit is literal text."""
from atlas_pca.actions_import_jsre import compile_js, js_test


def _m(pat, s):
    return js_test(compile_js(pat), s)


def test_legacy_octal_is_the_leading_zero_plus_two_digits():
    for pat, s in {"^\\0123$": "\n3", "^\\0377$": "\x1f7", "^\\0777$": "?7", "^[\\0123]$": "3", "^\\012$": "\n", "^\\08$": "\x008", "^\\0$": "\x00"}.items():
        assert _m(pat, s), (pat, s)
    assert not _m("^\\0123$", "S")
    assert _m("^[\\0123]$", "\n") and not _m("^[\\0123]$", "S")
