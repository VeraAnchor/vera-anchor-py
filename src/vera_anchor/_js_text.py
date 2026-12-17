# vera_anchor/_js_text.py
# Purpose:
#   ECMAScript String.prototype.trim parity. str.strip() with no argument uses
#   str.isspace, which also strips U+001C-U+001F and U+0085 and keeps U+FEFF; JS trim()
#   is the reverse on those. Use value.strip(JS_WHITESPACE) wherever the JS SDK calls trim().
# Contents:
#   JS_WHITESPACE = ECMAScript WhiteSpace (TAB, VT, FF, SP, NBSP, ZWNBSP, Zs) + LineTerminator.

from __future__ import annotations

JS_WHITESPACE = (
    "\t\n\v\f\r \u00a0\u1680"
    "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a"
    "\u2028\u2029\u202f\u205f\u3000\ufeff"
)

__all__ = ("JS_WHITESPACE",)
