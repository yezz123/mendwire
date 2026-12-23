"""Helpers for texts on pages."""

import pagetext


def show(text: str, **values: object) -> str:
    return pagetext.render_inline(text, values)


def footer() -> str:
    return pagetext.render_file("footer.html", {})
