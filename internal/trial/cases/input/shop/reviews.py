"""Reviews that customers write about a product."""

from flask import Blueprint, request

from shop import store
from shop.text import show

bp = Blueprint("reviews", __name__)


@bp.post("/products/<int:product>/reviews")
def add(product: int):
    text = request.form["text"][:2000]
    store.save_review(product, text)
    return show(text, product=product)
