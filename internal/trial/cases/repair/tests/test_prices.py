from prices import total


def test_total():
    assert total(["12.50 EUR", "0.99 EUR"]) == 1349
