from moneybag import parse_amount


def total(lines: list[str]) -> int:
    """Adds up amounts such as "12.50 EUR", in cents."""
    return sum(parse_amount(line).cents for line in lines)
