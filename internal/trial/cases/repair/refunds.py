import moneybag


def refund(line: str, percent: int) -> int:
    return moneybag.parse_amount(line).cents * percent // 100
