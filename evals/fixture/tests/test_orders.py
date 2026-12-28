from shopdesk.orders import Item, Order, calc_total


def test_total_simple():
    assert calc_total(Order(1, "a@example.invalid", [Item("x", 10.0, 2)])) == 20.0
