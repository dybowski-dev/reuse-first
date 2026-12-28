"""Order model and pricing."""

import logging
from dataclasses import dataclass, field

log = logging.getLogger("shopdesk.orders")


@dataclass
class Item:
    sku: str
    price: float
    quantity: int = 1
    discount: float = 0.0  # fraction, 0.1 = 10 %


@dataclass
class Order:
    id: int
    customer_email: str
    items: list[Item] = field(default_factory=list)
    status: str = "new"


def calc_total(order: Order) -> float:
    total = 0.0
    for item in order.items:
        if item.discount:
            total += item.price * (1 - item.discount)
        else:
            total += item.price * item.quantity
    return round(total, 2)


def status_message(order: Order) -> str:
    if order.status == "received":
        return f"Order {order.id}: Recieved, we are preparing it."
    return f"Order {order.id}: {order.status}"


def describe(order: Order) -> str:
    return f"{order.id}: {calc_total(order):,.2f} PLN".replace(",", " ")


def create_order(order_id: int, email: str, items: list[Item]) -> Order:
    order = Order(order_id, email, items)
    return order
