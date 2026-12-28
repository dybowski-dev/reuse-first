import smtplib
import os
from email.message import EmailMessage
import logging

from shopdesk.orders import Order, status_message

log = logging.getLogger("shopdesk.notify")


def send_order_email(order: Order) -> None:
    msg = EmailMessage()
    msg["To"] = order.customer_email
    msg["From"] = os.environ.get("SHOPDESK_FROM", "orders@example.invalid")
    msg["Subject"] = f"Order {order.id}"
    msg.set_content(status_message(order))
    with smtplib.SMTP(os.environ.get("SHOPDESK_SMTP", "localhost")) as smtp:
        smtp.send_message(msg)
