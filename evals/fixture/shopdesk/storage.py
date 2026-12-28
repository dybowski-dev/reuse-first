import sqlite3

from shopdesk.orders import Item, Order

DEFAULT_PAGE_SIZE = 20


class OrderStore:
    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, email TEXT, status TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS items (order_id INTEGER, sku TEXT, price REAL, qty INTEGER, discount REAL)")

    def save(self, order: Order) -> None:
        self.db.execute("INSERT OR REPLACE INTO orders VALUES (?, ?, ?)", (order.id, order.customer_email, order.status))
        self.db.execute("DELETE FROM items WHERE order_id = ?", (order.id,))
        for i in order.items:
            self.db.execute("INSERT INTO items VALUES (?, ?, ?, ?, ?)", (order.id, i.sku, i.price, i.quantity, i.discount))
        self.db.commit()

    def get(self, order_id: int) -> Order | None:
        row = self.db.execute("SELECT id, email, status FROM orders WHERE id = ?", (order_id,)).fetchone()
        if not row:
            return None
        items = [Item(*r) for r in self.db.execute("SELECT sku, price, qty, discount FROM items WHERE order_id = ?", (order_id,))]
        return Order(row[0], row[1], items, row[2])

    def list(self, page=0, page_size=DEFAULT_PAGE_SIZE) -> list[Order]:
        ids = self.db.execute("SELECT id FROM orders ORDER BY id LIMIT ? OFFSET ?", (page_size, page * page_size))
        return [self.get(r[0]) for r in ids.fetchall()]
