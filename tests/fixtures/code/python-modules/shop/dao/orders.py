"""The data layer: one query built by formatting, one with placeholders."""


class Order:
    @staticmethod
    async def create(conn, customer, quantity):
        query = "INSERT INTO orders (customer, quantity) VALUES ('%(customer)s', %(quantity)d)" % {
            "customer": customer, "quantity": quantity}
        async with conn.cursor() as cur:
            await cur.execute(query)  # expect: AA112/high

    @staticmethod
    async def get(conn, order_id):
        async with conn.cursor() as cur:
            await cur.execute("SELECT * FROM orders WHERE id = %s", (order_id,))
            return await cur.fetchone()
