"""An aiohttp app whose views hand request data to a data layer in other modules."""
from aiohttp import web

from shop.dao.orders import Order
from shop.services import reports

routes = web.RouteTableDef()


@routes.post("/orders")
async def create_order(request):
    data = await request.post()
    async with request.app["db"].acquire() as conn:
        await Order.create(conn, data["customer"], int(data["quantity"]))
    return web.Response(text="ok")


@routes.get("/reports")
async def report(request):
    return web.Response(text=reports.export(request.query["format"]))


@routes.get("/orders/{order_id}")
async def show(request):
    async with request.app["db"].acquire() as conn:
        return web.json_response(await Order.get(conn, request.match_info["order_id"]))
