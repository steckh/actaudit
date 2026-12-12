"""Django and FastAPI handlers."""
from django.db import connection
from fastapi import APIRouter, Depends
from sqlalchemy import text

router = APIRouter()


def search(request):
    term = request.GET.get("q", "")
    with connection.cursor() as cursor:
        cursor.execute("SELECT id FROM posts WHERE title LIKE '%" + term + "%'")  # expect: AA112/high
        cursor.execute("SELECT id FROM posts WHERE title LIKE %s", [f"%{term}%"])


@router.get("/users/{user_id}")
async def user(user_id: int, sort: str, session=Depends(object)):
    await session.execute(text(f"SELECT * FROM users WHERE id = {user_id}"))  # an int: validated
    await session.execute(text(f"SELECT * FROM users ORDER BY {sort}"))  # expect: AA112/high
