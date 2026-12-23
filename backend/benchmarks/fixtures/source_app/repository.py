def search(value):
    cursor.execute(f"SELECT * FROM items WHERE name={value}")
    return cursor.fetchall()
