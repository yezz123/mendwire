def by_name(db, name):
    # The input comes from another file, shop.py.
    # ruleid: python-sql-injection
    return db.execute("SELECT * FROM products WHERE name = '" + name + "'")
