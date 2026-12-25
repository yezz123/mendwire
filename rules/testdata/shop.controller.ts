import { Body, Controller, Get, Param, Post, Query } from "@nestjs/common";

@Controller("products")
export class ProductsController {
  constructor(private readonly db: Database) {}

  @Get()
  find(@Query("name") name: string) {
    // ruleid: javascript-sql-injection
    return this.db.query(`SELECT * FROM products WHERE name = '${name}'`);
  }

  @Post()
  async add(@Body() product: Product) {
    // ok: javascript-sql-injection
    return this.db.query("INSERT INTO products (name) VALUES ($1)", [product.name]);
  }
}
