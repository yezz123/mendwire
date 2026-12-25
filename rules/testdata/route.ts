import { NextResponse } from "next/server";

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  // ruleid: javascript-sql-injection
  const rows = await db.query(`SELECT * FROM products WHERE name = '${searchParams.get("name")}'`);
  // ok: javascript-open-redirect
  if (rows.length === 0) return NextResponse.redirect(new URL("/login", request.url));
  // ruleid: javascript-open-redirect
  return NextResponse.redirect(searchParams.get("next"));
}

export function connect() {
  const schema = new URL(process.env.DATABASE_URL).searchParams.get("schema");
  // ok: javascript-sql-injection
  return db.query(`SET search_path TO "${schema}"`);
}
