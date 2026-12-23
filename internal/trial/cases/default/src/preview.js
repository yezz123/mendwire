import { Router } from "express";
import { createClient } from "fetchwise";

const client = createClient({
  timeout: 5000,
  headers: { authorization: `Bearer ${process.env.PREVIEW_KEY}` },
});

export const preview = Router();

// Shows the title of a page that a visitor links to.
preview.get("/preview", async (req, res) => {
  const page = await client.get(String(req.query.url));
  res.json({ title: /<title>(.*?)<\/title>/.exec(page.body)?.[1] ?? "" });
});
