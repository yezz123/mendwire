import { Router } from "express";
import { toHtml } from "./markdown.js";

export const comments = Router();

comments.post("/preview", (req, res) => {
  res.send(toHtml(String(req.body.text ?? "")));
});
