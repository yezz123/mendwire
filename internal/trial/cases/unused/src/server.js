import express from "express";
import { title } from "./report.js";

const app = express();
app.use(express.json());

app.get("/report", (req, res) => {
  res.send(`<h1>${title()}</h1>`);
});

app.listen(process.env.PORT ?? 3000);
