import { createRenderer } from "marklight";

// Visitors write comments, so no HTML from them may reach the page.
const renderer = createRenderer({ allowHtml: false, linkify: true });

export const toHtml = (text) => renderer.render(text);
