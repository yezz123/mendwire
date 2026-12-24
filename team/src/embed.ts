/** How many numbers stand for one text. A change needs a new name for the memory's files. */
export const dimensions = 512;

/**
 * Turns a text into numbers, so that texts with the same words are close to each
 * other. A language model would do that better, but would cost money, and would
 * send facts about the project to one more service.
 */
export function embed(text: string): number[] {
  const numbers = new Array<number>(dimensions).fill(0);
  const words = text
    .replace(/(\p{Ll})(\p{Lu})/gu, "$1 $2") // loadConfig
    .toLowerCase()
    .match(/[\p{L}\p{N}]+/gu);
  for (const word of words ?? []) numbers[Bun.hash.crc32(word) % dimensions]! += 1;
  const length = Math.hypot(...numbers) || 1;
  return numbers.map((number) => number / length);
}

/** The same in the form of a LangChain model, which mem0 can use. */
export const embedder = {
  embedQuery: async (text: string) => embed(text),
  embedDocuments: async (texts: string[]) => texts.map(embed),
};
