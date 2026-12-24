import type { NextConfig } from "next";

const config: NextConfig = {
  // Only files come out, which `mendwire dashboard` serves.
  output: "export",
  trailingSlash: true,
  // `bun run check` looks at the types.
  typescript: { ignoreBuildErrors: true },
  devIndicators: false,
};

export default config;
