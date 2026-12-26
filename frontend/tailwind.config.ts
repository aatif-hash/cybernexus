import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        cx: {
          bg: "#070B14",
          panel: "#101B2D",
          card: "#142C45",
          cyan: "#00C8F0",
          blue: "#287BFF",
          success: "#17D6A0",
          warning: "#F5B942",
          danger: "#FF426D",
          pqc: "#A77BFF",
        },
      },
    },
  },
  plugins: [],
};

export default config;
