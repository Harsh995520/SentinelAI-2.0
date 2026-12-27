/** @type {import('tailwindcss').Config} */
export default {
  darkMode: ["class"],
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        soc: {
          bg: "#070b14",
          surface: "#0c1220",
          card: "#11192c",
          cardHover: "#162038",
          border: "#1e2a44",
          borderBright: "#2a3b5e",
          accent: "#10b981",
          accentDim: "#059669",
          cyan: "#38bdf8",
          blue: "#3b82f6",
          text: "#e2e8f0",
          muted: "#94a3b8",
          subtle: "#64748b",
        },
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "-apple-system", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      animation: {
        "pulse-slow": "pulse 3s cubic-bezier(0.4, 0, 0.6, 1) infinite",
      },
    },
  },
  plugins: [],
};
