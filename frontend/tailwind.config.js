import colors from 'tailwindcss/colors.js';

const rgb = hex => hex.slice(1).match(/../g).map(value => parseInt(value, 16)).join(' ');
const token = (name, fallback) => `rgb(var(--ag-${name}, ${rgb(fallback)}) / <alpha-value>)`;
const scales = Object.fromEntries(
  ['gray', 'slate', 'zinc', 'neutral', 'stone', 'red', 'amber', 'yellow', 'green', 'emerald', 'cyan', 'sky', 'blue', 'indigo', 'violet', 'purple', 'pink', 'orange', 'teal', 'rose', 'lime', 'fuchsia']
    .map(name => [name, Object.fromEntries(Object.entries(colors[name]).map(
      ([shade, hex]) => [shade, token(`${name}-${shade}`, hex)],
    ))]),
);

/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        ...scales,
        mitre: {
          red: token('mitre-red', '#c41230'),
          dark: token('mitre-dark', '#1a1a2e'),
          navy: token('mitre-navy', '#16213e'),
          blue: token('mitre-blue', '#0f3460'),
          accent: token('mitre-accent', '#e94560'),
        },
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
    },
  },
  plugins: [],
};
