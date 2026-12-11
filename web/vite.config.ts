import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

function preserveGitkeep(): Plugin {
  return {
    name: 'preserve-gitkeep',
    closeBundle() {
      const distDir = fileURLToPath(new URL('./dist', import.meta.url));
      mkdirSync(distDir, { recursive: true });
      writeFileSync(resolve(distDir, '.gitkeep'), '');
    },
  };
}

export default defineConfig({
  plugins: [svelte(), preserveGitkeep()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
});
