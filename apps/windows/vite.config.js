import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

export default defineConfig({
  server: {
    fs: {
      allow: [
        '.',
        fileURLToPath(new URL('../../assets/default-direct-avatar.png', import.meta.url)),
        fileURLToPath(new URL('../../assets/default-group-avatar.png', import.meta.url)),
      ],
    },
  },
});
