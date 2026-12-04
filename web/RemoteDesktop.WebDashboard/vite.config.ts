import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const backendTarget = process.env.VITE_DEV_PROXY_TARGET || 'http://localhost:5000';

export default defineConfig({
  plugins: [react()],
  server: {
    port: 3000,
    host: '127.0.0.1',
    proxy: {
      '/api': {
        target: backendTarget,
        changeOrigin: true
      },
      '/hubs': {
        target: backendTarget,
        ws: true,
        changeOrigin: true
      },
      '/invite': {
        target: backendTarget,
        changeOrigin: true
      },
      '/download': {
        target: backendTarget,
        changeOrigin: true
      },
      '/verify-email': {
        target: backendTarget,
        changeOrigin: true
      },
      '/verify-email-change': {
        target: backendTarget,
        changeOrigin: true
      },
      '/reset-password': {
        target: backendTarget,
        changeOrigin: true
      }
    }
  }
});
