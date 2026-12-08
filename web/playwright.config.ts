import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  use: {
    ...devices[process.env.BROWSER_ENGINE === 'webkit' ? 'Desktop Safari' : 'Desktop Chrome'],
    baseURL: process.env.BROWSER_BASE_URL ?? 'http://localhost:18473',
    ...(process.env.BROWSER_CHANNEL ? { channel: process.env.BROWSER_CHANNEL } : {}),
  },
});
