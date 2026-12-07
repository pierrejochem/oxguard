// @ts-check
const { defineConfig, devices } = require('@playwright/test');

const PORT = process.env.E2E_PORT || '8711';
const DIR = process.env.E2E_DIR || '/tmp/oxguard-e2e';
const TOKEN = process.env.OXGUARD_TOKEN || 'e2e-token-0123456789abcdef0123456789abcdef';

// Shared with the spec files.
process.env.E2E_PORT = PORT;
process.env.E2E_DIR = DIR;
process.env.OXGUARD_TOKEN = TOKEN;

module.exports = defineConfig({
  testDir: './tests',
  // The tests share one daemon and one jail, so they run in order.
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  timeout: 60_000,
  expect: { timeout: 15_000 },
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'], launchOptions: { executablePath: process.env.E2E_CHROME || undefined } } }],
  webServer: {
    command: './start-daemon.sh',
    url: `http://127.0.0.1:${PORT}/`,
    reuseExistingServer: false,
    timeout: 30_000,
    stdout: 'pipe',
    stderr: 'pipe',
  },
});
