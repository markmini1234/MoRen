import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  timeout: 30_000,
  use: {
    baseURL: "http://127.0.0.1:8011",
    channel: "chrome",
    headless: true,
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
  webServer: {
    command:
      "bash -c 'cd ../backend && AIPENTEST_DATA_DIR=$(mktemp -d /tmp/aipentest-e2e.XXXXXX) AIPENTEST_PORT=8011 exec .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8011'",
    url: "http://127.0.0.1:8011/api/health",
    reuseExistingServer: false,
    timeout: 30_000,
  },
});
