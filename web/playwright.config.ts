import { defineConfig, devices } from "@playwright/test";

const port = Number(process.env.PLAYWRIGHT_PORT ?? 3100);
const baseURL = `http://127.0.0.1:${port}`;
const executablePath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
const operatorFixture = process.env.APEX_OPERATOR_BROWSER_TEST === "1";

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 2 : 0,
  reporter: "list",
  use: {
    baseURL,
    // The real login request contains a short-lived fixture password.
    trace: operatorFixture ? "off" : "retain-on-failure",
    ...(executablePath ? { launchOptions: { executablePath } } : {}),
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: {
    command: "npm run dev -- --hostname 127.0.0.1 --port " + port,
    url: baseURL,
    reuseExistingServer: !operatorFixture && !process.env.CI,
    timeout: 120_000,
    env: {
      NEXT_PUBLIC_MOCK: "0",
      NEXT_TELEMETRY_DISABLED: "1",
      ...(operatorFixture ? { AUTOPENTEST_API: "http://127.0.0.1:18789" } : {}),
    },
  },
});
