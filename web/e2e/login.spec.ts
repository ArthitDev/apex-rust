import { expect, test } from "@playwright/test";

test.beforeEach(async ({ page }) => {
  // Synthetic API replies keep this browser check independent of any backend.
  await page.route("**/api/auth/status", async (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ initialized: true }) }),
  );
});

test("login form requires the terms agreement and reports rejected credentials", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();

  const password = page.getByLabel("Password");
  const submit = page.getByRole("button", { name: "Sign in" });
  await password.fill("synthetic-invalid-password");
  await expect(submit).toBeDisabled();

  await page.getByRole("button", { name: "Terms of Use" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await expect(page.getByRole("heading", { name: "APEX Terms of Use and Disclaimer" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();

  await page.getByLabel(/I have read and agree to/).click();
  await expect(submit).toBeEnabled();
  await page.route("**/api/auth/login", async (route) =>
    route.fulfill({ status: 401, contentType: "application/json", body: JSON.stringify({ error: "invalid" }) }),
  );
  await submit.click();
  await expect(page.getByText("Incorrect username or password")).toBeVisible();
  await expect(page).toHaveURL(/\/login$/);
});

test("renders localized login copy when a locale is selected", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("apex.locale", "zh-CN"));
  await page.goto("/login");
  // Locale preference storage key is shared with the app's i18n provider.
  await expect(page.getByRole("heading", { name: "登录" })).toBeVisible();
  await expect(page.getByLabel("密码")).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "zh-CN");
});
