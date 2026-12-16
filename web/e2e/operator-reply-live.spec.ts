import { expect, test } from "@playwright/test";

const operatorLiveEnabled = process.env.APEX_OPERATOR_BROWSER_TEST === "1";

function readFixtureEnv(): {
  username: string;
  password: string;
  taskId: string;
  intentId: string;
} {
  const username = (process.env.APEX_QA_USER ?? "").trim();
  const password = process.env.APEX_QA_PASSWORD ?? "";
  const taskId = (process.env.APEX_QA_TASK_ID ?? "").trim();
  const intentId = (process.env.APEX_QA_INTENT_ID ?? "").trim();

  if (!username || !password) {
    throw new Error("APEX_QA_USER and APEX_QA_PASSWORD are required when APEX_OPERATOR_BROWSER_TEST=1.");
  }
  if (!/^\d+$/.test(taskId) || Number(taskId) <= 0) {
    throw new Error("APEX_QA_TASK_ID must be a positive numeric ID.");
  }
  if (!/^\d+$/.test(intentId) || Number(intentId) <= 0) {
    throw new Error("APEX_QA_INTENT_ID must be a positive numeric ID.");
  }

  return { username, password, taskId, intentId };
}

test.describe("Live operator reply against local fixture", () => {
  test.skip(
    !operatorLiveEnabled,
    "Opt-in only: set APEX_OPERATOR_BROWSER_TEST=1 to run against the local operator browser fixture.",
  );

  test("logs in, opens paused worker from dashboard, saves benign draft without resuming, and persists one copy across reload", async ({
    page,
  }) => {
    const { username, password, taskId, intentId } = readFixtureEnv();
    const pageErrors: string[] = [];
    page.on("pageerror", (error) => {
      pageErrors.push(error.message);
    });

    await page.goto("/login");
    await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();

    await page.getByLabel("Username").fill(username);
    await page.getByLabel("Password").fill(password);
    await page.getByLabel(/I have read and agree to/).click();

    const signInButton = page.getByRole("button", { name: "Sign in" });
    await expect(signInButton).toBeEnabled();
    await signInButton.click();
    await expect(page).toHaveURL(/\/function\/tasks\/?$/);

    await page.goto("/dashboard");
    await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();

    const taskLink = page.locator(`a[href="/function/tasks/detail?id=${taskId}"]`).first();
    await expect(taskLink).toBeVisible();
    await taskLink.click();
    await expect(page).toHaveURL(new RegExp(`/function/tasks/detail\\?id=${taskId}(&|$)`));

    await page.getByRole("tab", { name: "Sessions" }).click();
    const worker = page
      .getByRole("button")
      .filter({ has: page.getByText(`#${intentId}`, { exact: true }) })
      .first();
    await expect(worker).toBeVisible();
    await worker.click();

    const resumeButton = page.getByRole("button", { name: "Continue execution directly" });
    await expect(resumeButton).toBeVisible();

    const draft = `Please keep this paused worker draft for review (${Date.now()}).`;
    await page.getByLabel(`Message Worker #${intentId}`).fill(draft);

    const responsePromise = page.waitForResponse(
      (response) =>
        response.request().method() === "POST" &&
        response.url().includes(`/api/tasks/${taskId}/intents/${intentId}/messages`),
    );
    await page.getByRole("button", { name: "Send message" }).click();
    const response = await responsePromise;
    expect(response.status()).toBe(200);

    const replyBody = (await response.json()) as {
      ok?: boolean;
      task_id?: number;
      intent_id?: number;
      id?: number;
      state?: string;
      accepted?: boolean;
      request_id?: string;
    };
    expect(replyBody).toMatchObject({
      ok: true,
      task_id: Number(taskId),
      intent_id: Number(intentId),
      id: Number(intentId),
      state: "paused",
      accepted: true,
    });
    expect(typeof replyBody.request_id).toBe("string");
    expect(replyBody.request_id?.length).toBeGreaterThan(0);

    await expect(
      page.getByText(new RegExp(`Reply saved for Worker #${intentId}; execution remains paused`)),
    ).toBeVisible();
    await expect(page.getByText(draft, { exact: true })).toHaveCount(1);
    await expect(resumeButton).toBeVisible();

    await page.reload();
    await page.getByRole("tab", { name: "Sessions" }).click();
    await expect(worker).toBeVisible();
    await worker.click();

    await expect(page.getByText(draft, { exact: true })).toHaveCount(1);
    await expect(resumeButton).toBeVisible();
    expect(pageErrors).toEqual([]);
  });
});
