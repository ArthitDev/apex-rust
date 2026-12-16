import { expect, test } from "@playwright/test";

import { setupAuthenticatedApp } from "./helpers/mock-api";

test("paused Worker reply is saved in its transcript without resuming", async ({ page }) => {
  const session = await setupAuthenticatedApp(page);
  let replyRequest: { message: string; request_id: string } | undefined;

  page.on("request", (request) => {
    if (request.url().includes("/tasks/t-acme-web/intents/i3/messages")) {
      replyRequest = request.postDataJSON() as { message: string; request_id: string };
    }
  });

  await page.goto("/function/tasks/detail?id=t-acme-web");
  await page.getByRole("tab", { name: "Sessions" }).click();

  const worker = page.getByRole("button").filter({ hasText: "#i3" }).first();
  await expect(worker).toBeVisible();
  await worker.click();
  await page.getByRole("button", { name: "Pause current worker" }).click();
  await expect(page.getByRole("button", { name: "Continue execution directly" })).toBeVisible();

  const message = "Please keep the draft paused for review.";
  await page.getByLabel("Message Worker #i3").fill(message);
  const responsePromise = page.waitForResponse((response) =>
    response.url().includes("/tasks/t-acme-web/intents/i3/messages"),
  );
  await page.getByRole("button", { name: "Send message" }).click();
  const replyResponse = (await responsePromise).json() as Promise<{
    id: number;
    state: string;
    accepted: boolean;
    request_id: string;
  }>;
  const replyBody = await replyResponse;

  await expect(page.getByText(/Reply saved for Worker #i3; execution remains paused/)).toBeVisible();
  await expect(page.getByText(message, { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue execution directly" })).toBeVisible();
  expect(replyBody).toEqual({ id: 3, state: "paused", accepted: true, request_id: replyRequest?.request_id });
  expect(replyRequest).toMatchObject({ message });

  const retry = await page.evaluate(
    async ({ requestId, text }) => {
      const response = await fetch("/api/tasks/t-acme-web/intents/i3/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: text, request_id: requestId }),
      });
      return { status: response.status, body: await response.json() };
    },
    { requestId: replyRequest!.request_id, text: message },
  );
  expect(retry).toEqual({
    status: 200,
    body: { id: 3, state: "paused", accepted: true, request_id: replyRequest!.request_id },
  });

  const conflict = await page.evaluate(
    async ({ requestId }) => {
      const response = await fetch("/api/tasks/t-acme-web/intents/i3/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: "conflicting reuse", request_id: requestId }),
      });
      return { status: response.status, body: await response.json() };
    },
    { requestId: replyRequest!.request_id },
  );
  expect(conflict.status).toBe(409);
  expect(conflict.body).toMatchObject({ error: "request_id already used by another Worker message" });

  await page.reload();
  await worker.click();
  await expect(page.getByText(message, { exact: true })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Continue execution directly" })).toBeVisible();
  session.assertNoPageErrors();
});
