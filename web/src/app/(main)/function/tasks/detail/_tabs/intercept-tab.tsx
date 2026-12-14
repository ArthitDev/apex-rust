"use client";

import { ApprovalRecords } from "@/components/approval-records";
import { TargetPinsPanel } from "@/components/target-pins-panel";

export function InterceptTab({ taskId }: { taskId: string }) {
  return (
    <div className="flex flex-col gap-6">
      <ApprovalRecords key={taskId} taskId={taskId} />
      <TargetPinsPanel scope={{ kind: "task", id: taskId }} />
    </div>
  );
}
