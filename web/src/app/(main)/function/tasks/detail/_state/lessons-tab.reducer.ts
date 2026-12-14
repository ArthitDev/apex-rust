import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";
import type { TaskLesson } from "@/lib/types";

export type LessonsTabRequestKey = "extract";

export type LessonsTabState = {
  lessons: TaskLesson[];
  loading: boolean;
  error: string | null;
  /** Lesson whose evidence list is expanded; null = none. */
  expandedId: number | null;
  requests: Requests<LessonsTabRequestKey>;
};

export type LessonsTabAction =
  | RequestAction<LessonsTabRequestKey>
  | { type: "loadStarted" }
  | { type: "loaded"; lessons: TaskLesson[] }
  | { type: "loadFailed"; error: string }
  | { type: "loadFinished" }
  | { type: "expandToggled"; id: number };

export const initialLessonsTabState: LessonsTabState = {
  lessons: [],
  loading: true,
  error: null,
  expandedId: null,
  requests: createRequests<LessonsTabRequestKey>(["extract"]),
};

/** Best-supported lessons first; ties keep the newest (highest id) first. */
export function sortLessons(lessons: readonly TaskLesson[]): TaskLesson[] {
  return [...lessons].sort((a, b) => b.support - a.support || b.id - a.id);
}

export function lessonsTabReducer(state: LessonsTabState, action: LessonsTabAction): LessonsTabState {
  if (isRequestAction<LessonsTabRequestKey>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "loadStarted":
      return { ...state, loading: true, error: null };
    case "loaded": {
      const lessons = sortLessons(action.lessons);
      const expandedId = lessons.some((lesson) => lesson.id === state.expandedId) ? state.expandedId : null;
      return { ...state, lessons, expandedId };
    }
    case "loadFailed":
      return { ...state, error: action.error };
    case "loadFinished":
      return { ...state, loading: false };
    case "expandToggled":
      return { ...state, expandedId: state.expandedId === action.id ? null : action.id };
  }
}
