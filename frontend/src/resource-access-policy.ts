import type {
  AccessWeekday,
  ResourceAccessAssignment,
  UserResourceAccessPolicy,
} from "./app-model";

const LEGACY_UNRESTRICTED_CIDRS = ["0.0.0.0/0", "::/0"];

const DEFAULT_ACCESS_WEEKDAYS: AccessWeekday[] = [
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
];

export function defaultUserAccessPolicy(): UserResourceAccessPolicy {
  return {
    allowedCidrs: [...LEGACY_UNRESTRICTED_CIDRS],
    timezone: "Europe/Moscow",
    startHour: 8,
    endHour: 23,
    allowedWeekdays: [...DEFAULT_ACCESS_WEEKDAYS],
  };
}

export function hasValidUserAccessPolicies(
  assignments: ResourceAccessAssignment[],
): boolean {
  return assignments.every(
    (assignment) =>
      assignment.accessPolicy.allowedWeekdays.length > 0 &&
      assignment.accessPolicy.timezone.trim().length > 0 &&
      assignment.accessPolicy.startHour !== assignment.accessPolicy.endHour,
  );
}
