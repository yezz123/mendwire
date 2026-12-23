import { formatDate, startOfWeek } from "calendar-kit";

export function title(now = new Date()) {
  return `Week of ${formatDate(startOfWeek(now), "d MMMM yyyy")}`;
}
