const day = 864e5;
const monthName = new Intl.DateTimeFormat('en-GB', { month: 'short', timeZone: 'UTC' });

/** The middle value, or the mean of the middle two */
export function median(values: number[]) {
  const sorted = values.toSorted((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
}

const speeds = [
  { name: 'Same day', within: 0 },
  { name: 'Next day', within: 1 },
  { name: 'Within a week', within: 7 },
  { name: 'Within a month', within: 30 },
  { name: 'Longer', within: Infinity }
];

/** How many fixes took each length of time, counting each in the first that fits */
export function bySpeed(days: number[]) {
  const speed = (taken: number) => speeds.findIndex(({ within }) => taken <= within);
  return speeds.map(({ name }, i) => ({
    name,
    count: days.filter((taken) => speed(taken) === i).length
  }));
}

const monday = (date: string) => {
  const time = Date.parse(date);
  return time - ((new Date(time).getUTCDay() + 6) % 7) * day;
};

/** A count for every week from the first date to the last, naming the month where one starts */
export function byWeek(dates: string[]) {
  const counts = Map.groupBy(dates, monday);
  const mondays = [...counts.keys()];
  const weeks: { week: string; count: number; month?: string }[] = [];
  for (let week = Math.min(...mondays); week <= Math.max(...mondays); week += 7 * day) {
    const start = new Date(week);
    weeks.push({
      week: start.toISOString().slice(0, 10),
      count: counts.get(week)?.length ?? 0,
      month: !weeks.length || start.getUTCDate() <= 7 ? monthName.format(start) : undefined
    });
  }
  return weeks;
}

/** The first few rows as they are, and the rest folded into one */
export function top<Row extends { count: number }, Rest>(rows: Row[], keep: number, rest: Rest) {
  if (rows.length <= keep + 1) return rows;
  const count = rows.slice(keep).reduce((sum, row) => sum + row.count, 0);
  return [...rows.slice(0, keep), { ...rest, count, rest: true }];
}

/** How many CVSS vectors have a metric at a value, like AV:N */
export const withMetric = (vectors: string[], metric: string) =>
  vectors.filter((vector) => vector.split('/').includes(metric)).length;
