const clock = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
const day = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short' });
const full = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
const whole = new Intl.NumberFormat();

export const number = (value: number) => whole.format(value);
export const time = (value: string | number | Date) => clock.format(new Date(value));
export const fullTime = (value: string) => full.format(new Date(value));

export function count(value: number, one: string, many = `${one}s`): string {
  return `${number(value)} ${value === 1 ? one : many}`;
}

/** "14:05" for today, "28 Dec, 14:05" for earlier. */
export function moment(value: string, now = new Date()): string {
  const at = new Date(value);
  return at.toDateString() === now.toDateString() ? time(at) : `${day.format(at)}, ${time(at)}`;
}

/** "just now", "5 min ago", "3 hours ago", then a date. */
export function ago(value: string, now = Date.now()): string {
  const minutes = Math.round((now - new Date(value).getTime()) / 60_000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${count(hours, 'hour')} ago`;
  return moment(value);
}

/** "in 12 min", "in 3 hours", then a date. */
export function until(value: string, now = Date.now()): string {
  const minutes = Math.ceil((new Date(value).getTime() - now) / 60_000);
  if (minutes < 1) return 'any moment';
  if (minutes < 60) return `in ${minutes} min`;
  const hours = Math.round(minutes / 60);
  return hours < 24 ? `in ${count(hours, 'hour')}` : moment(value);
}

export function duration(seconds: number): string {
  if (seconds < 90) return count(Math.round(seconds), 'second');
  if (seconds < 5400) return count(Math.round(seconds / 60), 'minute');
  if (seconds < 172_800) return count(Math.round(seconds / 3600), 'hour');
  return count(Math.round(seconds / 86_400), 'day');
}

export function bytes(value: number): string {
  for (const unit of ['bytes', 'KB', 'MB', 'GB']) {
    if (value < 1000 || unit === 'GB') return unit === 'bytes' ? `${Math.round(value)} bytes` : `${value.toFixed(1)} ${unit}`;
    value /= 1000;
  }
  return '';
}

export const percent = (share: number) => `${Math.round(share * 100)}%`;
