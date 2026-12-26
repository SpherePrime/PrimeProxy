type Row = [string, string];
export type HostsPatch = Map<string, string | null>;

// Keep changes in click order even when DNS replies arrive out of order.
export function createHostsQueue<T>(
  read: () => Promise<{ managed_rows: Row[]; error?: string; content: string | null }>,
  write: (rows: Row[], previous: Row[]) => Promise<T>,
) {
  let tail = Promise.resolve();
  return (prepare: () => Promise<HostsPatch>) => {
    const patch = prepare();
    const result = Promise.allSettled([tail, patch]).then(async ([, change]) => {
      if (change.status === "rejected") throw change.reason;
      if (!change.value.size) return null;
      const snapshot = await read();
      if (snapshot.error || snapshot.content === null) throw new Error(snapshot.error || "Не удалось прочитать hosts");
      const previous = snapshot.managed_rows;
      const rows = previous.filter(([name]) => !change.value.has(name.toLowerCase()));
      for (const [name, ip] of change.value) {
        if (ip !== null) rows.push([name, ip]);
      }
      const keys = (list: Row[]) => list.map(([name, ip]) => name.toLowerCase() + " " + ip).sort();
      if (JSON.stringify(keys(rows)) === JSON.stringify(keys(previous))) return null;
      return write(rows, previous);
    });
    tail = result.then(() => undefined, () => undefined);
    return result;
  };
}

export function limitConcurrency(limit: number) {
  let active = 0;
  const waiting: Array<() => void> = [];
  return async function run<T>(task: () => Promise<T>): Promise<T> {
    if (active >= limit) await new Promise<void>((resume) => waiting.push(resume));
    else active++;
    try {
      return await task();
    } finally {
      const next = waiting.shift();
      if (next) next();
      else active--;
    }
  };
}
