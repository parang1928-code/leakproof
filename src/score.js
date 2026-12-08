const PENALTY = { critical: 40, high: 20, medium: 10, info: 0 };

export function score(findings) {
  let s = 100;
  for (const f of findings) s -= PENALTY[f.severity] ?? 0;
  s = Math.max(0, s);
  const grade = s >= 90 ? 'A' : s >= 75 ? 'B' : s >= 60 ? 'C' : s >= 40 ? 'D' : 'F';
  return { score: s, grade };
}

export function fixSql(table, ownerColumn) {
  const col = ownerColumn && ownerColumn !== 'id' ? ownerColumn : ownerColumn === 'id' ? 'id' : 'user_id';
  return [
    `alter table public."${table}" enable row level security;`,
    `create policy "${table}: owner can read" on public."${table}" for select using (auth.uid() = ${col});`,
    `create policy "${table}: owner can insert" on public."${table}" for insert with check (auth.uid() = ${col});`,
    `create policy "${table}: owner can update" on public."${table}" for update using (auth.uid() = ${col}) with check (auth.uid() = ${col});`,
    `create policy "${table}: owner can delete" on public."${table}" for delete using (auth.uid() = ${col});`,
  ].join('\n');
}
