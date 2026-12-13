create table public.profiles (
  id uuid primary key references auth.users,
  display_name text
);
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select using (auth.uid() = id);

create table public.ledger (
  id bigserial primary key,
  user_id uuid references auth.users,
  amount bigint not null,
  memo text
);
