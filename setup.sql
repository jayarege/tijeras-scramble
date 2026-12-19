-- Tijeras Creek Scramble: one-time setup for the tc_ tables.
-- Run the whole file once in the Supabase SQL editor (same project as gerlachelor).
-- It only creates tc_ objects. Nothing here touches the bp_ tables.

-- ============ Tables ============

-- Event settings (one row)
create table public.tc_event (
  id int primary key default 1 check (id = 1),
  name text not null,
  course text not null,
  play_date date,
  pars smallint[] not null check (cardinality(pars) = 18),
  format text[] not null default array['scramble','scramble','scramble','scramble','scramble','scramble','scramble','scramble','scramble',
                                        'alt','alt','alt','alt','alt','alt','alt','alt','alt'],
  scoring_open boolean not null default true
);

-- Teams in the field (players are just display names)
create table public.tc_teams (
  id bigint generated always as identity primary key,
  name text not null check (length(btrim(name)) between 1 and 40),
  players text[] not null,
  start_hole smallint not null default 1 check (start_hole between 1 and 18)  -- for shotgun starts
);

-- One score per team per hole
create table public.tc_scores (
  team_id bigint not null references public.tc_teams(id) on delete cascade,
  hole smallint not null check (hole between 1 and 18),
  strokes smallint check (strokes is null or strokes between 1 and 15),
  updated_at timestamptz not null default now(),
  primary key (team_id, hole)
);

-- Phone claims: one phone per team. Only a fingerprint of the phone's key is stored.
create table public.tc_claims (
  team_id bigint primary key references public.tc_teams(id) on delete cascade,
  token_hash text not null,
  claimed_at timestamptz not null default now()
);

-- Admin phone
create table public.tc_admin (
  id int primary key default 1 check (id = 1),
  token_hash text not null
);

-- Reads are public; nothing is writable directly from the page.
alter table public.tc_event  enable row level security;
alter table public.tc_teams  enable row level security;
alter table public.tc_scores enable row level security;
alter table public.tc_claims enable row level security;
alter table public.tc_admin  enable row level security;
create policy read_all on public.tc_event  for select to anon using (true);
create policy read_all on public.tc_teams  for select to anon using (true);
create policy read_all on public.tc_scores for select to anon using (true);
revoke all on public.tc_event, public.tc_teams, public.tc_scores, public.tc_claims, public.tc_admin from anon, authenticated;
grant select on public.tc_event, public.tc_teams, public.tc_scores to anon;

alter publication supabase_realtime add table public.tc_scores, public.tc_teams, public.tc_event;

-- ============ Checked functions (the page only ever calls these) ============

create or replace function public.tc_hash(t text) returns text language sql immutable set search_path = '' as $$
  select encode(sha256(convert_to(coalesce(t, ''), 'UTF8')), 'hex') $$;

create or replace function public.tc_is_admin(p_admin text) returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.tc_admin where token_hash = public.tc_hash(p_admin)) $$;

create or replace function public.tc_team_of(p_token text) returns bigint language sql stable security definer set search_path = '' as $$
  select team_id from public.tc_claims where token_hash = public.tc_hash(p_token) and length(coalesce(p_token, '')) >= 40 $$;

-- First phone to open /#admin becomes the admin. Do this yourself before sharing the link.
create or replace function public.tc_claim_admin(p_token text) returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if length(coalesce(p_token, '')) < 40 then raise exception 'key too short'; end if;
  if exists (select 1 from public.tc_admin) then return false; end if;
  insert into public.tc_admin (token_hash) values (public.tc_hash(p_token)); return true;
end $$;

-- A team's scorer taps their team once; that phone owns it.
create or replace function public.tc_claim_team(p_team bigint, p_token text) returns text language plpgsql security definer set search_path = '' as $$
declare h text;
begin
  if length(coalesce(p_token, '')) < 40 then raise exception 'key too short'; end if;
  select token_hash into h from public.tc_claims where team_id = p_team;
  if h is null then insert into public.tc_claims (team_id, token_hash) values (p_team, public.tc_hash(p_token)); return 'claimed'; end if;
  if h = public.tc_hash(p_token) then return 'yours'; end if;
  return 'taken';
end $$;

create or replace function public.tc_claimed_teams() returns setof bigint language sql stable security definer set search_path = '' as $$
  select team_id from public.tc_claims $$;

create or replace function public.tc_set_score(p_team bigint, p_hole smallint, p_strokes smallint, p_token text, p_admin text default null)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if not (select scoring_open from public.tc_event where id = 1) and not public.tc_is_admin(p_admin) then raise exception 'scoring closed'; end if;
  if not (public.tc_team_of(p_token) = p_team or public.tc_is_admin(p_admin)) then raise exception 'not your team'; end if;
  insert into public.tc_scores (team_id, hole, strokes) values (p_team, p_hole, p_strokes)
  on conflict (team_id, hole) do update set strokes = excluded.strokes, updated_at = now();
  return true;
end $$;

-- Admin tools: free up a team (scorer switched phones), lock scoring at the end.
create or replace function public.tc_reset_team(p_team bigint, p_admin text) returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if not public.tc_is_admin(p_admin) then raise exception 'not allowed'; end if;
  delete from public.tc_claims where team_id = p_team; return found;
end $$;

create or replace function public.tc_set_scoring(p_open boolean, p_admin text) returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if not public.tc_is_admin(p_admin) then raise exception 'not allowed'; end if;
  update public.tc_event set scoring_open = p_open where id = 1; return true;
end $$;

revoke execute on function public.tc_hash(text), public.tc_team_of(text) from public, anon, authenticated;
revoke execute on function public.tc_is_admin(text), public.tc_claim_admin(text), public.tc_claim_team(bigint, text),
  public.tc_claimed_teams(), public.tc_set_score(bigint, smallint, smallint, text, text),
  public.tc_reset_team(bigint, text), public.tc_set_scoring(boolean, text) from public;
grant execute on function public.tc_is_admin(text), public.tc_claim_admin(text), public.tc_claim_team(bigint, text),
  public.tc_claimed_teams(), public.tc_set_score(bigint, smallint, smallint, text, text),
  public.tc_reset_team(bigint, text), public.tc_set_scoring(boolean, text) to anon;

-- ============ The event ============
-- Check the pars against the printed scorecard at check-in.

insert into public.tc_event (id, name, course, play_date, pars)
values (1, 'Tijeras Creek Scramble', 'Tijeras Creek Golf Club', '2026-12-19',
        array[5,4,4,4,3,4,3,5,4, 4,5,4,5,3,4,3,4,4]);

-- ============ The field ============
-- One row per team. start_hole matters only for a shotgun start.
-- Fill this in from the pairings sheet, then run it:
--
-- insert into public.tc_teams (name, players, start_hole) values
--   ('Team 1', array['Jack','Partner'], 1),
--   ('Team 2', array['Player A','Player B'], 1);
