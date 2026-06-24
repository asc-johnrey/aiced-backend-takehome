-- ===========================================================================
-- Feature table: notes (RLS enabled, tenant-isolated)
--
-- Unlike `documents` (which is open to any signed-in user in this sandbox),
-- `notes` is scoped per tenant: a user may read and create notes ONLY for the
-- groups they belong to (see `memberships`). This is enforced in the RLS
-- policies below — never in application code.
--
-- `auth.uid()` returns the caller's user id from the request JWT claims, the
-- same mechanism the test harness drives via `request.jwt.claims`.
-- ===========================================================================

create table notes (
  id         uuid primary key default gen_random_uuid(),
  group_id   uuid not null references groups(id) on delete cascade,
  author_id  uuid not null references users(id) on delete cascade,
  body       text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Index the membership-lookup column used by the policies below.
create index notes_group_id_idx on notes (group_id);

-- Same grant shape as `documents`: the policies — not the grant — decide which
-- rows are visible/insertable.
grant select, insert on notes to authenticated;

-- ---------------------------------------------------------------------------
-- Row-Level Security
-- ---------------------------------------------------------------------------
alter table notes enable row level security;

-- READ: a user sees a note only if they belong to its group.
create policy "notes are visible to group members"
  on notes for select
  to authenticated
  using (
    exists (
      select 1
      from memberships m
      where m.group_id = notes.group_id
        and m.user_id = auth.uid()
    )
  );

-- INSERT: a user may add a note only for a group they belong to, and only as
-- themselves (author_id must be the caller — no impersonating other users).
create policy "group members can add notes"
  on notes for insert
  to authenticated
  with check (
    author_id = auth.uid()
    and exists (
      select 1
      from memberships m
      where m.group_id = notes.group_id
        and m.user_id = auth.uid()
    )
  );

-- ---------------------------------------------------------------------------
-- Seed data (one private note per tenant), mirroring the `documents` seed.
-- ---------------------------------------------------------------------------
insert into notes (group_id, author_id, body) values
  ('11111111-1111-1111-1111-111111111111', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'Acme private note'),
  ('22222222-2222-2222-2222-222222222222', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'Globex private note');
