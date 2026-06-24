# Notes feature — implementation notes

## RLS approach

Tenant isolation lives entirely in the database, not in application code. The
`notes` table has RLS enabled with two policies, both keyed off `auth.uid()`
(the caller's id from the request JWT, the same claim the test harness sets):

- **SELECT** — a row is visible only when the caller has a `memberships` row for
  that note's `group_id`. A user in one tenant simply never sees another
  tenant's rows; cross-tenant reads return zero rows rather than an error.
- **INSERT** — `with check` requires both that the caller belongs to the target
  group *and* that `author_id = auth.uid()`, so a member can't write into a
  group they don't belong to, and nobody can forge another user as the author.

The API route (`app/api/notes/route.ts`) uses the same per-request anon client
as `documents` (caller's JWT forwarded), so the policies are the only thing
deciding access — the route never filters by tenant itself. `author_id` is taken
from the session (`supabase.auth.getUser()`), never from the request body. POST
input is validated with `zod` (uuid `group_id`, non-empty `body`), returning
`400` on bad input, `401` without a session, and `403` when RLS refuses the
insert (Postgres `42501`). The seed grants and table shape follow the existing
`documents` migration so the feature fits the repo.

`tests/notes.test.ts` seeds one committed note per tenant as the DB owner, then
asserts via the `asUser` harness that Alice (Acme) sees only Acme's note, Bob
can't read Acme's, Carol (both tenants) sees both, and that inserts into a
foreign group or with a forged author are rejected.

## How I used AI

I used Claude Code (Opus) to read the existing migration, route, and test
harness, then scaffold the migration, route, test, and this file in the repo's
established style. I reviewed the generated RLS policies line by line — in
particular confirming the `author_id = auth.uid()` check and that access is
enforced in-policy rather than in application code — and chose the error-status
mapping and validation rules myself.
