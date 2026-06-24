import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { createUserClient } from "@/lib/supabase";

const NOTE_COLUMNS = "id, group_id, author_id, body, created_at, updated_at";

/**
 * GET /api/notes
 * Returns the notes the caller is allowed to see.
 *
 * Like the documents route, this uses the caller's session (anon key + their
 * JWT) so the `notes` RLS policy is the only thing deciding which rows come
 * back — no tenant filtering in application code.
 */
export async function GET(req: NextRequest) {
  const supabase = createUserClient(req);

  const { data, error } = await supabase.from("notes").select(NOTE_COLUMNS);

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  return NextResponse.json({ notes: data });
}

// Input validation for creating a note. `author_id` is intentionally NOT
// accepted from the client — it's taken from the caller's session below, and
// the RLS `with check` enforces author_id = auth.uid() at the database too.
const CreateNote = z.object({
  group_id: z.string().uuid(),
  body: z.string().trim().min(1, "body must not be empty").max(10_000),
});

/**
 * POST /api/notes
 * Creates a note for the caller. Returns 400 on invalid input, 401 if the
 * session is missing, and 403 when RLS rejects the row (e.g. a note for a
 * group the caller doesn't belong to).
 */
export async function POST(req: NextRequest) {
  const supabase = createUserClient(req);

  let payload: unknown;
  try {
    payload = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const parsed = CreateNote.safeParse(payload);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid input", details: parsed.error.flatten() },
      { status: 400 }
    );
  }

  // Identify the caller from their session — never trust a client-supplied
  // author. RLS additionally enforces this server-side.
  const {
    data: { user },
    error: authError,
  } = await supabase.auth.getUser();

  if (authError || !user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { data, error } = await supabase
    .from("notes")
    .insert({
      group_id: parsed.data.group_id,
      author_id: user.id,
      body: parsed.data.body,
    })
    .select(NOTE_COLUMNS)
    .single();

  if (error) {
    // 42501 = insufficient_privilege: RLS refused the insert (wrong tenant).
    const status = error.code === "42501" ? 403 : 500;
    return NextResponse.json({ error: error.message }, { status });
  }

  return NextResponse.json({ note: data }, { status: 201 });
}
