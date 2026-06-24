import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { asUser, asOwner, pool, ALICE, BOB, CAROL, ACME, GLOBEX } from "./helpers";

// Proves the `notes` feature is tenant-isolated by the RLS policies in
// 0002_notes.sql — read AND insert are restricted to a caller's own groups.
//
// Seeded users: ALICE = Acme, BOB = Globex, CAROL = both.
// We seed one committed note per tenant as the DB owner (RLS bypassed) so the
// rolling-back asUser blocks have stable fixtures to query.
describe("notes — tenant isolation", () => {
  beforeAll(async () => {
    await asOwner("delete from notes");
    await asOwner(
      `insert into notes (group_id, author_id, body) values
         ($1, $2, 'Acme note'),
         ($3, $4, 'Globex note')`,
      [ACME, ALICE, GLOBEX, BOB]
    );
  });

  afterAll(async () => {
    await asOwner("delete from notes");
    await pool.end();
  });

  it("a member sees only their own group's notes", async () => {
    const rows = await asUser(ALICE, async (q) =>
      (await q("select group_id, body from notes")).rows
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].group_id).toBe(ACME);
    expect(rows[0].body).toBe("Acme note");
  });

  it("a user cannot read another group's notes", async () => {
    const bobSeesAcme = await asUser(BOB, async (q) =>
      (await q("select count(*)::int as n from notes where group_id = $1", [ACME])).rows[0].n
    );
    expect(bobSeesAcme).toBe(0);
  });

  it("a multi-group member sees notes from all their groups", async () => {
    const groupIds = await asUser(CAROL, async (q) =>
      (await q("select group_id from notes order by group_id")).rows.map((r) => r.group_id)
    );
    expect(groupIds).toEqual([ACME, GLOBEX]); // ACME (1111…) sorts before GLOBEX (2222…)
  });

  it("a user can insert a note into their own group", async () => {
    const rows = await asUser(ALICE, async (q) =>
      (await q(
        "insert into notes (group_id, author_id, body) values ($1, $2, $3) returning id",
        [ACME, ALICE, "Alice's new Acme note"]
      )).rows
    );
    expect(rows).toHaveLength(1);
  });

  it("a user cannot insert a note into a group they don't belong to", async () => {
    await expect(
      asUser(ALICE, async (q) =>
        q("insert into notes (group_id, author_id, body) values ($1, $2, $3)", [
          GLOBEX,
          ALICE,
          "Alice sneaking into Globex",
        ])
      )
    ).rejects.toThrow();
  });

  it("a user cannot forge another user as the note's author", async () => {
    await expect(
      asUser(ALICE, async (q) =>
        q("insert into notes (group_id, author_id, body) values ($1, $2, $3)", [
          ACME,
          BOB,
          "Alice impersonating Bob",
        ])
      )
    ).rejects.toThrow();
  });
});
