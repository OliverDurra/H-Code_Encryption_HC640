import HC640.Registry
/-!
# Agile key tails (`pq::Agile::tail` / `pq::Agile::parse`)

K1: `n || kem ids || kem extras`
K2: `0xA2 || n || kem ids || m || sig ids || kem extras || sig extras`

`seeds` selects secret-key (seed) or public-key part lengths. We prove the layout is canonical:
a well-formed tail parses back to itself, and anything that parses is exactly the encoding of a
well-formed tail. So a key file has one meaning, K1 and K2 can't be confused, and no algorithm can
be added to or dropped from a set without the bytes (and hence the fingerprint) changing.
-/
namespace HC640
open Alg

structure Agile where
  kems : List KemId
  kemExtra : Bytes
  /-- K2 only: the signature set and its extra parts. -/
  sigs : Option (List SigId × Bytes)
  deriving DecidableEq, Repr

def kemExtraLen (seeds : Bool) (ids : List KemId) : Nat := (ids.map (KemId.partLen seeds)).sum
def sigExtraLen (seeds : Bool) (ids : List SigId) : Nat := (ids.map (SigId.partLen seeds)).sum

def Agile.encode (a : Agile) : Bytes :=
  match a.sigs with
  | none => setBytes a.kems ++ a.kemExtra
  | some (s, e) => 0xA2 :: (setBytes a.kems ++ setBytes s ++ a.kemExtra ++ e)

def Agile.wf (seeds : Bool) (a : Agile) : Prop :=
  checkSet a.kems = true ∧ a.kemExtra.length = kemExtraLen seeds a.kems ∧
  match a.sigs with
  | none => True
  | some (s, e) => checkSet s = true ∧ e.length = sigExtraLen seeds s

/-- Split the remaining bytes into the KEM extras and (K2) signature extras, checking lengths. -/
def splitExtras (seeds : Bool) (kems : List KemId) (sigs : Option (List SigId)) (r : Bytes) : Option Agile :=
  let kl := kemExtraLen seeds kems
  let sl := match sigs with | none => 0 | some s => sigExtraLen seeds s
  if r.length = kl + sl then
    some { kems, kemExtra := r.take kl, sigs := sigs.map (fun s => (s, r.drop kl)) }
  else none

def parseK1 (seeds : Bool) (b : Bytes) : Option Agile :=
  match parseSet (α := KemId) b with
  | none => none
  | some (kems, r) => splitExtras seeds kems none r

def parseK2 (seeds : Bool) (b : Bytes) : Option Agile :=
  match parseSet (α := KemId) b with
  | none => none
  | some (kems, r) =>
    match parseSet (α := SigId) r with
    | none => none
    | some (s, r) => splitExtras seeds kems (some s) r

/-- `Agile::parse`: a leading 0xA2 selects K2. -/
def parseTail (seeds : Bool) : Bytes → Option Agile
  | [] => none
  | x :: r => if x = 0xA2 then parseK2 seeds r else parseK1 seeds (x :: r)

theorem splitExtras_sound {seeds kems sigs r a} (h : splitExtras seeds kems sigs r = some a) :
    a.kems = kems ∧ a.sigs.map Prod.fst = sigs ∧ a.kemExtra ++ (a.sigs.map Prod.snd).getD [] = r ∧
    a.kemExtra.length = kemExtraLen seeds kems ∧
    (∀ s e, a.sigs = some (s, e) → e.length = sigExtraLen seeds s) := by
  cases sigs with
  | none =>
    simp only [splitExtras] at h
    split at h
    · rename_i hl
      simp only [Option.some.injEq] at h
      subst h
      refine ⟨rfl, rfl, ?_, ?_, ?_⟩
      · simp only [Nat.add_zero] at hl; simp [← hl]
      · simp [List.length_take]; omega
      · simp
    · simp at h
  | some s =>
    simp only [splitExtras] at h
    split at h
    · rename_i hl
      simp only [Option.some.injEq] at h
      subst h
      simp [List.length_take, List.length_drop]
      omega
    · simp at h

theorem parseTail_encode (seeds : Bool) (a : Agile) (h : a.wf seeds) :
    parseTail seeds a.encode = some a := by
  obtain ⟨hk, hkl, hs⟩ := h
  rcases a with ⟨kems, ke, sigs⟩
  cases sigs with
  | none =>
    have hne := setBytes_head_ne_mark kems hk
    cases hb : setBytes kems with
    | nil => simp [setBytes] at hb
    | cons x r =>
      have hx : x ≠ 0xA2 := by intro e; simp [hb, e] at hne
      have := parseSet_setBytes kems ke hk
      rw [hb] at this
      simp only [Agile.encode] at hkl ⊢
      rw [hb]
      simp only [List.cons_append] at this
      simp only [List.cons_append, parseTail, hx, if_false, parseK1, this, splitExtras]
      rw [← hkl]; simp
  | some p =>
    rcases p with ⟨s, e⟩
    simp at hs hkl
    obtain ⟨hsc, hsl⟩ := hs
    have h1 := parseSet_setBytes kems (setBytes s ++ ke ++ e) hk
    have h2 := parseSet_setBytes s (ke ++ e) hsc
    simp only [List.append_assoc] at h1 h2
    simp [Agile.encode, parseTail, parseK2, List.append_assoc, h1, h2, splitExtras, hkl, hsl,
      List.take_left', List.drop_left']

/-- Anything that parses is the canonical encoding of a well-formed tail. -/
theorem parseTail_sound {seeds : Bool} {b : Bytes} {a : Agile} (h : parseTail seeds b = some a) :
    a.encode = b ∧ a.wf seeds := by
  match b, h with
  | x :: r, h =>
    simp only [parseTail] at h
    split at h
    · -- K2
      rename_i hx; subst hx
      simp only [parseK2] at h
      split at h; · simp at h
      rename_i kems r1 hp1
      split at h; · simp at h
      rename_i s r2 hp2
      obtain ⟨hb1, hc1⟩ := parseSet_sound hp1
      obtain ⟨hb2, hc2⟩ := parseSet_sound hp2
      obtain ⟨hk, hsg, hr, hkl, hsl⟩ := splitExtras_sound h
      rcases a with ⟨ak, ae, asg⟩
      simp at hk hsg hr hkl hsl; subst hk
      cases asg with
      | none => simp at hsg
      | some p =>
        rcases p with ⟨s', e⟩
        simp at hsg; subst hsg
        simp at hr hsl
        refine ⟨?_, hc1, hkl, hc2, hsl⟩
        simp [Agile.encode, hb1, hb2, ← hr, List.append_assoc]
    · -- K1
      simp only [parseK1] at h
      split at h; · simp at h
      rename_i kems r1 hp1
      obtain ⟨hb1, hc1⟩ := parseSet_sound hp1
      obtain ⟨hk, hsg, hr, hkl, -⟩ := splitExtras_sound h
      rcases a with ⟨ak, ae, asg⟩
      simp at hk hsg hr hkl; subst hk
      cases asg with
      | some p => simp at hsg
      | none =>
        simp at hr
        refine ⟨?_, hc1, hkl, trivial⟩
        simp [Agile.encode, hb1, hr]

/-- One encoding per key: two well-formed tails with the same bytes are the same tail. -/
theorem encode_inj {seeds : Bool} {a b : Agile} (ha : a.wf seeds) (hb : b.wf seeds)
    (h : a.encode = b.encode) : a = b := by
  have h1 := parseTail_encode seeds a ha
  rw [h, parseTail_encode seeds b hb] at h1
  exact (Option.some.inj h1).symm

end HC640
