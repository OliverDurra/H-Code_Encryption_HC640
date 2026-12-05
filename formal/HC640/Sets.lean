import HC640.Bytes
/-!
# Algorithm sets (`kem::check_set`, `sig::check_set`, `sig::set_bytes`, `sig::parse_set_bytes`)

A set is encoded as `m || id_1 .. id_m`. Valid sets have 2..8 distinct IDs in strictly ascending
byte order with at least one post-quantum algorithm. We prove the encoding is canonical: a valid set
parses back to itself, and anything that parses is exactly the encoding of a valid set, so every byte
string has at most one meaning as a set.
-/
namespace HC640

/-- A registry of algorithms identified by one byte (`KemId`, `SigId`). -/
class Alg (α : Type) where
  toByte : α → UInt8
  ofByte : UInt8 → Option α
  isPq : α → Bool
  ofByte_toByte : ∀ a, ofByte (toByte a) = some a
  toByte_of_ofByte : ∀ b a, ofByte b = some a → toByte a = b

namespace Alg
variable {α : Type} [Alg α]

/-- Strictly ascending by ID byte (so: distinct, one canonical order). -/
def ascending : List α → Bool
  | a :: b :: rest => decide ((toByte a).toNat < (toByte b).toNat) && ascending (b :: rest)
  | _ => true

def checkSet (ids : List α) : Bool :=
  decide (2 ≤ ids.length) && decide (ids.length ≤ 8) && ascending ids && ids.any isPq

def setBytes (ids : List α) : Bytes :=
  ids.length.toUInt8 :: ids.map toByte

/-- Parse a set from the front of `b`; returns the set and the remaining bytes. -/
def parseSet (b : Bytes) : Option (List α × Bytes) :=
  match b with
  | [] => none
  | m :: rest =>
    if rest.length < m.toNat then none else
    match (rest.take m.toNat).mapM ofByte with
    | none => none
    | some ids => if checkSet ids then some (ids, rest.drop m.toNat) else none

theorem mapM_ofByte_map (ids : List α) : (ids.map toByte).mapM ofByte = some ids := by
  induction ids with
  | nil => rfl
  | cons a t ih => simp [List.mapM_cons, ofByte_toByte, ih]

theorem map_of_mapM : ∀ (bs : Bytes) (ids : List α), bs.mapM ofByte = some ids → ids.map toByte = bs
  | [], ids, h => by simp at h; subst h; rfl
  | b :: bs, ids, h => by
    cases ha : ofByte (α := α) b with
    | none => simp [List.mapM_cons, ha] at h
    | some a =>
      cases ht : bs.mapM (ofByte (α := α)) with
      | none => simp [List.mapM_cons, ha, ht] at h
      | some t =>
        simp [List.mapM_cons, ha, ht] at h
        subst h
        simp [toByte_of_ofByte _ _ ha, map_of_mapM bs t ht]

theorem length_toUInt8 {n : Nat} (h : n ≤ 8) : n.toUInt8.toNat = n := by
  show (UInt8.ofNat n).toNat = n
  simp [UInt8.toNat_ofNat]; omega

theorem checkSet_len {ids : List α} (h : checkSet ids = true) : 2 ≤ ids.length ∧ ids.length ≤ 8 := by
  simp [checkSet] at h; omega

/-- A valid set parses back to itself, whatever follows it. -/
theorem parseSet_setBytes (ids : List α) (rest : Bytes) (h : checkSet ids = true) :
    parseSet (setBytes ids ++ rest) = some (ids, rest) := by
  have hl := length_toUInt8 (checkSet_len h).2
  simp [parseSet, setBytes, hl, List.take_left', List.drop_left', mapM_ofByte_map, h]

/-- Anything that parses is exactly the encoding of a valid set (no second meaning). -/
theorem parseSet_sound {b rest : Bytes} {ids : List α} (h : parseSet b = some (ids, rest)) :
    b = setBytes ids ++ rest ∧ checkSet ids = true := by
  match b, h with
  | m :: r, h =>
    simp only [parseSet] at h
    split at h; · simp at h
    rename_i hlen
    split at h; · simp at h
    rename_i ids' hm
    split at h
    · rename_i hc
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      have hmap := map_of_mapM _ _ hm
      have hlen' : ids'.length = m.toNat := by
        have := congrArg List.length hmap; simp at this; omega
      refine ⟨?_, hc⟩
      have hm' : ids'.length.toUInt8 = m := by
        show UInt8.ofNat ids'.length = m
        rw [hlen']; exact UInt8.ofNat_toNat
      rw [setBytes, hm', hmap]
      simp
    · simp at h

/-- Two valid sets with the same encoding are the same set. -/
theorem setBytes_inj {a b : List α} (h : setBytes a = setBytes b) : a = b := by
  have h1 := congrArg List.tail h
  simp [setBytes] at h1
  have := congrArg (List.mapM (ofByte (α := α))) h1
  simpa [mapM_ofByte_map] using this

theorem setBytes_length (ids : List α) : (setBytes ids).length = ids.length + 1 := by
  simp [setBytes]

end Alg
end HC640
