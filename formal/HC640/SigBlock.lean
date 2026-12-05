import HC640.Registry
/-!
# Agile signature blocks (`PublicKey::verify` agile path, `pq::sig_block_len`)

block = fp (32) || m || ids || sig_1 .. sig_m,  each sig_i of the length its ID fixes.
Every component signs T = fp || m || ids || data.

The component verifiers are abstract (`cv`): these theorems hold whatever ML-DSA, SLH-DSA and
Ed25519 do. They say what the composition guarantees: an accepted block is exactly the key's
fingerprint, the key's own set and one signature per algorithm, and EVERY component accepted its
signature over T. So a block naming a different set (fewer algorithms, or other ones) is rejected.
-/
namespace HC640
open Alg

def FP_LEN : Nat := 32

def sigsLen (ids : List SigId) : Nat := (ids.map SigId.sigLen).sum
def blockLen (ids : List SigId) : Nat := FP_LEN + (ids.length + 1) + sigsLen ids

/-- Cut `b` into one chunk per algorithm, by the lengths the IDs fix. -/
def splitSigs : List SigId → Bytes → List Bytes
  | [], _ => []
  | k :: ks, b => b.take k.sigLen :: splitSigs ks (b.drop k.sigLen)

structure VerifyKey where
  fp : Bytes
  set : List SigId

/-- The agile branch of `PublicKey::verify`, step for step. -/
def verify (cv : SigId → Bytes → Bytes → Bool) (key : VerifyKey) (data block : Bytes) : Bool :=
  let head := FP_LEN + (key.set.length + 1)
  decide (FP_LEN ≤ block.length) && (block.take FP_LEN == key.fp) &&
  (block.length == blockLen key.set) &&
  ((block.drop FP_LEN).take (key.set.length + 1) == setBytes key.set) &&
  let t := block.take head ++ data
  (key.set.zip (splitSigs key.set (block.drop head))).all (fun p => cv p.1 t p.2)

theorem splitSigs_sound : ∀ (ids : List SigId) (b : Bytes), b.length = sigsLen ids →
    (splitSigs ids b).flatten = b ∧ (splitSigs ids b).map List.length = ids.map SigId.sigLen
  | [], b, h => by simp [sigsLen] at h; simp [splitSigs, h]
  | k :: ks, b, h => by
    simp [sigsLen] at h
    have ih := splitSigs_sound ks (b.drop k.sigLen) (by simp [sigsLen]; omega)
    simp [splitSigs, ih.1, ih.2]; omega

theorem verify_sound (cv : SigId → Bytes → Bytes → Bool) (key : VerifyKey) (data block : Bytes)
    (h : verify cv key data block = true) :
    ∃ sigs : List Bytes,
      block = key.fp ++ setBytes key.set ++ sigs.flatten ∧
      sigs.map List.length = key.set.map SigId.sigLen ∧
      ∀ p ∈ key.set.zip sigs, cv p.1 (key.fp ++ setBytes key.set ++ data) p.2 = true := by
  simp only [verify, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq, List.all_eq_true] at h
  obtain ⟨⟨⟨⟨hge, hfp⟩, hlen⟩, hset⟩, hall⟩ := h
  have hrest : (block.drop (FP_LEN + (key.set.length + 1))).length = sigsLen key.set := by
    simp [blockLen] at hlen; simp; omega
  obtain ⟨hflat, hmap⟩ := splitSigs_sound key.set _ hrest
  have hhead : block.take (FP_LEN + (key.set.length + 1)) = key.fp ++ setBytes key.set := by
    rw [← hfp, ← hset, ← List.take_add]
  refine ⟨splitSigs key.set (block.drop (FP_LEN + (key.set.length + 1))), ?_, hmap, ?_⟩
  · rw [hflat, ← hhead, List.take_append_drop]
  · intro p hp
    have := hall p hp
    rwa [hhead] at this

/-- No stripping or swapping: a block that names any other valid set is rejected. -/
theorem verify_rejects_other_set (cv : SigId → Bytes → Bytes → Bool) (key : VerifyKey)
    (hk : key.fp.length = FP_LEN) (hks : checkSet key.set = true)
    (fp : Bytes) (s : List SigId) (rest data : Bytes)
    (hfp : fp.length = FP_LEN) (hs : checkSet s = true) (hne : s ≠ key.set) :
    verify cv key data (fp ++ setBytes s ++ rest) = false := by
  cases hv : verify cv key data (fp ++ setBytes s ++ rest) with
  | false => rfl
  | true =>
    exfalso
    obtain ⟨sigs, hb, -, -⟩ := verify_sound cv key data _ hv
    simp only [List.append_assoc] at hb
    have := (append_inj_left hb (by rw [hfp, hk])).2
    have h1 := parseSet_setBytes s rest hs
    rw [this, parseSet_setBytes key.set _ hks] at h1
    exact hne (Prod.mk.inj (Option.some.inj h1)).1.symm

/-- `pq::sig_block_len(2, b)`: read the set after the fingerprint, then the length it implies. -/
def sigBlockLen (b : Bytes) : Option Nat :=
  match parseSet (α := SigId) (b.drop FP_LEN) with
  | none => none
  | some (ids, _) => if blockLen ids ≤ b.length then some (blockLen ids) else none

/-- A reader finds exactly where a well-formed block ends, without the signer's key, so the
message after it is split correctly. -/
theorem sigBlockLen_block (fp : Bytes) (s : List SigId) (sigs : List Bytes) (msg : Bytes)
    (hfp : fp.length = FP_LEN) (hs : checkSet s = true) (hsig : sigs.map List.length = s.map SigId.sigLen) :
    sigBlockLen (fp ++ setBytes s ++ sigs.flatten ++ msg) = some (fp ++ setBytes s ++ sigs.flatten).length := by
  have hfl : sigs.flatten.length = sigsLen s := by
    simp [sigsLen, List.length_flatten, hsig]
  have hp := parseSet_setBytes s (sigs.flatten ++ msg) hs
  have hd : (fp ++ setBytes s ++ sigs.flatten ++ msg).drop FP_LEN = setBytes s ++ (sigs.flatten ++ msg) := by
    simp [List.append_assoc, ← hfp, List.drop_left']
  simp only [sigBlockLen, hd, hp]
  have : blockLen s = (fp ++ setBytes s ++ sigs.flatten).length := by
    simp [blockLen, hfp, hfl, setBytes_length]; omega
  rw [this]; simp

end HC640
