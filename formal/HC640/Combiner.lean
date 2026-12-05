import HC640.Registry
/-!
# The n-KEM combiner's input (`pq::combine_agile`, `pq::agile_recipient`)

master = HMAC-SHA256("HC640 agile hybrid v1", n || ids || ss_1..ss_n || ct_1..ct_n || R)

The Giacon–Heuer–Poettering argument needs the hashed input to determine every component's shared
secret and ciphertext: if two different tuples hashed the same bytes, a ciphertext could be swapped
without changing the key. We prove the input is injective over well-formed tuples, including across
different KEM sets. This is the encoding half of the security argument, not the reduction itself.
-/
namespace HC640
open Alg

/-- Every component's shared secret is 32 bytes (X25519, ML-KEM-1024, FrodoKEM-1344). -/
def SS_LEN : Nat := 32

structure CombinerInput where
  ids : List KemId
  ss : List Bytes
  ct : List Bytes
  r : Bytes

def CombinerInput.wf (c : CombinerInput) : Prop :=
  checkSet c.ids = true ∧ c.ss.map List.length = c.ids.map (fun _ => SS_LEN) ∧
  c.ct.map List.length = c.ids.map KemId.ctLen ∧ c.r.length = 32

def CombinerInput.bytes (c : CombinerInput) : Bytes :=
  setBytes c.ids ++ c.ss.flatten ++ c.ct.flatten ++ c.r

theorem flatten_length_of_map {xs : List Bytes} {ls : List Nat} (h : xs.map List.length = ls) :
    xs.flatten.length = ls.sum := by
  rw [List.length_flatten, h]

theorem combiner_input_inj {a b : CombinerInput} (ha : a.wf) (hb : b.wf) (h : a.bytes = b.bytes) :
    a = b := by
  obtain ⟨hka, hsa, hca, hra⟩ := ha
  obtain ⟨hkb, hsb, hcb, hrb⟩ := hb
  simp only [CombinerInput.bytes, List.append_assoc] at h
  -- The set comes first and parses one way only.
  have p := parseSet_setBytes a.ids (a.ss.flatten ++ (a.ct.flatten ++ a.r)) hka
  rw [h, parseSet_setBytes b.ids _ hkb] at p
  obtain ⟨hids, hrest⟩ := Prod.mk.inj (Option.some.inj p)
  -- With the set fixed, every remaining length is fixed.
  have l1 : a.ss.flatten.length = b.ss.flatten.length := by
    rw [flatten_length_of_map hsa, flatten_length_of_map hsb, hids]
  obtain ⟨e1, rest1⟩ := append_inj_left hrest.symm l1
  have l2 : a.ct.flatten.length = b.ct.flatten.length := by
    rw [flatten_length_of_map hca, flatten_length_of_map hcb, hids]
  obtain ⟨e2, e3⟩ := append_inj_left rest1 l2
  have ss := join_inj a.ss b.ss (by rw [hsa, hsb, hids]) e1
  have ct := join_inj a.ct b.ct (by rw [hca, hcb, hids]) e2
  rcases a with ⟨_, _, _, _⟩; rcases b with ⟨_, _, _, _⟩
  simp_all

/-- R's input: for a fixed set, the concatenated public keys determine every component's key. -/
theorem recipient_input_inj (ids : List KemId) (a b : List Bytes)
    (ha : a.map List.length = ids.map KemId.pkLen) (hb : b.map List.length = ids.map KemId.pkLen)
    (h : a.flatten = b.flatten) : a = b :=
  join_inj a b (by rw [ha, hb]) h

end HC640
