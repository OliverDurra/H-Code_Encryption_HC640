import HC640.Bytes
/-!
# Epoch bundles, version 2 (`epoch::create` / `epoch::verify`)

body = epoch_id (16) || not_before (8) || not_after (8) || epoch_pub (1600) || BE32(len) || identity (len)
bundle = body || signature block

The signed data is the body. We prove the body determines its fields, and that the parser
recovers exactly what `create` wrote, for any identity size below 2^32. (EPOCH-1 assumed a fixed
3584-byte identity, which is why agile identities could not publish epoch keys.)
-/
namespace HC640

def HEAD_LEN : Nat := 16 + 8 + 8 + 1600

def be32 (n : Nat) : Bytes :=
  [(n / 2^24 % 256).toUInt8, (n / 2^16 % 256).toUInt8, (n / 2^8 % 256).toUInt8, (n % 256).toUInt8]

def unbe32 : Bytes → Option Nat
  | [a, b, c, d] => some (a.toNat * 2^24 + b.toNat * 2^16 + c.toNat * 2^8 + d.toNat)
  | _ => none

theorem toUInt8_toNat_mod (x : Nat) : (x % 256).toUInt8.toNat = x % 256 := by
  show (UInt8.ofNat (x % 256)).toNat = x % 256
  simp [UInt8.toNat_ofNat]

theorem unbe32_be32 (n : Nat) (h : n < 2^32) : unbe32 (be32 n) = some n := by
  simp only [be32, unbe32, toUInt8_toNat_mod, Option.some.injEq]
  omega

def epochBody (head id : Bytes) : Bytes := head ++ be32 id.length ++ id

/-- `epoch::verify`'s split: (head, identity, signature block). -/
def parseBundle (b : Bytes) : Option (Bytes × Bytes × Bytes) :=
  match unbe32 ((b.drop HEAD_LEN).take 4) with
  | none => none
  | some len =>
    if HEAD_LEN + 4 + len ≤ b.length then
      some (b.take HEAD_LEN, (b.drop (HEAD_LEN + 4)).take len, b.drop (HEAD_LEN + 4 + len))
    else none

theorem parseBundle_create (head id sig : Bytes) (hh : head.length = HEAD_LEN) (hid : id.length < 2^32) :
    parseBundle (epochBody head id ++ sig) = some (head, id, sig) := by
  have h4 : (be32 id.length).length = 4 := rfl
  have hd : (epochBody head id ++ sig).drop HEAD_LEN = be32 id.length ++ (id ++ sig) := by
    simp [epochBody, List.append_assoc, ← hh, List.drop_left']
  have ht : (be32 id.length ++ (id ++ sig)).take 4 = be32 id.length := by
    rw [← h4, List.take_left' rfl]
  simp only [parseBundle, hd, ht, unbe32_be32 _ hid]
  have hlen : HEAD_LEN + 4 + id.length ≤ (epochBody head id ++ sig).length := by
    simp [epochBody, hh]; omega
  simp only [hlen, if_true, Option.some.injEq, Prod.mk.injEq]
  refine ⟨?_, ?_, ?_⟩
  · simp only [epochBody, List.append_assoc]; rw [← hh, List.take_left' rfl]
  · have : (epochBody head id ++ sig).drop (HEAD_LEN + 4) = id ++ sig := by
      simp [epochBody, List.append_assoc]
      rw [show HEAD_LEN + 4 = head.length + (be32 id.length).length by rw [hh, h4]]
      rw [← List.drop_drop, List.drop_left' rfl, List.drop_left' rfl]
    rw [this, List.take_left' rfl]
  · have : HEAD_LEN + 4 + id.length = (epochBody head id).length := by simp [epochBody, hh]; omega
    rw [this, List.drop_left' rfl]

/-- The signed body determines the head and the identity. -/
theorem epochBody_inj {h1 h2 i1 i2 : Bytes} (hh1 : h1.length = HEAD_LEN) (hh2 : h2.length = HEAD_LEN)
    (hi1 : i1.length < 2^32) (hi2 : i2.length < 2^32) (h : epochBody h1 i1 = epochBody h2 i2) :
    h1 = h2 ∧ i1 = i2 := by
  have p := parseBundle_create h1 i1 [] hh1 hi1
  rw [h, parseBundle_create h2 i2 [] hh2 hi2] at p
  simp only [Option.some.injEq, Prod.mk.injEq] at p
  exact ⟨p.1.symm, p.2.1.symm⟩

end HC640
