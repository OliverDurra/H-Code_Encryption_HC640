import HC640.Tail
/-!
# Fingerprint domain separation (`pq::fingerprint`)

fp = SHA-256(label || x25519 || mlkem_ek || ed25519 || mldsa65 [|| agile tail])
  classic: "HC640 fingerprint v2";  K1: "HC640 fingerprint agile v1";  K2: "HC640 fingerprint agile v2"

We prove the hashed input determines the key kind, the 3584-byte base key and the tail, so with
`Tail.encode_inj` two different keys never hash the same input.
-/
namespace HC640

inductive KeyKind | classic | k1 | k2
  deriving DecidableEq, Repr

def bytesOf (s : String) : Bytes := s.toList.map (fun c => c.toNat.toUInt8)

def label : KeyKind → Bytes
  | .classic => bytesOf "HC640 fingerprint v2"
  | .k1 => bytesOf "HC640 fingerprint agile v1"
  | .k2 => bytesOf "HC640 fingerprint agile v2"

def BASE_LEN : Nat := 32 + 1568 + 32 + 1952

def fpInput (k : KeyKind) (base tail : Bytes) : Bytes := label k ++ base ++ tail

theorem label_len (k : KeyKind) : (label k).length = if k = .classic then 20 else 26 := by
  cases k <;> rfl

/-- No label is a prefix of another (they differ within the shortest one's length). -/
theorem label_take_ne : ∀ j k : KeyKind, j ≠ k →
    (label j).take 20 ≠ (label k).take 20 ∨ (j ≠ .classic ∧ k ≠ .classic ∧ label j ≠ label k)
  | .classic, .k1, _ => .inl (by decide)
  | .classic, .k2, _ => .inl (by decide)
  | .k1, .classic, _ => .inl (by decide)
  | .k2, .classic, _ => .inl (by decide)
  | .k1, .k2, _ => .inr ⟨by decide, by decide, by decide⟩
  | .k2, .k1, _ => .inr ⟨by decide, by decide, by decide⟩
  | .classic, .classic, h => absurd rfl h
  | .k1, .k1, h => absurd rfl h
  | .k2, .k2, h => absurd rfl h

theorem fpInput_inj {j k : KeyKind} {b1 b2 t1 t2 : Bytes}
    (hb1 : b1.length = BASE_LEN) (hb2 : b2.length = BASE_LEN)
    (h : fpInput j b1 t1 = fpInput k b2 t2) : j = k ∧ b1 = b2 ∧ t1 = t2 := by
  simp only [fpInput, List.append_assoc] at h
  have hjk : j = k := by
    by_cases hjk' : j = k
    · exact hjk'
    exfalso
    have hne := hjk'
    rcases label_take_ne j k hne with h20 | ⟨hj, hk, hl⟩
    · apply h20
      have e := congrArg (List.take 20) h
      have lj := label_len j; have lk := label_len k
      rw [List.take_append_of_le_length (by split at lj <;> omega),
          List.take_append_of_le_length (by split at lk <;> omega)] at e
      exact e
    · have lj := label_len j; have lk := label_len k
      simp [hj, hk] at lj lk
      exact hl (append_inj_left h (by rw [lj, lk])).1
  subst hjk
  have r := List.append_cancel_left h
  obtain ⟨e1, e2⟩ := append_inj_left r (by rw [hb1, hb2])
  exact ⟨rfl, e1, e2⟩

end HC640
