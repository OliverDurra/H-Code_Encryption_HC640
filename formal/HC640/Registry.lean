import HC640.Sets
/-! The two registries, with the sizes from `src/kem.rs` and `src/sig.rs`. -/
namespace HC640

inductive KemId | x25519 | mlkem1024 | frodo1344
  deriving DecidableEq, Repr

namespace KemId
def toByte : KemId → UInt8 | x25519 => 1 | mlkem1024 => 2 | frodo1344 => 3
/-- ID 4 (HQC-256) is reserved: `from_byte` refuses it like any unknown ID. -/
def ofByte (b : UInt8) : Option KemId :=
  if b = 1 then some x25519 else if b = 2 then some mlkem1024 else if b = 3 then some frodo1344 else none
def isPq : KemId → Bool | x25519 => false | _ => true
def pkLen : KemId → Nat | x25519 => 32 | mlkem1024 => 1568 | frodo1344 => 21520
def ctLen : KemId → Nat | x25519 => 32 | mlkem1024 => 1568 | frodo1344 => 21696
/-- Seed a component adds to a secret key (X25519 and ML-KEM reuse the identity's own). -/
def extraSeedLen : KemId → Nat | frodo1344 => 112 | _ => 0
/-- `kem_part_len`: the extra part in a public (`seeds = false`) or secret key. -/
def partLen (seeds : Bool) (k : KemId) : Nat :=
  if k.extraSeedLen = 0 then 0 else if seeds then k.extraSeedLen else k.pkLen
end KemId

instance : Alg KemId where
  toByte := KemId.toByte
  ofByte := KemId.ofByte
  isPq := KemId.isPq
  ofByte_toByte a := by cases a <;> rfl
  toByte_of_ofByte b a h := by
    simp only [KemId.ofByte] at h
    split at h <;> (try split at h) <;> (try split at h) <;> (simp at h) <;> (subst h) <;> simp_all [KemId.toByte]

inductive SigId | ed25519 | mldsa65 | mldsa87 | slhdsa256s
  deriving DecidableEq, Repr

namespace SigId
def toByte : SigId → UInt8 | ed25519 => 1 | mldsa65 => 2 | mldsa87 => 3 | slhdsa256s => 4
def ofByte (b : UInt8) : Option SigId :=
  if b = 1 then some ed25519 else if b = 2 then some mldsa65 else if b = 3 then some mldsa87
  else if b = 4 then some slhdsa256s else none
def isPq : SigId → Bool | ed25519 => false | _ => true
def sigLen : SigId → Nat | ed25519 => 64 | mldsa65 => 3309 | mldsa87 => 4627 | slhdsa256s => 29792
def pkLen : SigId → Nat | ed25519 => 32 | mldsa65 => 1952 | mldsa87 => 2592 | slhdsa256s => 64
def extraSeedLen : SigId → Nat | mldsa87 => 32 | slhdsa256s => 96 | _ => 0
def extraPkLen (k : SigId) : Nat := if k.extraSeedLen = 0 then 0 else k.pkLen
/-- `sig_part_len`. -/
def partLen (seeds : Bool) (k : SigId) : Nat := if seeds then k.extraSeedLen else k.extraPkLen
end SigId

instance : Alg SigId where
  toByte := SigId.toByte
  ofByte := SigId.ofByte
  isPq := SigId.isPq
  ofByte_toByte a := by cases a <;> rfl
  toByte_of_ofByte b a h := by
    simp only [SigId.ofByte] at h
    split at h <;> (try split at h) <;> (try split at h) <;> (try split at h) <;> (simp at h) <;> (subst h) <;> simp_all [SigId.toByte]

/-- No valid set's length byte is the K2 marker 0xA2, so K1 and K2 tails can't be confused. -/
theorem setBytes_head_ne_mark {α} [Alg α] (ids : List α) (h : Alg.checkSet ids = true) :
    (Alg.setBytes ids).head? ≠ some 0xA2 := by
  have hl := Alg.checkSet_len h
  have := Alg.length_toUInt8 hl.2
  simp only [Alg.setBytes, List.head?_cons, ne_eq, Option.some.injEq]
  intro he
  rw [he] at this
  simp at this; omega

end HC640
