import HC640
/-!
Differential test: reads `cases.txt` written by `cargo run --example formal_cases`, re-parses each
input with the Lean definitions that the proofs are about, and checks that the verdict matches what
the Rust code printed. This is what ties the proven model to the shipped parsers.
-/
open HC640 HC640.Alg

def hexVal (c : Char) : Nat :=
  if c.isDigit then c.toNat - '0'.toNat else c.toNat - 'a'.toNat + 10

def unhex (s : String) : Bytes :=
  if s = "-" then [] else
  let rec go : List Char → Bytes
    | a :: b :: rest => (hexVal a * 16 + hexVal b).toUInt8 :: go rest
    | _ => []
  go s.toList

def idsStr {α} [Alg α] (ids : List α) : String :=
  ",".intercalate (ids.map (fun k => toString (toByte k).toNat))

def tailOut (seeds : Bool) (b : Bytes) : String :=
  match parseTail seeds b with
  | none => "none"
  | some a =>
    let (s, se) := match a.sigs with
      | none => ("-", 0)
      | some (s, e) => (idsStr s, e.length)
    s!"k={idsStr a.kems} ke={a.kemExtra.length} s={s} se={se}"

def setOut (b : Bytes) : String :=
  match parseSet (α := SigId) b with
  | none => "none"
  | some (ids, _) => s!"ok {idsStr ids} {ids.length + 1}"

def blockOut (b : Bytes) : String :=
  match sigBlockLen b with
  | none => "none"
  | some n => s!"ok {n}"

def main (args : List String) : IO UInt32 := do
  let path := args.headD "cases.txt"
  let lines := (← IO.FS.readFile path).splitOn "\n" |>.filter (· ≠ "")
  let mut bad := 0
  let mut counts : List (String × Nat) := []
  for line in lines do
    match line.splitOn " " with
    | kind :: arg :: h :: rest =>
      let want := " ".intercalate rest
      let b := unhex h
      let got := match kind with
        | "T" => tailOut (arg = "1") b
        | "S" => setOut b
        | "B" => blockOut b
        | _ => "?"
      let verdict := if want = "none" then "reject" else "accept"
      let key := s!"{kind} {verdict}"
      counts := match counts.find? (·.1 = key) with
        | some _ => counts.map (fun p => if p.1 = key then (p.1, p.2 + 1) else p)
        | none => counts ++ [(key, 1)]
      if got ≠ want then
        bad := bad + 1
        if bad ≤ 10 then
          IO.println s!"MISMATCH {kind} {arg} {h.take 80}: rust={want} lean={got}"
    | _ => pure ()
  for (k, n) in counts do IO.println s!"{k}: {n}"
  IO.println s!"{lines.length} cases, {bad} mismatches"
  return (if bad = 0 then 0 else 1)
