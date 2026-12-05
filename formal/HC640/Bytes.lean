/-! Byte strings and the two facts every parser proof here rests on. -/
namespace HC640

abbrev Bytes := List UInt8

/-- Concatenating chunks whose lengths are known is injective. -/
theorem join_inj : ∀ (xs ys : List Bytes),
    xs.map List.length = ys.map List.length → xs.flatten = ys.flatten → xs = ys
  | [], [], _, _ => rfl
  | x :: xs, y :: ys, hl, hj => by
    simp only [List.map_cons, List.cons.injEq] at hl
    simp only [List.flatten_cons] at hj
    have hxy : x = y := by
      have := congrArg (List.take x.length) hj
      simpa [List.take_left', hl.1] using this
    subst hxy
    have := List.append_cancel_left hj
    rw [join_inj xs ys hl.2 this]
  | [], _ :: _, hl, _ => by simp at hl
  | _ :: _, [], hl, _ => by simp at hl

theorem append_inj_left {a b c d : Bytes} (h : a ++ c = b ++ d) (hl : a.length = b.length) :
    a = b ∧ c = d := by
  have h1 : a = b := by
    have := congrArg (List.take a.length) h
    simpa [List.take_left', hl] using this
  subst h1
  exact ⟨rfl, List.append_cancel_left h⟩

end HC640
