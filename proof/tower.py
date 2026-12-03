# Derive a tower-field representation GF((2^4)^2) for GF(2^8)/0x11B and the basis-change matrices.
def mul8(a,b):
    p=0
    while b:
        if b&1: p^=a
        a=((a<<1)^0x11B) if a&0x80 else a<<1; b>>=1
    return p
def mul4(a,b):
    p=0
    for i in range(4):
        if (b>>i)&1: p^=a<<i
    for k in (6,5,4):                      # x^4 = x + 1
        if (p>>k)&1: p^=(1<<k)|(0b11<<(k-4))
    return p&0xF
sq4=lambda a: mul4(a,a)
# lambda: y^2 + y + lam irreducible over GF16
lam=next(l for l in range(1,16) if all(mul4(z,z)^z!=l for z in range(16)))
def mulT(a,b):                              # (h1 y + l1)(h2 y + l2), y^2 = y + lam
    h1,l1,h2,l2=a>>4,a&15,b>>4,b&15
    hh=mul4(h1,h2)
    return ((hh^mul4(h1,l2)^mul4(l1,h2))<<4) | (mul4(hh,lam)^mul4(l1,l2))
def powT(a,e):
    r=0x01
    while e:
        if e&1: r=mulT(r,a)
        a=mulT(a,a); e>>=1
    return r
# beta: root in the tower field of x^8+x^4+x^3+x+1
beta=next(b for b in range(2,256) if powT(b,8)^powT(b,4)^powT(b,3)^b^1==0)
T=[powT(beta,k) for k in range(8)]          # column k = phi(x^k)
def phi(a):
    r=0
    for k in range(8):
        if (a>>k)&1: r^=T[k]
    return r
assert all(phi(mul8(a,b))==mulT(phi(a),phi(b)) for a in range(256) for b in range(256)), "not a homomorphism"
assert len({phi(a) for a in range(256)})==256
inv_phi={phi(a):a for a in range(256)}
def inv8(a): return next((b for b in range(1,256) if mul8(a,b)==1),0)
def invT(a):
    h,l=a>>4,a&15
    d=mul4(sq4(h),lam)^mul4(h,l)^sq4(l)
    di=mul4(mul4(sq4(d),sq4(sq4(d))),sq4(sq4(sq4(d))))   # d^14 = d^2 d^4 d^8
    return (mul4(h,di)<<4) | mul4(h^l,di)
assert all(inv_phi[invT(phi(a))]==inv8(a) for a in range(256)), "tower inverse wrong"
# Matrices as rows: out bit i = XOR of input bits in row[i]
def rows(f):
    return [sum(((f(1<<k)>>i)&1)<<k for k in range(8)) for i in range(8)]
TO=rows(phi); FROM=rows(lambda t: inv_phi[t])
print(f"lam={lam} beta=0x{beta:02x}")
print("TO_TOWER   =", [f"0b{r:08b}" for r in TO])
print("FROM_TOWER =", [f"0b{r:08b}" for r in FROM])
print("XORs: to", sum(bin(r).count('1')-1 for r in TO), "from", sum(bin(r).count('1')-1 for r in FROM))
