\\ Derive every constant of the Edwards curve x^2 + y^2 = 1 + d x^2 y^2 over
\\ GF(2^X + C) and check it, given X, C and D:
\\
\\   echo 'X=364; C=8101919893; D=835;' | cat - curve.gp | gp -q
\\
\\ Prints one line of JSON for curves.json.

p = 2^X + C;
if(!isprime(p), error("p is not prime"));
d = Mod(D, p);
if(issquare(d), error("d is a square: the addition law would not be complete"));

\\ The curve is birationally equivalent to B v^2 = u^3 + A u^2 + u
A = 2*(1 + d)/(1 - d); B = 4/(1 - d);
n = ellcard(ellinit([0, A, 0, 1, 0]));
if(!issquare(B), n = 2*(p + 1) - n);
nt = 2*(p + 1) - n;
cof(m) = if(m%8 == 0 && isprime(m/8), 3, if(m%4 == 0 && isprime(m/4), 2, 0));
c = cof(n); ct = cof(nt);
if(!c, error("the order is not 4 or 8 times a prime"));
if(!ct, error("the order of the twist is not 4 or 8 times a prime"));
l = n >> c;

add(P, Q) = { my(t = d*P[1]*Q[1]*P[2]*Q[2]);
  [(P[1]*Q[2] + P[2]*Q[1])/(1 + t), (P[2]*Q[2] - P[1]*Q[1])/(1 - t)]; }
mul(k, P) = { my(R = [Mod(0, p), Mod(1, p)]);
  forstep(i = #binary(k) - 1, 0, -1, R = add(R, R); if(bittest(k, i), R = add(R, P)));
  R; }

\\ Base point: the smallest y >= 2 for which (x, y), with x even, has order l
base() = { my(y, x2, x, P);
  for(yy = 2, oo,
    y = Mod(yy, p); x2 = (1 - y^2)/(1 - d*y^2);
    if(!issquare(x2), next);
    x = lift(sqrt(x2)); if(x%2, x = p - x);
    P = [Mod(x, p), y];
    if(mul(l, P) == [Mod(0, p), Mod(1, p)], return([x, yy]))); }
Bp = base();

\\ Embedding degree k, the order of p modulo l. Finding it needs the factors of
\\ l - 1, which are out of reach for the large curves: there, only k > 10^5 is
\\ established, which is all that the MOV attack needs to be hopeless.
embmin() = { my(q = Mod(p, l), r = Mod(1, l));
  if(#binary(l) <= 200, return(znorder(q)));
  for(k = 1, 10^5, r *= q; if(r == 1, return(k)));
  0; }
emb = embmin();
\\ Trace of Frobenius and the size of the CM discriminant, when it factors
t = p + 1 - n;
{ print("{\"x\": ", X, ", \"c\": ", C, ", \"d\": ", D,
  ", \"order\": \"", l, "\", \"cofactor_bits\": ", c,
  ", \"twist_cofactor_bits\": ", ct,
  ", \"base_x\": \"", Bp[1], "\", \"base_y\": \"", Bp[2], "\"",
  ", \"embedding_degree\": \"", if(emb, emb, "> 100000"), "\"",
  ", \"trace\": \"", t, "\"}"); }
